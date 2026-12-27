//! Embedded WPS factory-PIN database and default WPA passphrase list.
//!
//! Both datasets come from `assets/data/` and are compiled into the executable.
//! Phase 1 provides parsing, lookup and integrity checks; WPA key derivation and
//! the WPS PIN algorithms follow in later phases.

pub mod aes;
pub mod crc;
pub mod default_psks;
pub mod dh;
mod generated_data;
pub mod hash;
pub mod hc22000_format;
pub mod passwords;
pub mod prng;
pub mod sae;
pub mod state_search;
pub mod wep;
pub mod wsc;

pub use aes::{AesError, aes_cmac, aes128_cbc_decrypt, aes128_cbc_encrypt, pkcs5_pad, pkcs5_unpad};
pub use crc::{crc_register, crc32, crc32_table, reverse_crc_byte};
pub use dh::{DH_GENERATOR, PUBKEY_LEN, dh_generate_keypair, dh_public_key, dh_shared_secret};
pub use generated_data::*;
pub use hash::{hmac_md5, hmac_sha1, hmac_sha256, md5, pbkdf2_hmac_sha1, sha1, sha256};
pub use wsc::{
    AUTHENTICATOR_LEN, AUTHKEY_LEN, EMSK_LEN, HASH_LEN, KEYWRAPKEY_LEN, KWA_LEN, NONCE_LEN,
    PSK_LEN, SECRET_NONCE_LEN, WscPinError, authenticator, check_pin_half, derive_keys, derive_psk,
    e_or_r_hash, key_wrap_authenticator, pin_checksum, pin_is_valid, wps_kdf,
};

use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

#[derive(Debug, PartialEq, Eq)]
enum Json {
    Number(i64),
    Str(String),
    Array(Vec<Json>),
    Object(BTreeMap<String, Json>),
    Literal,
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(text: &'a str) -> Self {
        Self { bytes: text.as_bytes(), pos: 0 }
    }

    fn parse_document(mut self) -> Result<Json, String> {
        self.skip_ws();
        let value = self.parse_value()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err("trailing data after JSON value".to_string());
        }
        Ok(value)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.bytes.get(self.pos).copied() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self) -> Result<Json, String> {
        self.skip_ws();
        match self.bytes.get(self.pos).copied() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(Json::Str),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(b't') => self.parse_literal("true"),
            Some(b'f') => self.parse_literal("false"),
            Some(b'n') => self.parse_literal("null"),
            _ => Err(format!("unexpected JSON token at byte {}", self.pos)),
        }
    }

    fn parse_literal(&mut self, word: &str) -> Result<Json, String> {
        let end = self.pos + word.len();
        if self.bytes.get(self.pos..end) != Some(word.as_bytes()) {
            return Err(format!("invalid JSON literal at byte {}", self.pos));
        }
        self.pos = end;
        Ok(Json::Literal)
    }

    fn parse_number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.bytes.get(self.pos).copied() == Some(b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while let Some(b) = self.bytes.get(self.pos).copied() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == digits_start {
            return Err("invalid JSON number".to_string());
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos]);
        let text = text.map_err(|_| "invalid JSON number".to_string())?;
        let value = text.parse::<i64>().map_err(|_| "invalid JSON number".to_string())?;
        Ok(Json::Number(value))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.bytes.get(self.pos).copied() != Some(b'"') {
            return Err("expected JSON string".to_string());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| "unterminated JSON escape".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.take_hex4()?;
                        let ch =
                            char::from_u32(code).ok_or_else(|| "bad \\u escape".to_string())?;
                        out.push(ch);
                    }
                    _ => return Err("unsupported JSON escape".to_string()),
                }
                continue;
            }
            let rest = std::str::from_utf8(&self.bytes[self.pos..]);
            let rest = rest.map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
            let ch = rest.chars().next().ok_or_else(|| "unterminated string".to_string())?;
            out.push(ch);
            self.pos += ch.len_utf8();
        }
        Err("unterminated JSON string".to_string())
    }

    fn take_hex4(&mut self) -> Result<u32, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated \\u escape".to_string());
        }
        let slice = &self.bytes[self.pos..self.pos + 4];
        let text = std::str::from_utf8(slice).map_err(|_| "bad \\u escape".to_string())?;
        let value = u32::from_str_radix(text, 16).map_err(|_| "bad \\u escape".to_string())?;
        self.pos += 4;
        Ok(value)
    }

    fn parse_array(&mut self) -> Result<Json, String> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos).copied() == Some(b']') {
            self.pos += 1;
            return Ok(Json::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.bytes.get(self.pos).copied() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Json::Array(items));
                }
                _ => return Err("expected ',' or ']' in JSON array".to_string()),
            }
        }
    }

    fn parse_object(&mut self) -> Result<Json, String> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.bytes.get(self.pos).copied() == Some(b'}') {
            self.pos += 1;
            return Ok(Json::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos).copied() != Some(b':') {
                return Err("expected ':' in JSON object".to_string());
            }
            self.pos += 1;
            let value = self.parse_value()?;
            map.insert(key, value);
            self.skip_ws();
            match self.bytes.get(self.pos).copied() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Json::Object(map));
                }
                _ => return Err("expected ',' or '}' in JSON object".to_string()),
            }
        }
    }
}

fn take_object(value: Json) -> Result<BTreeMap<String, Json>, String> {
    match value {
        Json::Object(map) => Ok(map),
        _ => Err("expected JSON object".to_string()),
    }
}

fn take_string(value: Json) -> Result<String, String> {
    match value {
        Json::Str(text) => Ok(text),
        _ => Err("expected JSON string".to_string()),
    }
}

fn take_usize(value: Option<&Json>) -> Result<usize, String> {
    match value {
        Some(Json::Number(n)) if *n >= 0 => Ok(*n as usize),
        _ => Err("expected non-negative JSON integer".to_string()),
    }
}

fn take_string_list(value: Json) -> Result<Vec<String>, String> {
    match value {
        Json::Array(items) => items.into_iter().map(take_string).collect(),
        _ => Err("expected JSON array of strings".to_string()),
    }
}

fn take_string_map(value: Json) -> Result<HashMap<String, Vec<String>>, String> {
    let map = take_object(value)?;
    let mut out = HashMap::new();
    for (key, value) in map {
        out.insert(key, take_string_list(value)?);
    }
    Ok(out)
}

/// Parsed WPS factory-PIN database (model pins, OUI algorithms, OUI pins).
#[derive(Debug, Clone)]
pub struct WpsPinDb {
    pub source: String,
    pub provenance: String,
    pub model_pins: HashMap<String, Vec<String>>,
    pub oui_algos: HashMap<String, Vec<String>>,
    pub oui_pins: HashMap<String, Vec<String>>,
}

impl WpsPinDb {
    pub fn from_json_str(text: &str) -> Result<Self, String> {
        let mut root = take_object(JsonParser::new(text).parse_document()?)?;
        let source = take_string(remove_field(&mut root, "source")?)?;
        let provenance = take_string(remove_field(&mut root, "provenance")?)?;
        let counts = take_object(remove_field(&mut root, "counts")?)?;
        let declared_model = take_usize(counts.get("model_pins"))?;
        let declared_algos = take_usize(counts.get("oui_algos"))?;
        let declared_pins = take_usize(counts.get("oui_pins"))?;
        let model_pins = take_string_map(remove_field(&mut root, "model_pins")?)?;
        let oui_algos = take_string_map(remove_field(&mut root, "oui_algos")?)?;
        let oui_pins = take_string_map(remove_field(&mut root, "oui_pins")?)?;
        let db = Self { source, provenance, model_pins, oui_algos, oui_pins };
        db.check(declared_model, declared_algos, declared_pins)?;
        Ok(db)
    }

    fn check(
        &self,
        declared_model: usize,
        declared_algos: usize,
        declared_pins: usize,
    ) -> Result<(), String> {
        if self.model_pins.len() != MODEL_PIN_COUNT || self.model_pins.len() != declared_model {
            return Err("WPS model PIN count mismatch".to_string());
        }
        if self.oui_algos.len() != OUI_ALGO_COUNT || self.oui_algos.len() != declared_algos {
            return Err("WPS OUI algorithm count mismatch".to_string());
        }
        if self.oui_pins.len() != OUI_PIN_COUNT || self.oui_pins.len() != declared_pins {
            return Err("WPS OUI PIN count mismatch".to_string());
        }
        Ok(())
    }

    pub fn model_pins(&self, model: &str) -> Option<&[String]> {
        self.model_pins.get(model).map(Vec::as_slice)
    }

    pub fn oui_algos(&self, oui: &str) -> Option<&[String]> {
        let key = normalize_oui(oui)?;
        self.oui_algos.get(&key).map(Vec::as_slice)
    }

    pub fn oui_pins(&self, oui: &str) -> Option<&[String]> {
        let key = normalize_oui(oui)?;
        self.oui_pins.get(&key).map(Vec::as_slice)
    }
}

fn remove_field(root: &mut BTreeMap<String, Json>, key: &str) -> Result<Json, String> {
    root.remove(key).ok_or_else(|| format!("missing WPS pin DB field {key}"))
}

fn normalize_oui(oui: &str) -> Option<String> {
    let hex: String =
        oui.chars().filter(|c| *c != ':' && *c != '-').map(|c| c.to_ascii_uppercase()).collect();
    if hex.len() < 6 || !hex.bytes().take(6).all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(hex[..6].to_string())
}

/// Lazily parsed embedded WPS PIN database.
pub fn wps_pindb() -> &'static WpsPinDb {
    static DB: OnceLock<WpsPinDb> = OnceLock::new();
    DB.get_or_init(|| {
        let text = std::str::from_utf8(WPS_PINDB_ASSET.bytes).expect("WPS pin DB is UTF-8");
        WpsPinDb::from_json_str(text).expect("embedded WPS pin DB parses")
    })
}

/// A valid WPA passphrase is 8..=63 bytes (64 hex digits are a raw PMK, handled elsewhere).
pub fn is_valid_psk(psk: &str) -> bool {
    (8..=63).contains(&psk.len())
}

/// Embedded default passphrase list, filtered through [`is_valid_psk`] like the baseline.
pub fn default_passwords() -> &'static [&'static str] {
    static PASSWORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    PASSWORDS.get_or_init(|| {
        let text = std::str::from_utf8(DEFAULT_PASSWORDS_ASSET.bytes).expect("wordlist is UTF-8");
        text.lines().filter(|line| is_valid_psk(line)).collect()
    })
}

/// Structural verification of both embedded datasets.
pub fn self_check() -> Result<(), String> {
    let db = wps_pindb();
    if db.model_pins.len() != MODEL_PIN_COUNT || MODEL_PIN_COUNT != 7 {
        return Err("WPS model PIN table size mismatch".to_string());
    }
    if db.oui_algos.len() != OUI_ALGO_COUNT || OUI_ALGO_COUNT != 235 {
        return Err("WPS OUI algorithm table size mismatch".to_string());
    }
    if db.oui_pins.len() != OUI_PIN_COUNT || OUI_PIN_COUNT != 605 {
        return Err("WPS OUI PIN table size mismatch".to_string());
    }
    let passwords = default_passwords();
    if passwords.len() != DEFAULT_PASSWORD_LINE_COUNT || DEFAULT_PASSWORD_LINE_COUNT != 2300 {
        return Err("default password table size mismatch".to_string());
    }
    if db.source.is_empty() || db.provenance.is_empty() {
        return Err("WPS pin DB provenance is empty".to_string());
    }
    if db.model_pins("DIR-615").is_none() || db.oui_pins("000123").is_none() {
        return Err("WPS pin DB lookup self-check failed".to_string());
    }
    if WPS_PINDB_ASSET.bytes.len() != WPS_PINDB_ASSET.size {
        return Err("WPS pin DB asset size mismatch".to_string());
    }
    if DEFAULT_PASSWORDS_ASSET.bytes.len() != DEFAULT_PASSWORDS_ASSET.size {
        return Err("default password asset size mismatch".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_datasets_pass_self_check() {
        assert!(self_check().is_ok(), "{:?}", self_check());
        assert_eq!(wps_pindb().model_pins.len(), 7);
        assert_eq!(wps_pindb().oui_algos.len(), 235);
        assert_eq!(wps_pindb().oui_pins.len(), 605);
        assert_eq!(default_passwords().len(), 2300);
    }

    #[test]
    fn wps_lookups_match_baseline_tables() {
        let db = wps_pindb();
        let dir615: Vec<&str> =
            db.model_pins("DIR-615").expect("DIR-615").iter().map(String::as_str).collect();
        assert_eq!(dir615, vec!["12345670", "68175542"]);
        let zhao: Vec<&str> =
            db.oui_algos("00:0A:52:11:22:33").expect("000A52").iter().map(String::as_str).collect();
        assert_eq!(zhao, vec!["zhao"]);
        let pins: Vec<&str> =
            db.oui_pins("00-01-23").expect("000123").iter().map(String::as_str).collect();
        assert_eq!(pins, vec!["69848454", "45484896"]);
        assert!(db.oui_pins("zz").is_none());
        assert!(db.oui_algos("FFFFFF").is_none());
        assert!(db.model_pins("NO-SUCH-MODEL").is_none());
    }

    #[test]
    fn json_parser_handles_escapes_and_rejects_garbage() {
        let doc = "{\"a\": [1, true, null, \"x\\n\\u0041\"], \"b\": {}}";
        let parsed = JsonParser::new(doc).parse_document().expect("valid JSON");
        let map = take_object(parsed).expect("object");
        let items = match map.get("a") {
            Some(Json::Array(items)) => items,
            _ => panic!("expected array"),
        };
        assert_eq!(items.len(), 4);
        assert_eq!(items[0], Json::Number(1));
        assert_eq!(items[1], Json::Literal);
        assert_eq!(items[3], Json::Str("x\nA".to_string()));
        assert!(JsonParser::new("{").parse_document().is_err());
        assert!(JsonParser::new("[1,]").parse_document().is_err());
        assert!(JsonParser::new("{} trailing").parse_document().is_err());
        assert!(WpsPinDb::from_json_str("{}").is_err());
        assert!(WpsPinDb::from_json_str("not json").is_err());
    }

    #[test]
    fn default_password_rules_match_baseline() {
        let passwords = default_passwords();
        assert_eq!(passwords[0], "123456789");
        assert_eq!(passwords[1], "password");
        assert!(passwords.iter().all(|p| (8..=63).contains(&p.len())));
        assert!(is_valid_psk("12345678"));
        assert!(!is_valid_psk("1234567"));
        assert!(is_valid_psk(&"a".repeat(63)));
        assert!(!is_valid_psk(&"a".repeat(64)));
    }
}

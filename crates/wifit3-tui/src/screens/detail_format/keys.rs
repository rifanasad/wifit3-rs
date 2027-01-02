use super::*;

pub fn wep_key_ascii(key_hex: &str) -> Option<String> {
    let bytes = hex_bytes(key_hex)?;
    if bytes.is_empty() || !bytes.iter().all(|byte| (0x20..0x7f).contains(byte)) {
        return None;
    }
    String::from_utf8(bytes).ok()
}

fn hex_bytes(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16)?;
            let lo = (pair[1] as char).to_digit(16)?;
            Some(((hi << 4) | lo) as u8)
        })
        .collect()
}

pub fn key_text(key: &Key) -> String {
    match key.kind {
        CaptureType::Wep => wep_key_ascii(&key.value).unwrap_or_else(|| key.value.clone()),
        CaptureType::WpsPin if key.value.is_empty() => EMPTY_PIN_LABEL.to_string(),
        _ => key.value.clone(),
    }
}

pub fn key_badge(kind: CaptureType) -> &'static str {
    match kind {
        CaptureType::WpaPsk => "PSK",
        CaptureType::WpsPin => "WPS",
        CaptureType::Wep => "WEP",
        _ => "KEY",
    }
}

#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
pub fn key_description(key: &Key) -> String {
    format!("{} {}", credential_name(key.kind).unwrap_or("KEY"), key_text(key))
}

pub fn key_status_reason(key: &Key, status: PasswordStatus) -> &'static str {
    match status {
        PasswordStatus::Current => "verified",
        PasswordStatus::Stale => "stale",
        PasswordStatus::NotVerified if !key.manual_capture_names.is_empty() => "added, unverified",
        _ => "not verified yet",
    }
}

pub fn key_details(key: &Key, status: PasswordStatus, total_hashlines: usize) -> String {
    let mut details: Vec<String> = Vec::new();
    if key.kind == CaptureType::WpaPsk && total_hashlines > 0 {
        details.push(format!("{}/{} hashlines", key.hashline_ids.len(), total_hashlines));
    }
    details.push(key_status_reason(key, status).to_string());
    details.join(", ")
}

pub fn key_summary_text(key: &Key, status: PasswordStatus, total_hashlines: usize) -> String {
    let badge = ljust(key_badge(key.kind), 3);
    let details = key_details(key, status, total_hashlines);
    format!("{badge} {} ({details})", key_text(key))
}

pub fn live_verification_text(at: i64, correct: bool, now: i64, show_client: bool) -> String {
    let verdict =
        if correct { ("verified live", "$text-success") } else { ("rejected live", "$text-error") };
    row_content(Some(at), now, "", "", verdict, show_client, &[])
}

#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
pub fn key_id(key: &Key) -> KeyId {
    key.id()
}

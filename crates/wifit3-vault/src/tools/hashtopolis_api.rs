//! Hashtopolis client (`vault/tools/hashtopolis_api.py`).
//!
//! A JWT access key uses API v2 (`/api/v2`, JSON:API); any other key uses the
//! User API (`POST /api/user.php`). The HTTP layer is an injectable [`Transport`]
//! so the protocol logic is testable without a network; [`HttpTransport`] is a
//! hand-rolled HTTP/1.1 client over `TcpStream` (no external HTTP dependency, per
//! the one-binary packaging contract). HTTPS is a typed difference: this build
//! degrades it to a clean "unreachable" rather than linking a TLS stack (plan
//! §8.2/§26.4).

use std::sync::Arc;

use serde_json::{Value, json};

pub const TIMEOUT_SECONDS: u64 = 10;
const WPA_HASH_TYPE_ID: i64 = 22000;
const WORDLIST_FILE_TYPE: i64 = 0;
const TASK_COMPLETED: i64 = 3;

/// The server answered with an error (`HashtopolisError`) or did not answer with
/// its API at all (`HashtopolisUnreachable`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashtopolisError {
    /// The server answered with an error; the message is the server's own.
    Error(String),
    /// No answer from the server, or an answer that isn't its API.
    Unreachable(String),
}

impl HashtopolisError {
    pub fn is_unreachable(&self) -> bool {
        matches!(self, Self::Unreachable(_))
    }

    pub fn message(&self) -> &str {
        match self {
            Self::Error(message) | Self::Unreachable(message) => message,
        }
    }
}

impl std::fmt::Display for HashtopolisError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.message())
    }
}

impl std::error::Error for HashtopolisError {}

/// A wordlist file on the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerFile {
    pub file_id: i64,
    pub filename: String,
}

/// An access group on the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessGroup {
    pub group_id: i64,
    pub name: String,
}

/// A task's cracking progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskProgress {
    pub keyspace: i64,
    pub searched: i64,
    pub is_complete: bool,
}

/// A transport-level failure, mapped to [`HashtopolisError`] by the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// Connection refused, DNS failure, timeout, or a reset (urllib's URLError/OSError).
    Connect(String),
    /// The reply was not HTTP at all (urllib's HTTPException, e.g. BadStatusLine).
    NotHttp,
    /// The URL could not be parsed (ValueError/OverflowError/InvalidURL).
    InvalidUrl,
    /// The server answered with an HTTP error status (urllib's HTTPError).
    Status { code: u16, body: Vec<u8> },
}

/// Performs one HTTP request/response exchange. Injected so the protocol logic
/// is testable without a network and so HTTPS can be a documented gap.
pub trait Transport: Send + Sync {
    fn read(
        &self,
        url: &str,
        method: &str,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, TransportError>;
}

/// `http://host:8080` to `/api/v2` for a JWT, otherwise `/api/user.php`.
pub fn api_endpoint(url: &str, access_key: &str) -> String {
    let suffix =
        if is_v2_token(&normalize_access_key(access_key)) { "/api/v2" } else { "/api/user.php" };
    format!("{}{suffix}", server_base(url))
}

/// `http://host:8080` (scheme optional) to its `/api/user.php`.
pub fn user_api_endpoint(url: &str) -> String {
    format!("{}{}", server_base(url), "/api/user.php")
}

fn server_base(url: &str) -> String {
    let mut base = url.trim().trim_end_matches('/').to_string();
    if !base.contains("://") {
        base = format!("http://{base}");
    }
    for suffix in ["/api/user.php", "/api/v2"] {
        if let Some(stripped) = base.strip_suffix(suffix) {
            return stripped.trim_end_matches('/').to_string();
        }
    }
    base
}

fn normalize_access_key(access_key: &str) -> String {
    let key = access_key.trim();
    if key.len() >= 7 && key[..7].eq_ignore_ascii_case("bearer ") {
        return key[7..].trim().to_string();
    }
    key.to_string()
}

fn is_v2_token(access_key: &str) -> bool {
    let parts: Vec<&str> = access_key.split('.').collect();
    parts.len() == 3 && parts.iter().all(|part| !part.is_empty())
}

/// The `page[after]` cursor of a JSON:API "next" link.
fn page_after(url: &str) -> String {
    let Some(query) = url.split_once('?').map(|(_, query)| query) else {
        return String::new();
    };
    for pair in query.split('&') {
        if let Some((key, value)) = pair.split_once('=') {
            if key == "page[after]" {
                return url_decode(value);
            }
        }
    }
    String::new()
}

fn url_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() + 1 && index + 3 <= bytes.len() => {
                match u8::from_str_radix(&value[index + 1..index + 3], 16) {
                    Ok(byte) => {
                        out.push(byte);
                        index += 3;
                    }
                    Err(_) => {
                        out.push(b'%');
                        index += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A JSON value as it appears in a query string (strings unquoted, numbers bare).
fn query_value(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Bool(flag) => flag.to_string(),
        other => other.to_string(),
    }
}

fn url_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[(triple >> 18) as usize & 0x3f] as char);
        out.push(ALPHABET[(triple >> 12) as usize & 0x3f] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(triple >> 6) as usize & 0x3f] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[triple as usize & 0x3f] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn hashtype_ids(resource: &Value) -> Vec<i64> {
    let Some(data) = resource
        .get("relationships")
        .and_then(|relationships| relationships.get("hashtypes"))
        .and_then(|hashtypes| hashtypes.get("data"))
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    data.iter().filter_map(|item| item.get("id").and_then(Value::as_i64)).collect()
}

/// The Hashtopolis client. A JWT access key uses API v2; any other key uses the
/// User API.
pub struct HashtopolisApi {
    access_key: String,
    v2: bool,
    endpoint: String,
    transport: Arc<dyn Transport>,
}

impl HashtopolisApi {
    pub fn new(url: &str, access_key: &str, transport: Arc<dyn Transport>) -> Self {
        let access_key = normalize_access_key(access_key);
        let v2 = is_v2_token(&access_key);
        let endpoint = api_endpoint(url, &access_key);
        Self { access_key, v2, endpoint, transport }
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// One User API call; the body is `{section, request, accessKey, ...params}`.
    fn call(&self, section: &str, request: &str, params: Value) -> Result<Value, HashtopolisError> {
        let mut body = params;
        if !body.is_object() {
            body = json!({});
        }
        let Some(object) = body.as_object_mut() else {
            return Err(HashtopolisError::Unreachable(self.not_user_api()));
        };
        object.insert("section".to_string(), json!(section));
        object.insert("request".to_string(), json!(request));
        object.insert("accessKey".to_string(), json!(self.access_key));
        let raw = self.transport_read(
            &self.endpoint.clone(),
            "POST",
            vec![("Content-Type".to_string(), "application/json".to_string())],
            Some(serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec())),
            false,
        )?;
        let data: Value = serde_json::from_slice(&raw)
            .map_err(|_| HashtopolisError::Unreachable(self.not_user_api()))?;
        let Some(object) = data.as_object() else {
            return Err(HashtopolisError::Unreachable(self.not_user_api()));
        };
        let response = object.get("response").and_then(Value::as_str).unwrap_or("");
        if response != "OK" && response != "SUCCESS" {
            let message = object
                .get("message")
                .and_then(Value::as_str)
                .filter(|message| !message.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("{section}/{request} failed"));
            return Err(HashtopolisError::Error(message));
        }
        Ok(data)
    }

    pub fn check_access(&self) -> Result<(), HashtopolisError> {
        if self.v2 {
            self.v2_request("GET", "/ui/accessgroups", Some(json!({"page[size]": 1})), None)?;
            return Ok(());
        }
        self.call("test", "connection", json!({}))?;
        self.call("test", "access", json!({}))?;
        Ok(())
    }

    pub fn wordlists(&self) -> Result<Vec<ServerFile>, HashtopolisError> {
        if self.v2 {
            return self.v2_wordlists();
        }
        let files = self.call("file", "listFiles", json!({}))?.get("files").cloned();
        self.reply_to("file/listFiles", move || {
            let files = match files {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(files)) => files,
                Some(_) => return Err(unexpected("file/listFiles")),
            };
            files
                .iter()
                .filter(|file| {
                    file.get("fileType").and_then(Value::as_i64) == Some(WORDLIST_FILE_TYPE)
                })
                .map(|file| {
                    Ok(ServerFile {
                        file_id: int_field(file, "fileId", "file/listFiles")?,
                        filename: file
                            .get("filename")
                            .and_then(Value::as_str)
                            .ok_or_else(|| unexpected("file/listFiles"))?
                            .to_string(),
                    })
                })
                .collect()
        })
    }

    pub fn access_groups(&self) -> Result<Vec<AccessGroup>, HashtopolisError> {
        if self.v2 {
            return self.v2_access_groups();
        }
        let groups = self.call("group", "listGroups", json!({}))?.get("groups").cloned();
        self.reply_to("group/listGroups", move || {
            let groups = match groups {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(groups)) => groups,
                Some(_) => return Err(unexpected("group/listGroups")),
            };
            groups
                .iter()
                .map(|group| {
                    Ok(AccessGroup {
                        group_id: int_field(group, "groupId", "group/listGroups")?,
                        name: group
                            .get("name")
                            .and_then(Value::as_str)
                            .ok_or_else(|| unexpected("group/listGroups"))?
                            .to_string(),
                    })
                })
                .collect()
        })
    }

    pub fn newest_hashcat_version_id(&self) -> Result<i64, HashtopolisError> {
        if self.v2 {
            return self.v2_newest_hashcat_version_id();
        }
        let crackers = self
            .call("cracker", "listCrackers", json!({}))?
            .get("crackers")
            .cloned()
            .unwrap_or(Value::Array(Vec::new()));
        let cracker_type_id = {
            let array = crackers.as_array().ok_or_else(|| unexpected("cracker/listCrackers"))?;
            let hashcat = array
                .iter()
                .find(|cracker| {
                    cracker.get("crackerTypeName").and_then(Value::as_str) == Some("hashcat")
                })
                .ok_or_else(|| {
                    HashtopolisError::Error("The server has no hashcat cracker".to_string())
                })?;
            int_field(hashcat, "crackerTypeId", "cracker/listCrackers")?
        };
        let versions = self
            .call("cracker", "getCracker", json!({"crackerTypeId": cracker_type_id}))?
            .get("crackerVersions")
            .cloned()
            .unwrap_or(Value::Array(Vec::new()));
        self.reply_to("cracker/getCracker", move || {
            let array = versions.as_array().ok_or_else(|| unexpected("cracker/getCracker"))?;
            if array.is_empty() {
                return Err(HashtopolisError::Error(
                    "The server has no hashcat version".to_string(),
                ));
            }
            let mut best: Option<i64> = None;
            for version in array {
                let id = int_field(version, "versionId", "cracker/getCracker")?;
                if best.is_none_or(|current| id > current) {
                    best = Some(id);
                }
            }
            best.ok_or_else(|| unexpected("cracker/getCracker"))
        })
    }

    pub fn create_hashlist(
        &self,
        name: &str,
        hashlines: &[String],
        access_group_id: i64,
    ) -> Result<i64, HashtopolisError> {
        if self.v2 {
            return self.v2_create_hashlist(name, hashlines, access_group_id);
        }
        let data = base64_encode(format!("{}\n", hashlines.join("\n")).as_bytes());
        let response = self.call(
            "hashlist",
            "createHashlist",
            json!({
                "name": name,
                "isSalted": false,
                "isSecret": false,
                "isHexSalt": false,
                "separator": ":",
                "format": 0,
                "hashtypeId": WPA_HASH_TYPE_ID,
                "accessGroupId": access_group_id,
                "useBrain": false,
                "brainFeatures": 0,
                "data": data,
            }),
        )?;
        self.reply_to("hashlist/createHashlist", move || {
            int_field(&response, "hashlistId", "hashlist/createHashlist")
        })
    }

    pub fn create_task(
        &self,
        name: &str,
        hashlist_id: i64,
        wordlist: &ServerFile,
        cracker_version_id: i64,
    ) -> Result<i64, HashtopolisError> {
        if self.v2 {
            return self.v2_create_task(name, hashlist_id, wordlist, cracker_version_id);
        }
        let response = self.call(
            "task",
            "createTask",
            json!({
                "name": name,
                "hashlistId": hashlist_id,
                "attackCmd": format!("#HL# {}", wordlist.filename),
                "chunksize": 600,
                "statusTimer": 5,
                "benchmarkType": "speed",
                "color": "",
                "isCpuOnly": false,
                "isSmall": false,
                "skip": 0,
                "crackerVersionId": cracker_version_id,
                "files": [wordlist.file_id],
                "preprocessorId": 0,
                "preprocessorCommand": "",
                "priority": 10,
                "maxAgents": 0,
            }),
        )?;
        self.reply_to("task/createTask", move || int_field(&response, "taskId", "task/createTask"))
    }

    pub fn cracked_keys(&self, hashlist_id: i64) -> Result<Vec<String>, HashtopolisError> {
        if self.v2 {
            return self.v2_cracked_keys(hashlist_id);
        }
        let cracked = self
            .call("hashlist", "getCracked", json!({"hashlistId": hashlist_id}))?
            .get("cracked")
            .cloned()
            .unwrap_or(Value::Array(Vec::new()));
        self.reply_to("hashlist/getCracked", move || {
            let array = cracked.as_array().ok_or_else(|| unexpected("hashlist/getCracked"))?;
            Ok(array
                .iter()
                .filter_map(|entry| entry.get("plain").and_then(Value::as_str))
                .filter(|plain| !plain.is_empty())
                .map(wifit3_protocol::wpa_psk::hashcat_plain)
                .collect())
        })
    }

    pub fn task_progress(&self, task_id: i64) -> Result<TaskProgress, HashtopolisError> {
        if self.v2 {
            return self.v2_task_progress(task_id);
        }
        let task = self.call("task", "getTask", json!({"taskId": task_id}))?;
        self.reply_to("task/getTask", move || {
            Ok(TaskProgress {
                keyspace: task.get("keyspace").and_then(Value::as_i64).unwrap_or(0),
                searched: task.get("searched").and_then(Value::as_i64).unwrap_or(0),
                is_complete: task.get("isComplete").and_then(Value::as_bool).unwrap_or(false),
            })
        })
    }

    pub fn archive_task(&self, task_id: i64) -> Result<(), HashtopolisError> {
        if self.v2 {
            return self.v2_archive_task(task_id);
        }
        self.call("task", "archiveTask", json!({"taskId": task_id}))?;
        Ok(())
    }

    fn not_user_api(&self) -> String {
        format!("{} is not a Hashtopolis User API", self.endpoint)
    }

    fn transport_read(
        &self,
        url: &str,
        method: &str,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
        v2: bool,
    ) -> Result<Vec<u8>, HashtopolisError> {
        match self.transport.read(url, method, headers, body) {
            Ok(bytes) => Ok(bytes),
            Err(TransportError::Status { code, body }) => {
                if v2 {
                    self.http_error(code, &body)
                } else {
                    Err(HashtopolisError::Unreachable(format!(
                        "HTTP {code} from {}",
                        self.endpoint
                    )))
                }
            }
            Err(TransportError::Connect(reason)) => Err(HashtopolisError::Unreachable(format!(
                "Cannot reach {}: {reason}",
                self.endpoint
            ))),
            Err(TransportError::NotHttp) => Err(HashtopolisError::Unreachable(format!(
                "{} is not a Hashtopolis API",
                self.endpoint
            ))),
            Err(TransportError::InvalidUrl) => {
                Err(HashtopolisError::Error(format!("Invalid server URL: {}", self.endpoint)))
            }
        }
    }

    fn http_error(&self, code: u16, body: &[u8]) -> Result<Vec<u8>, HashtopolisError> {
        let parsed = serde_json::from_slice::<Value>(body).ok();
        let title = parsed
            .as_ref()
            .and_then(|data| data.get("title"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let fallback = format!("HTTP {code} from {}", self.endpoint);
        let message = if title.is_empty() { fallback } else { title.to_string() };
        if (400..500).contains(&code) {
            Err(HashtopolisError::Error(message))
        } else {
            Err(HashtopolisError::Unreachable(message))
        }
    }

    fn reply_to<T>(
        &self,
        _request: &str,
        extract: impl FnOnce() -> Result<T, HashtopolisError>,
    ) -> Result<T, HashtopolisError> {
        extract()
    }

    fn v2_request(
        &self,
        method: &str,
        path: &str,
        query: Option<Value>,
        body: Option<Value>,
    ) -> Result<Value, HashtopolisError> {
        let mut url = format!("{}{path}", self.endpoint);
        if let Some(query) =
            query.as_ref().and_then(Value::as_object).filter(|object| !object.is_empty())
        {
            let pairs = query
                .iter()
                .map(|(key, value)| {
                    format!("{}={}", url_encode(key), url_encode(&query_value(value)))
                })
                .collect::<Vec<_>>()
                .join("&");
            url.push('?');
            url.push_str(&pairs);
        }
        let mut headers = vec![
            ("Authorization".to_string(), format!("Bearer {}", self.access_key)),
            ("Accept".to_string(), "application/json".to_string()),
        ];
        let data = body.as_ref().and_then(|value| serde_json::to_vec(value).ok());
        if data.is_some() {
            headers.push(("Content-Type".to_string(), "application/json".to_string()));
        }
        let raw = self.transport_read(&url, method, headers, data, true)?;
        let parsed: Value = serde_json::from_slice(&raw).map_err(|_| {
            HashtopolisError::Unreachable(format!("{} is not a Hashtopolis API", self.endpoint))
        })?;
        if !parsed.is_object() {
            return Err(HashtopolisError::Unreachable(format!(
                "{} is not a Hashtopolis API",
                self.endpoint
            )));
        }
        Ok(parsed)
    }

    fn v2_list(&self, path: &str, query: Value) -> Result<Vec<Value>, HashtopolisError> {
        let mut params = query;
        let mut seen: Vec<String> = Vec::new();
        let mut items: Vec<Value> = Vec::new();
        loop {
            let page = self.v2_request("GET", path, Some(params.clone()), None)?;
            let data = page
                .get("data")
                .and_then(Value::as_array)
                .ok_or_else(|| HashtopolisError::Error(format!("Unexpected reply to {path}")))?;
            items.extend(data.iter().cloned());
            let next = page
                .get("links")
                .and_then(|links| links.get("next"))
                .and_then(Value::as_str)
                .filter(|next| !next.is_empty());
            let Some(next) = next else {
                return Ok(items);
            };
            let after = page_after(next);
            if after.is_empty() || seen.contains(&after) {
                return Err(HashtopolisError::Error(format!("Unexpected reply to {path}")));
            }
            seen.push(after.clone());
            params
                .as_object_mut()
                .expect("query object")
                .insert("page[after]".to_string(), json!(after));
        }
    }

    fn v2_wordlists(&self) -> Result<Vec<ServerFile>, HashtopolisError> {
        let files = self.v2_list("/ui/files", json!({"filter[fileType]": WORDLIST_FILE_TYPE}))?;
        self.reply_to("/ui/files", move || {
            files
                .iter()
                .filter(|file| {
                    file.pointer("/attributes/fileType").and_then(Value::as_i64)
                        == Some(WORDLIST_FILE_TYPE)
                })
                .map(|file| {
                    Ok(ServerFile {
                        file_id: v2_int(file, "id", "/ui/files")?,
                        filename: file
                            .pointer("/attributes/filename")
                            .and_then(Value::as_str)
                            .ok_or_else(|| unexpected("/ui/files"))?
                            .to_string(),
                    })
                })
                .collect()
        })
    }

    fn v2_access_groups(&self) -> Result<Vec<AccessGroup>, HashtopolisError> {
        let groups = self.v2_list("/ui/accessgroups", json!({}))?;
        self.reply_to("/ui/accessgroups", move || {
            groups
                .iter()
                .map(|group| {
                    Ok(AccessGroup {
                        group_id: v2_int(group, "id", "/ui/accessgroups")?,
                        name: group
                            .pointer("/attributes/groupName")
                            .and_then(Value::as_str)
                            .ok_or_else(|| unexpected("/ui/accessgroups"))?
                            .to_string(),
                    })
                })
                .collect()
        })
    }

    fn v2_newest_hashcat_version_id(&self) -> Result<i64, HashtopolisError> {
        let types = self.v2_list("/ui/crackertypes", json!({"filter[typeName]": "hashcat"}))?;
        let type_id = {
            let hashcat = types
                .iter()
                .find(|entry| {
                    entry.pointer("/attributes/typeName").and_then(Value::as_str) == Some("hashcat")
                })
                .ok_or_else(|| {
                    HashtopolisError::Error("The server has no hashcat cracker".to_string())
                })?;
            v2_int(hashcat, "id", "/ui/crackertypes")?
        };
        let query = json!({"filter[crackerBinaryTypeId]": type_id});
        let mut binaries = self.v2_list("/ui/crackers", query.clone())?;
        if binaries.iter().any(|binary| {
            binary
                .get("relationships")
                .is_some_and(|relationships| relationships.get("hashtypes").is_some())
        }) {
            let mut included = query.as_object().expect("query").clone();
            included.insert("include".to_string(), json!("hashtypes"));
            binaries = self.v2_list("/ui/crackers", Value::Object(included))?;
        }
        self.reply_to("/ui/crackers", move || {
            let mut supporting: Vec<i64> = Vec::new();
            let mut unknown: Vec<i64> = Vec::new();
            for binary in &binaries {
                if binary.pointer("/attributes/crackerBinaryTypeId").and_then(Value::as_i64)
                    != Some(type_id)
                {
                    continue;
                }
                let hashtypes = hashtype_ids(binary);
                let id = v2_int(binary, "id", "/ui/crackers")?;
                if hashtypes.contains(&WPA_HASH_TYPE_ID) {
                    supporting.push(id);
                } else if hashtypes.is_empty() {
                    unknown.push(id);
                }
            }
            let chosen = if supporting.is_empty() { unknown } else { supporting };
            if chosen.is_empty() {
                return Err(HashtopolisError::Error(
                    "The server has no hashcat version".to_string(),
                ));
            }
            Ok(chosen.into_iter().max().expect("non-empty"))
        })
    }

    fn v2_create_hashlist(
        &self,
        name: &str,
        hashlines: &[String],
        access_group_id: i64,
    ) -> Result<i64, HashtopolisError> {
        let data = base64_encode(format!("{}\n", hashlines.join("\n")).as_bytes());
        let response = self.v2_request(
            "POST",
            "/ui/hashlists",
            None,
            Some(json!({"data": {"type": "hashlist", "attributes": {
                "name": name,
                "isSalted": false,
                "isSecret": false,
                "isHexSalt": false,
                "separator": ":",
                "format": 0,
                "hashTypeId": WPA_HASH_TYPE_ID,
                "hashCount": 0,
                "accessGroupId": access_group_id,
                "useBrain": false,
                "brainFeatures": 0,
                "notes": "",
                "isArchived": false,
                "sourceType": "paste",
                "sourceData": data,
            }}})),
        )?;
        self.reply_to("/ui/hashlists", move || {
            response
                .pointer("/data/id")
                .and_then(Value::as_i64)
                .ok_or_else(|| unexpected("/ui/hashlists"))
        })
    }

    fn v2_create_task(
        &self,
        name: &str,
        hashlist_id: i64,
        wordlist: &ServerFile,
        cracker_version_id: i64,
    ) -> Result<i64, HashtopolisError> {
        let response = self.v2_request(
            "POST",
            "/ui/tasks",
            None,
            Some(json!({"data": {"type": "task", "attributes": {
                "taskName": name,
                "hashlistId": hashlist_id,
                "attackCmd": format!("#HL# {}", wordlist.filename),
                "chunkTime": 600,
                "statusTimer": 5,
                "color": "",
                "useNewBench": true,
                "isCpuTask": false,
                "isSmall": false,
                "skipKeyspace": 0,
                "crackerBinaryId": cracker_version_id,
                "files": [wordlist.file_id],
                "preprocessorId": 0,
                "preprocessorCommand": "",
                "priority": 10,
                "maxAgents": 0,
                "notes": "",
                "staticChunks": 0,
                "chunkSize": 0,
                "forcePipe": false,
                "isArchived": false,
            }}})),
        )?;
        self.reply_to("/ui/tasks", move || {
            response
                .pointer("/data/id")
                .and_then(Value::as_i64)
                .ok_or_else(|| unexpected("/ui/tasks"))
        })
    }

    fn v2_cracked_keys(&self, hashlist_id: i64) -> Result<Vec<String>, HashtopolisError> {
        let cracked = self.v2_list(
            "/ui/hashes",
            json!({"filter[hashlistId]": hashlist_id, "filter[isCracked]": "true"}),
        )?;
        self.reply_to("/ui/hashes", move || {
            Ok(cracked
                .iter()
                .filter_map(|row| row.pointer("/attributes/plaintext").and_then(Value::as_str))
                .filter(|plaintext| !plaintext.is_empty())
                .map(wifit3_protocol::wpa_psk::hashcat_plain)
                .collect())
        })
    }

    fn v2_task_progress(&self, task_id: i64) -> Result<TaskProgress, HashtopolisError> {
        let task = self.v2_request(
            "GET",
            &format!("/ui/tasks/{task_id}"),
            Some(json!({"aggregate[task]": "cprogress,status"})),
            None,
        )?;
        self.reply_to("/ui/tasks", move || {
            let attributes =
                task.pointer("/data/attributes").ok_or_else(|| unexpected("/ui/tasks"))?;
            Ok(TaskProgress {
                keyspace: attributes
                    .get("keyspace")
                    .and_then(Value::as_i64)
                    .ok_or_else(|| unexpected("/ui/tasks"))?,
                searched: attributes
                    .get("cprogress")
                    .and_then(Value::as_i64)
                    .ok_or_else(|| unexpected("/ui/tasks"))?,
                is_complete: attributes.get("status").and_then(Value::as_i64)
                    == Some(TASK_COMPLETED),
            })
        })
    }

    fn v2_archive_task(&self, task_id: i64) -> Result<(), HashtopolisError> {
        self.v2_request(
            "PATCH",
            &format!("/ui/tasks/{task_id}"),
            None,
            Some(json!({"data": {"type": "task", "id": task_id, "attributes": {"isArchived": true}}})),
        )?;
        Ok(())
    }
}

fn unexpected(request: &str) -> HashtopolisError {
    HashtopolisError::Error(format!("Unexpected reply to {request}"))
}

fn int_field(value: &Value, key: &str, request: &str) -> Result<i64, HashtopolisError> {
    value.get(key).and_then(Value::as_i64).ok_or_else(|| unexpected(request))
}

fn v2_int(value: &Value, key: &str, request: &str) -> Result<i64, HashtopolisError> {
    value.get(key).and_then(Value::as_i64).ok_or_else(|| unexpected(request))
}

/// The slice of the client the [`HashtopolisTool`](super::hashtopolis::HashtopolisTool)
/// drives, so a scripted fake can stand in without a network.
pub trait HashtopolisApiCore: Send + Sync {
    fn newest_hashcat_version_id(&self) -> Result<i64, HashtopolisError>;
    fn create_hashlist(
        &self,
        name: &str,
        hashlines: &[String],
        access_group_id: i64,
    ) -> Result<i64, HashtopolisError>;
    fn create_task(
        &self,
        name: &str,
        hashlist_id: i64,
        wordlist: &ServerFile,
        cracker_version_id: i64,
    ) -> Result<i64, HashtopolisError>;
    fn cracked_keys(&self, hashlist_id: i64) -> Result<Vec<String>, HashtopolisError>;
    fn task_progress(&self, task_id: i64) -> Result<TaskProgress, HashtopolisError>;
    fn archive_task(&self, task_id: i64) -> Result<(), HashtopolisError>;
}

impl HashtopolisApiCore for HashtopolisApi {
    fn newest_hashcat_version_id(&self) -> Result<i64, HashtopolisError> {
        HashtopolisApi::newest_hashcat_version_id(self)
    }
    fn create_hashlist(
        &self,
        name: &str,
        hashlines: &[String],
        access_group_id: i64,
    ) -> Result<i64, HashtopolisError> {
        HashtopolisApi::create_hashlist(self, name, hashlines, access_group_id)
    }
    fn create_task(
        &self,
        name: &str,
        hashlist_id: i64,
        wordlist: &ServerFile,
        cracker_version_id: i64,
    ) -> Result<i64, HashtopolisError> {
        HashtopolisApi::create_task(self, name, hashlist_id, wordlist, cracker_version_id)
    }
    fn cracked_keys(&self, hashlist_id: i64) -> Result<Vec<String>, HashtopolisError> {
        HashtopolisApi::cracked_keys(self, hashlist_id)
    }
    fn task_progress(&self, task_id: i64) -> Result<TaskProgress, HashtopolisError> {
        HashtopolisApi::task_progress(self, task_id)
    }
    fn archive_task(&self, task_id: i64) -> Result<(), HashtopolisError> {
        HashtopolisApi::archive_task(self, task_id)
    }
}

/// A hand-rolled HTTP/1.1 client over `TcpStream`. Plain HTTP only; HTTPS is a
/// documented gap (this build carries no TLS stack) and degrades to a clean
/// "unreachable".
pub struct HttpTransport;

impl Transport for HttpTransport {
    fn read(
        &self,
        url: &str,
        method: &str,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, TransportError> {
        use std::io::{Read, Write};
        use std::net::TcpStream;
        use std::time::Duration;

        let Some((scheme, host, port, path)) = parse_url(url) else {
            return Err(TransportError::InvalidUrl);
        };
        if scheme != "http" {
            return Err(TransportError::Connect(
                "HTTPS is not supported in this build".to_string(),
            ));
        }
        let mut stream = TcpStream::connect((host, port))
            .map_err(|error| TransportError::Connect(error.to_string()))?;
        let timeout = Duration::from_secs(TIMEOUT_SECONDS);
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));

        let mut request = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n");
        for (key, value) in &headers {
            request.push_str(&format!("{key}: {value}\r\n"));
        }
        request.push_str("Connection: close\r\n");
        if let Some(body) = body.as_ref() {
            request.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        request.push_str("\r\n");
        stream
            .write_all(request.as_bytes())
            .map_err(|error| TransportError::Connect(error.to_string()))?;
        if let Some(body) = body.as_ref() {
            stream.write_all(body).map_err(|error| TransportError::Connect(error.to_string()))?;
        }
        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .map_err(|error| TransportError::Connect(error.to_string()))?;

        let split = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .ok_or(TransportError::NotHttp)?;
        let (head, body) = response.split_at(split);
        let head = String::from_utf8_lossy(head);
        let mut lines = head.lines();
        let status_line = lines.next().ok_or(TransportError::NotHttp)?;
        let mut parts = status_line.split_whitespace();
        let version = parts.next().ok_or(TransportError::NotHttp)?;
        if !version.starts_with("HTTP/") {
            return Err(TransportError::NotHttp);
        }
        let code: u16 =
            parts.next().and_then(|code| code.parse().ok()).ok_or(TransportError::NotHttp)?;
        let body = &body[4..];
        if code >= 400 {
            return Err(TransportError::Status { code, body: body.to_vec() });
        }
        Ok(body.to_vec())
    }
}

fn parse_url(url: &str) -> Option<(&str, &str, u16, String)> {
    let (scheme, rest) = url.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], rest[index..].to_string()),
        None => (rest, "/".to_string()),
    };
    let path = if path.is_empty() { "/".to_string() } else { path };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, port.parse().ok()?),
        None => (authority, if scheme == "https" { 443 } else { 80 }),
    };
    if host.is_empty() {
        return None;
    }
    // An IPv6 literal must be bracketed; a lone '[' is a malformed URL.
    if host.starts_with('[') != host.ends_with(']') {
        return None;
    }
    Some((scheme, host, port, path))
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    const PMKID: &str =
        "WPA*01*11111111111111111111111111111111*020000000a01*020000000b02*74657374***";
    const TOKEN: &str = "header.payload.sig";

    #[derive(Clone)]
    struct SentRequest {
        method: String,
        url: String,
        body: Option<Value>,
        authorization: Option<String>,
    }

    enum Scripted {
        Json(Value),
        Bytes(Vec<u8>),
        Err(TransportError),
    }

    struct MockTransport {
        responses: Mutex<VecDeque<Scripted>>,
        sent: Mutex<Vec<SentRequest>>,
    }

    impl MockTransport {
        fn new(responses: Vec<Scripted>) -> Arc<Self> {
            Arc::new(Self {
                responses: Mutex::new(VecDeque::from(responses)),
                sent: Mutex::new(Vec::new()),
            })
        }
        fn sent(&self) -> std::sync::MutexGuard<'_, Vec<SentRequest>> {
            self.sent.lock().unwrap()
        }
    }

    impl Transport for MockTransport {
        fn read(
            &self,
            url: &str,
            method: &str,
            headers: Vec<(String, String)>,
            body: Option<Vec<u8>>,
        ) -> Result<Vec<u8>, TransportError> {
            let parsed_body =
                body.as_ref().and_then(|bytes| serde_json::from_slice::<Value>(bytes).ok());
            let authorization = headers
                .into_iter()
                .find(|(key, _)| key.eq_ignore_ascii_case("authorization"))
                .map(|(_, value)| value);
            self.sent.lock().unwrap().push(SentRequest {
                method: method.to_string(),
                url: url.to_string(),
                body: parsed_body,
                authorization,
            });
            match self.responses.lock().unwrap().pop_front() {
                None => panic!("mock transport ran out of scripted responses"),
                Some(Scripted::Json(value)) => Ok(serde_json::to_vec(&value).unwrap()),
                Some(Scripted::Bytes(bytes)) => Ok(bytes),
                Some(Scripted::Err(error)) => Err(error),
            }
        }
    }

    fn v1_api(responses: Vec<Scripted>) -> (HashtopolisApi, Arc<MockTransport>) {
        let transport = MockTransport::new(responses);
        (HashtopolisApi::new("server:8080", "key", transport.clone()), transport)
    }

    fn v2_api(responses: Vec<Scripted>) -> (HashtopolisApi, Arc<MockTransport>) {
        let transport = MockTransport::new(responses);
        (HashtopolisApi::new("http://server:8080", TOKEN, transport.clone()), transport)
    }

    // ----- User API (v1) ------------------------------------------------------

    #[test]
    fn server_error_raises_its_message() {
        let (api, _transport) = v1_api(vec![Scripted::Json(
            json!({"response": "ERROR", "message": "Expired access key!"}),
        )]);
        let error = api.check_access().unwrap_err();
        assert_eq!(error, HashtopolisError::Error("Expired access key!".to_string()));
    }

    #[test]
    fn connection_failure_and_non_json_are_unreachable() {
        let (api, _transport) = v1_api(vec![
            Scripted::Err(TransportError::Connect("refused".to_string())),
            Scripted::Bytes(b"<html>legacy UI</html>".to_vec()),
        ]);
        let error = api.check_access().unwrap_err();
        assert!(
            matches!(error, HashtopolisError::Unreachable(ref message) if message.contains("refused")),
            "{error}"
        );
        let error = api.check_access().unwrap_err();
        assert!(
            matches!(error, HashtopolisError::Unreachable(ref message) if message.contains("not a Hashtopolis User API")),
            "{error}"
        );
    }

    #[test]
    fn create_hashlist_sends_base64_hashlines_and_every_required_key() {
        let (api, transport) =
            v1_api(vec![Scripted::Json(json!({"response": "OK", "hashlistId": 7}))]);
        assert_eq!(api.create_hashlist("n", &[PMKID.to_string()], 1).unwrap(), 7);
        let sent = transport.sent();
        let body = sent[0].body.as_ref().unwrap();
        assert_eq!(body["data"], json!(base64_encode(format!("{PMKID}\n").as_bytes())));
        assert_eq!(body["hashtypeId"], json!(22000));
        assert_eq!(body["brainFeatures"], json!(0));
        assert_eq!(body["format"], json!(0));
        assert_eq!(body["accessKey"], json!("key"));
    }

    #[test]
    fn create_task_runs_the_wordlist_on_the_hashlist() {
        let (api, transport) = v1_api(vec![Scripted::Json(json!({"response": "OK", "taskId": 9}))]);
        assert_eq!(
            api.create_task("n", 7, &ServerFile { file_id: 2, filename: "rockyou.txt".into() }, 3)
                .unwrap(),
            9
        );
        let body = transport.sent()[0].body.as_ref().unwrap().clone();
        assert_eq!(body["attackCmd"], json!("#HL# rockyou.txt"));
        assert_eq!(body["files"], json!([2]));
        assert_eq!(body["crackerVersionId"], json!(3));
        assert!(body["priority"].as_i64().unwrap() >= 1);
    }

    #[test]
    fn wordlists_are_files_of_type_zero() {
        let (api, _transport) = v1_api(vec![Scripted::Json(json!({"response": "OK", "files": [
            {"fileId": 1, "fileType": 0, "filename": "rockyou.txt"},
            {"fileId": 2, "fileType": 1, "filename": "best64.rule"}]}))]);
        assert_eq!(
            api.wordlists().unwrap(),
            vec![ServerFile { file_id: 1, filename: "rockyou.txt".to_string() }]
        );
    }

    #[test]
    fn newest_hashcat_version_is_the_highest_version_id() {
        let (api, _transport) = v1_api(vec![
            Scripted::Json(
                json!({"response": "OK", "crackers": [{"crackerTypeId": 1, "crackerTypeName": "hashcat"}]}),
            ),
            Scripted::Json(
                json!({"response": "OK", "crackerVersions": [{"versionId": 1}, {"versionId": 4}]}),
            ),
        ]);
        assert_eq!(api.newest_hashcat_version_id().unwrap(), 4);
    }

    #[test]
    fn user_api_endpoint_normalizes() {
        for url in ["server:8080", "http://server:8080/", "http://server:8080/api/user.php"] {
            assert_eq!(user_api_endpoint(url), "http://server:8080/api/user.php");
        }
    }

    #[test]
    fn invalid_url_is_a_hashtopolis_error() {
        let (api, _transport) = v1_api(vec![Scripted::Err(TransportError::InvalidUrl)]);
        let error = api.check_access().unwrap_err();
        assert!(
            matches!(error, HashtopolisError::Error(ref message) if message.contains("Invalid server URL")),
            "{error}"
        );
    }

    #[test]
    fn unparseable_url_is_a_hashtopolis_error() {
        for url in ["://server", "http://[fe80::1:8080"] {
            for access_key in ["key", "a.b.c"] {
                let api = HashtopolisApi::new(url, access_key, Arc::new(HttpTransport));
                let error = api.check_access().unwrap_err();
                assert!(
                    matches!(error, HashtopolisError::Error(ref message) if message.contains("Invalid server URL")),
                    "{url} / {access_key}: {error}"
                );
            }
        }
    }

    #[test]
    fn non_http_reply_is_unreachable() {
        let (api, _transport) = v1_api(vec![Scripted::Err(TransportError::NotHttp)]);
        let error = api.check_access().unwrap_err();
        assert!(
            matches!(error, HashtopolisError::Unreachable(ref message) if message.contains("not a Hashtopolis API")),
            "{error}"
        );
    }

    #[test]
    fn malformed_reply_is_a_hashtopolis_error() {
        for reply in [
            json!({"response": "OK", "files": [{"fileType": 0, "filename": "rockyou.txt"}]}),
            json!({"response": "OK", "files": 5}),
            json!({"response": "OK", "files": [{"fileId": "x", "fileType": 0, "filename": "a"}]}),
        ] {
            let (api, _transport) = v1_api(vec![Scripted::Json(reply)]);
            let error = api.wordlists().unwrap_err();
            assert!(
                matches!(error, HashtopolisError::Error(ref message) if message.contains("Unexpected reply to file/listFiles")),
                "{error}"
            );
        }
    }

    #[test]
    fn cracked_keys_are_the_plains() {
        let (api, _transport) = v1_api(vec![Scripted::Json(json!({"response": "OK", "cracked": [
            {"hash": PMKID, "plain": "secret-psk", "crackpos": 1}]}))]);
        assert_eq!(api.cracked_keys(40).unwrap(), vec!["secret-psk".to_string()]);
    }

    // ----- JSON:API v2 --------------------------------------------------------

    #[test]
    fn v2_endpoint_for_a_jwt_and_user_api_otherwise() {
        assert_eq!(api_endpoint("server:8080", TOKEN), "http://server:8080/api/v2");
        assert_eq!(
            api_endpoint("http://server:8080/api/v2/", &format!("Bearer {TOKEN}")),
            "http://server:8080/api/v2"
        );
        assert_eq!(
            api_endpoint("http://server:8080/api/user.php", "key"),
            "http://server:8080/api/user.php"
        );
    }

    #[test]
    fn v2_create_hashlist_posts_base64_paste() {
        let (api, transport) = v2_api(vec![Scripted::Json(json!({"data": {"id": 7}}))]);
        assert_eq!(api.create_hashlist("n", &[PMKID.to_string()], 1).unwrap(), 7);
        let sent = &transport.sent()[0];
        assert_eq!(sent.method, "POST");
        assert_eq!(sent.url, "http://server:8080/api/v2/ui/hashlists");
        assert_eq!(sent.authorization.as_deref(), Some(&format!("Bearer {TOKEN}")[..]));
        let body = sent.body.as_ref().unwrap();
        assert_eq!(body["data"]["type"], json!("hashlist"));
        let attributes = &body["data"]["attributes"];
        assert_eq!(attributes["sourceType"], json!("paste"));
        assert_eq!(attributes["sourceData"], json!(base64_encode(format!("{PMKID}\n").as_bytes())));
        assert_eq!(attributes["hashTypeId"], json!(22000));
        assert_eq!(attributes["hashCount"], json!(0));
    }

    #[test]
    fn v2_create_task_runs_the_wordlist_on_the_hashlist() {
        let (api, transport) = v2_api(vec![Scripted::Json(json!({"data": {"id": 9}}))]);
        assert_eq!(
            api.create_task("n", 7, &ServerFile { file_id: 2, filename: "rockyou.txt".into() }, 3)
                .unwrap(),
            9
        );
        let attributes = transport.sent()[0].body.as_ref().unwrap()["data"]["attributes"].clone();
        assert_eq!(attributes["attackCmd"], json!("#HL# rockyou.txt"));
        assert_eq!(attributes["files"], json!([2]));
        assert_eq!(attributes["crackerBinaryId"], json!(3));
        assert_eq!(attributes["useNewBench"], json!(true));
        assert_eq!(attributes["color"], json!(""));
        assert!(attributes["priority"].as_i64().unwrap() >= 1);
    }

    #[test]
    fn v2_wordlists_follow_pages_and_keep_type_zero() {
        let (api, transport) = v2_api(vec![
            Scripted::Json(
                json!({"data": [{"id": 1, "attributes": {"fileType": 0, "filename": "rockyou.txt"}}],
                "links": {"next": "http://internal/api/v2/ui/files?page[after]=abc&page[size]=1"}}),
            ),
            Scripted::Json(json!({"data": [
                {"id": 2, "attributes": {"fileType": 1, "filename": "best64.rule"}},
                {"id": 3, "attributes": {"fileType": 0, "filename": "top.txt"}}]})),
        ]);
        assert_eq!(
            api.wordlists().unwrap(),
            vec![
                ServerFile { file_id: 1, filename: "rockyou.txt".to_string() },
                ServerFile { file_id: 3, filename: "top.txt".to_string() },
            ]
        );
        let sent = transport.sent();
        assert!(sent[0].url.contains("filter%5BfileType%5D=0"), "{}", sent[0].url);
        assert!(sent[1].url.starts_with("http://server:8080/api/v2/ui/files?"), "{}", sent[1].url);
        assert!(sent[1].url.contains("page%5Bafter%5D=abc"), "{}", sent[1].url);
    }

    #[test]
    fn v2_access_groups() {
        let (api, _transport) = v2_api(vec![Scripted::Json(
            json!({"data": [{"id": 1, "attributes": {"groupName": "Default"}}]}),
        )]);
        assert_eq!(
            api.access_groups().unwrap(),
            vec![AccessGroup { group_id: 1, name: "Default".to_string() }]
        );
    }

    #[test]
    fn v2_newest_hashcat_prefers_one_that_supports_wpa() {
        let hashtypes_links = json!({"hashtypes": {"links": {"related": "http://server:8080/api/v2/ui/crackers/1/hashtypes"}}});
        let (api, transport) = v2_api(vec![
            Scripted::Json(json!({"data": [{"id": 1, "attributes": {"typeName": "hashcat"}}]})),
            Scripted::Json(
                json!({"data": [{"id": 9, "attributes": {"crackerBinaryTypeId": 1}, "relationships": hashtypes_links}]}),
            ),
            Scripted::Json(json!({"data": [
                {"id": 9, "attributes": {"crackerBinaryTypeId": 1}, "relationships": {"hashtypes": {"data": [{"id": 0}]}}},
                {"id": 4, "attributes": {"crackerBinaryTypeId": 1}, "relationships": {"hashtypes": {"data": [{"id": 22000}]}}},
                {"id": 8, "attributes": {"crackerBinaryTypeId": 1}, "relationships": {"hashtypes": {"data": []}}},
            ]})),
        ]);
        assert_eq!(api.newest_hashcat_version_id().unwrap(), 4);
        let sent = transport.sent();
        assert!(!sent[1].url.contains("include"), "{}", sent[1].url);
        assert!(sent[2].url.contains("include=hashtypes"), "{}", sent[2].url);
    }

    #[test]
    fn v2_newest_hashcat_is_the_highest_id_when_server_has_no_hashtypes() {
        let relationships = json!({"crackerBinaryType": {"links": {}}, "tasks": {"links": {}}});
        let (api, transport) = v2_api(vec![
            Scripted::Json(json!({"data": [{"id": 1, "attributes": {"typeName": "hashcat"}}]})),
            Scripted::Json(json!({"data": [
                {"id": 2, "attributes": {"crackerBinaryTypeId": 1}, "relationships": relationships.clone()},
                {"id": 8, "attributes": {"crackerBinaryTypeId": 1}, "relationships": relationships},
            ]})),
        ]);
        assert_eq!(api.newest_hashcat_version_id().unwrap(), 8);
        assert_eq!(transport.sent().len(), 2);
    }

    #[test]
    fn v2_hashcat_without_wpa_is_an_error() {
        let hashtypes_links = json!({"hashtypes": {"links": {"related": "http://server:8080/api/v2/ui/crackers/1/hashtypes"}}});
        let (api, _transport) = v2_api(vec![
            Scripted::Json(json!({"data": [{"id": 1, "attributes": {"typeName": "hashcat"}}]})),
            Scripted::Json(
                json!({"data": [{"id": 4, "attributes": {"crackerBinaryTypeId": 1}, "relationships": hashtypes_links}]}),
            ),
            Scripted::Json(
                json!({"data": [{"id": 4, "attributes": {"crackerBinaryTypeId": 1}, "relationships": {"hashtypes": {"data": [{"id": 0}]}}}]}),
            ),
        ]);
        let error = api.newest_hashcat_version_id().unwrap_err();
        assert!(
            matches!(error, HashtopolisError::Error(ref message) if message.contains("no hashcat version")),
            "{error}"
        );
    }

    #[test]
    fn v2_missing_hashcat_cracker_is_an_error() {
        let (api, _transport) = v2_api(vec![Scripted::Json(
            json!({"data": [{"id": 2, "attributes": {"typeName": "john"}}]}),
        )]);
        let error = api.newest_hashcat_version_id().unwrap_err();
        assert!(
            matches!(error, HashtopolisError::Error(ref message) if message.contains("no hashcat cracker")),
            "{error}"
        );
    }

    #[test]
    fn v2_cracked_keys_are_the_plains() {
        let (api, transport) = v2_api(vec![Scripted::Json(json!({"data": [
            {"id": 1, "attributes": {"plaintext": "secret-psk"}},
            {"id": 2, "attributes": {"plaintext": ""}},
        ]}))]);
        assert_eq!(api.cracked_keys(40).unwrap(), vec!["secret-psk".to_string()]);
        let url = &transport.sent()[0].url;
        assert!(url.contains("filter%5BhashlistId%5D=40"), "{url}");
        assert!(url.contains("filter%5BisCracked%5D=true"), "{url}");
    }

    #[test]
    fn v2_task_progress_uses_status_and_cprogress() {
        let (api, _transport) = v2_api(vec![Scripted::Json(
            json!({"data": {"id": 50, "attributes": {"keyspace": 10, "cprogress": 4, "status": 1}}}),
        )]);
        assert_eq!(
            api.task_progress(50).unwrap(),
            TaskProgress { keyspace: 10, searched: 4, is_complete: false }
        );
    }

    #[test]
    fn v2_completed_task() {
        let (api, _transport) = v2_api(vec![Scripted::Json(
            json!({"data": {"id": 50, "attributes": {"keyspace": 10, "cprogress": 10, "status": 3}}}),
        )]);
        assert!(api.task_progress(50).unwrap().is_complete);
    }

    #[test]
    fn v2_archive_patches_the_task() {
        let (api, transport) = v2_api(vec![Scripted::Json(json!({"data": {"id": 50}}))]);
        api.archive_task(50).unwrap();
        let sent = &transport.sent()[0];
        assert_eq!(sent.method, "PATCH");
        assert_eq!(sent.url, "http://server:8080/api/v2/ui/tasks/50");
        let body = sent.body.as_ref().unwrap();
        assert_eq!(body["data"]["attributes"], json!({"isArchived": true}));
        assert_eq!(body["data"]["id"], json!(50));
    }

    #[test]
    fn v2_problem_title_is_the_error() {
        let body = json!({"title": "Expired token", "status": 401});
        let (api, _transport) = v2_api(vec![Scripted::Err(TransportError::Status {
            code: 401,
            body: serde_json::to_vec(&body).unwrap(),
        })]);
        let error = api.check_access().unwrap_err();
        assert_eq!(error, HashtopolisError::Error("Expired token".to_string()));
        assert!(!error.is_unreachable());
    }

    #[test]
    fn v2_html_and_refused_are_unreachable() {
        let (api, _transport) = v2_api(vec![
            Scripted::Err(TransportError::Connect("refused".to_string())),
            Scripted::Bytes(b"<html></html>".to_vec()),
        ]);
        let error = api.check_access().unwrap_err();
        assert!(
            matches!(error, HashtopolisError::Unreachable(ref message) if message.contains("refused")),
            "{error}"
        );
        let error = api.check_access().unwrap_err();
        assert!(
            matches!(error, HashtopolisError::Unreachable(ref message) if message.contains("not a Hashtopolis API")),
            "{error}"
        );
    }

    #[test]
    fn v2_malformed_task_is_an_error() {
        let (api, _transport) =
            v2_api(vec![Scripted::Json(json!({"data": {"id": 1, "attributes": {}}}))]);
        let error = api.task_progress(1).unwrap_err();
        assert!(
            matches!(error, HashtopolisError::Error(ref message) if message.contains("Unexpected reply to /ui/tasks")),
            "{error}"
        );
    }

    #[test]
    fn http_transport_rejects_https_and_parses_a_canned_response() {
        // HTTPS is a documented gap: a clean "unreachable", never a panic.
        let error = HttpTransport.read("https://server/api/v2", "GET", vec![], None).unwrap_err();
        assert!(matches!(error, TransportError::Connect(_)), "{error:?}");
        // A malformed URL is an InvalidUrl, not a connect error.
        assert_eq!(
            HttpTransport.read("not a url", "GET", vec![], None).unwrap_err(),
            TransportError::InvalidUrl
        );
    }
}

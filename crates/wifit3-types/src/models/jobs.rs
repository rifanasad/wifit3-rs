//! Job and tool-result records, mirrored from `wifit3.models.jobs`.

use std::collections::BTreeMap;
use std::fmt;

use crate::error::{Result, Wifit3Error};

/// Tool identifiers persisted in jobs.json.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ToolName {
    CpuCrack,
    SaeCpuCrack,
    Hashcat,
    Hashtopolis,
}

impl ToolName {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CpuCrack => "cpu_crack",
            Self::SaeCpuCrack => "sae_cpu_crack",
            Self::Hashcat => "hashcat",
            Self::Hashtopolis => "hashtopolis",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "cpu_crack" => Some(Self::CpuCrack),
            "sae_cpu_crack" => Some(Self::SaeCpuCrack),
            "hashcat" => Some(Self::Hashcat),
            "hashtopolis" => Some(Self::Hashtopolis),
            _ => None,
        }
    }
}

impl fmt::Display for ToolName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Tool capability bitmask (`IntFlag` in the baseline).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ToolCapability(u8);

impl ToolCapability {
    pub const NONE: Self = Self(0);
    pub const KILLABLE: Self = Self(1);
    pub const SINGLETON: Self = Self(2);
    pub const ADOPTABLE: Self = Self(4);

    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn from_bits_lossy(bits: u8) -> Self {
        Self(bits)
    }

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl std::ops::BitOr for ToolCapability {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}

impl std::ops::BitOrAssign for ToolCapability {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// What a job accepts right now; derived on every poll, never persisted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct JobAction(u8);

impl JobAction {
    pub const NONE: Self = Self(0);
    pub const STOP: Self = Self(1);
    pub const SKIP: Self = Self(2);
    pub const CLEAR: Self = Self(4);
    pub const PAUSE: Self = Self(8);
    pub const RESUME: Self = Self(16);

    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn from_bits_lossy(bits: u8) -> Self {
        Self(bits)
    }

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Python `IntFlag.name`: `NONE`, or names joined with `|` in flag order.
    pub fn name(self) -> String {
        if self.0 == 0 {
            return "NONE".to_string();
        }
        let flags = [
            (Self::STOP, "STOP"),
            (Self::SKIP, "SKIP"),
            (Self::CLEAR, "CLEAR"),
            (Self::PAUSE, "PAUSE"),
            (Self::RESUME, "RESUME"),
        ];
        let mut parts: Vec<&str> = Vec::new();
        for (flag, label) in flags {
            if self.0 & flag.0 != 0 {
                parts.push(label);
            }
        }
        if parts.is_empty() { self.0.to_string() } else { parts.join("|") }
    }
}

impl std::ops::BitOr for JobAction {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}

impl std::ops::BitOrAssign for JobAction {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// Persisted job lifecycle status (`ToolStatus`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ToolStatus {
    Queued,
    Running,
    Success,
    Failure,
    Error,
    Stopped,
}

impl ToolStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "QUEUED",
            Self::Running => "RUNNING",
            Self::Success => "SUCCESS",
            Self::Failure => "FAILURE",
            Self::Error => "ERROR",
            Self::Stopped => "STOPPED",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "QUEUED" => Some(Self::Queued),
            "RUNNING" => Some(Self::Running),
            "SUCCESS" => Some(Self::Success),
            "FAILURE" => Some(Self::Failure),
            "ERROR" => Some(Self::Error),
            "STOPPED" => Some(Self::Stopped),
            _ => None,
        }
    }
}

impl fmt::Display for ToolStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Minimal JSON-shaped value used by persisted job records (`config`/`tool_state`).
#[derive(Debug, Clone, PartialEq)]
pub enum JobValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<JobValue>),
    Object(BTreeMap<String, JobValue>),
}

impl JobValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(value) => Some(value),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(value) => Some(*value),
            Self::Float(value) if value.fract() == 0.0 => Some(*value as i64),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Float(value) => Some(*value),
            Self::Int(value) => Some(*value as f64),
            _ => None,
        }
    }
}

impl From<&str> for JobValue {
    fn from(value: &str) -> Self {
        Self::String(value.to_string())
    }
}

impl From<String> for JobValue {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl From<bool> for JobValue {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<i64> for JobValue {
    fn from(value: i64) -> Self {
        Self::Int(value)
    }
}

impl From<f64> for JobValue {
    fn from(value: f64) -> Self {
        Self::Float(value)
    }
}

/// Schema for jobs.json persistence (`JobState` in the baseline).
#[derive(Debug, Clone, PartialEq)]
pub struct JobRecord {
    pub job_id: String,
    pub tool_name: String,
    pub capture_path: String,
    pub hashlines_path: String,
    pub status: ToolStatus,
    pub progress_msg: String,
    pub display_name: String,
    pub percent: Option<f64>,
    pub detail: String,
    pub key: Option<String>,
    pub auto_crack: bool,
    pub pid: Option<u32>,
    pub log_path: Option<String>,
    pub api_id: Option<String>,
    pub config: BTreeMap<String, JobValue>,
    pub tool_state: BTreeMap<String, JobValue>,
    pub actions: JobAction,
}

/// Baseline class name.
pub type JobState = JobRecord;

fn field_string(data: &BTreeMap<String, JobValue>, key: &str) -> Option<String> {
    data.get(key).and_then(JobValue::as_str).map(str::to_string)
}

impl JobRecord {
    pub fn new(
        job_id: impl Into<String>,
        tool_name: impl Into<String>,
        capture_path: impl Into<String>,
        hashlines_path: impl Into<String>,
        status: ToolStatus,
        progress_msg: impl Into<String>,
    ) -> Self {
        Self {
            job_id: job_id.into(),
            tool_name: tool_name.into(),
            capture_path: capture_path.into(),
            hashlines_path: hashlines_path.into(),
            status,
            progress_msg: progress_msg.into(),
            display_name: "Unknown Job".to_string(),
            percent: None,
            detail: String::new(),
            key: None,
            auto_crack: false,
            pid: None,
            log_path: None,
            api_id: None,
            config: BTreeMap::new(),
            tool_state: BTreeMap::new(),
            actions: JobAction::NONE,
        }
    }

    /// Persisted form: status string, `actions` omitted.
    pub fn to_record(&self) -> BTreeMap<String, JobValue> {
        let mut data = BTreeMap::new();
        data.insert("job_id".to_string(), self.job_id.clone().into());
        data.insert("tool_name".to_string(), self.tool_name.clone().into());
        data.insert("capture_path".to_string(), self.capture_path.clone().into());
        data.insert("hashlines_path".to_string(), self.hashlines_path.clone().into());
        data.insert("status".to_string(), self.status.as_str().into());
        data.insert("progress_msg".to_string(), self.progress_msg.clone().into());
        data.insert("display_name".to_string(), self.display_name.clone().into());
        data.insert(
            "percent".to_string(),
            self.percent.map(JobValue::Float).unwrap_or(JobValue::Null),
        );
        data.insert("detail".to_string(), self.detail.clone().into());
        data.insert(
            "key".to_string(),
            self.key.clone().map(JobValue::String).unwrap_or(JobValue::Null),
        );
        data.insert("auto_crack".to_string(), self.auto_crack.into());
        data.insert(
            "pid".to_string(),
            self.pid.map(|v| JobValue::Int(i64::from(v))).unwrap_or(JobValue::Null),
        );
        data.insert(
            "log_path".to_string(),
            self.log_path.clone().map(JobValue::String).unwrap_or(JobValue::Null),
        );
        data.insert(
            "api_id".to_string(),
            self.api_id.clone().map(JobValue::String).unwrap_or(JobValue::Null),
        );
        data.insert("config".to_string(), JobValue::Object(self.config.clone()));
        data.insert("tool_state".to_string(), JobValue::Object(self.tool_state.clone()));
        data
    }

    /// Build a job from persisted form, ignoring unknown keys.
    pub fn from_record(data: &BTreeMap<String, JobValue>) -> Result<Self> {
        let missing = |name: &str| {
            Wifit3Error::Message(format!("job record is missing required field {name}"))
        };
        let job_id = field_string(data, "job_id").ok_or_else(|| missing("job_id"))?;
        let tool_name = field_string(data, "tool_name").ok_or_else(|| missing("tool_name"))?;
        let capture_path =
            field_string(data, "capture_path").ok_or_else(|| missing("capture_path"))?;
        let status_text = field_string(data, "status").ok_or_else(|| missing("status"))?;
        let status = ToolStatus::parse(&status_text)
            .ok_or_else(|| Wifit3Error::Message(format!("unknown job status: {status_text}")))?;
        let progress_msg =
            field_string(data, "progress_msg").ok_or_else(|| missing("progress_msg"))?;
        let hashlines_path =
            field_string(data, "hashlines_path").unwrap_or_else(|| capture_path.clone());
        let display_name =
            field_string(data, "display_name").unwrap_or_else(|| "Unknown Job".to_string());
        let mut auto_crack = data.get("auto_crack").and_then(JobValue::as_bool).unwrap_or(false);
        if !data.contains_key("auto_crack") {
            if let Some(legacy) = data.get("automatic").and_then(JobValue::as_bool) {
                auto_crack = legacy;
            }
        }
        let config = match data.get("config") {
            Some(JobValue::Object(map)) => map.clone(),
            _ => BTreeMap::new(),
        };
        let tool_state = match data.get("tool_state") {
            Some(JobValue::Object(map)) => map.clone(),
            _ => BTreeMap::new(),
        };
        let pid = match data.get("pid") {
            Some(JobValue::Null) | None => None,
            Some(value) => {
                let raw = value.as_i64().ok_or_else(|| {
                    Wifit3Error::Message("job pid must be an integer".to_string())
                })?;
                let pid = u32::try_from(raw).map_err(|_| {
                    Wifit3Error::Message(format!("job pid out of range: {raw}"))
                })?;
                Some(pid)
            }
        };
        Ok(Self {
            job_id,
            tool_name,
            capture_path,
            hashlines_path,
            status,
            progress_msg,
            display_name,
            percent: data.get("percent").and_then(JobValue::as_f64),
            detail: field_string(data, "detail").unwrap_or_default(),
            key: field_string(data, "key"),
            auto_crack,
            pid,
            log_path: field_string(data, "log_path"),
            api_id: field_string(data, "api_id"),
            config,
            tool_state,
            actions: JobAction::NONE,
        })
    }
}

/// Result of one tool poll (`JobProgress` in the plan).
#[derive(Debug, Clone, PartialEq)]
pub struct JobProgress {
    pub status: ToolStatus,
    pub value: Option<String>,
    pub percent: Option<f64>,
    pub detail: String,
    pub keys: Vec<String>,
    pub actions: JobAction,
}

/// Baseline class name.
pub type ToolResult = JobProgress;

fn python_repr_str(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for character in value.chars() {
        match character {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

fn python_repr_keys(keys: &[String]) -> String {
    if keys.is_empty() {
        return "()".to_string();
    }
    let mut out = String::from("(");
    for (index, key) in keys.iter().enumerate() {
        if index > 0 {
            out.push_str(", ");
        }
        out.push_str(&python_repr_str(key));
    }
    if keys.len() == 1 {
        out.push(',');
    }
    out.push(')');
    out
}

fn python_float(value: f64) -> String {
    if value.is_nan() {
        return "nan".to_string();
    }
    if value.is_infinite() {
        return if value.is_sign_negative() { "-inf".to_string() } else { "inf".to_string() };
    }
    let text = format!("{value}");
    if text.contains('.') || text.contains('e') || text.contains('E') {
        text
    } else {
        format!("{text}.0")
    }
}

impl JobProgress {
    pub fn new(status: ToolStatus) -> Self {
        Self {
            status,
            value: None,
            percent: None,
            detail: String::new(),
            keys: Vec::new(),
            actions: JobAction::NONE,
        }
    }
}

impl fmt::Display for JobProgress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = self.value.as_deref().unwrap_or("None");
        let percent = self.percent.map(python_float).unwrap_or_else(|| "None".to_string());
        write!(
            f,
            "status={}, value={}, percent={}, detail={}, keys={}, actions={}",
            self.status.as_str(),
            value,
            percent,
            self.detail,
            python_repr_keys(&self.keys),
            self.actions.name(),
        )
    }
}

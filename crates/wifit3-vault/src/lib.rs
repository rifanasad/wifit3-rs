//! Vault and job domain types frozen from `wifit3.models` and the persisted
//! `jobs.json` schema.
//!
//! Phase 1 ships the string-exact enums and the v1 job record shape so later
//! phases can add JSON persistence, the vault index and tool adapters without
//! changing the on-disk vocabulary. No capture parsing or cracking runs here.

use std::str::FromStr;

use wifit3_types::Wifit3Error;

pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// Explicit schema version for the Rust job record; `jobs.json` itself stays
/// field-compatible with the Python baseline `JobState`.
pub const JOB_RECORD_SCHEMA_VERSION: u32 = 1;

/// Persisted field names of one `jobs.json` entry, in baseline `asdict` order.
/// `actions` is derived on every poll and deliberately absent.
pub const JOB_PERSISTED_FIELDS: &[&str] = &[
    "job_id",
    "tool_name",
    "capture_path",
    "hashlines_path",
    "status",
    "progress_msg",
    "display_name",
    "percent",
    "detail",
    "key",
    "auto_crack",
    "pid",
    "log_path",
    "api_id",
    "config",
    "tool_state",
];

pub const DEFAULT_DISPLAY_NAME: &str = "Unknown Job";

/// Kind of a saved capture artifact (`wifit3.models.access_point.CaptureType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CaptureType {
    Hs,
    Pmkid,
    Sae,
    Wep,
    WpsPin,
    WpsPbc,
    WpaPsk,
}

impl CaptureType {
    pub const ALL: &'static [CaptureType] = &[
        CaptureType::Hs,
        CaptureType::Pmkid,
        CaptureType::Sae,
        CaptureType::Wep,
        CaptureType::WpsPin,
        CaptureType::WpsPbc,
        CaptureType::WpaPsk,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            CaptureType::Hs => "HS",
            CaptureType::Pmkid => "PMKID",
            CaptureType::Sae => "SAE",
            CaptureType::Wep => "WEP",
            CaptureType::WpsPin => "WPS_PIN",
            CaptureType::WpsPbc => "WPS_PBC",
            CaptureType::WpaPsk => "WPA_PSK",
        }
    }

    /// Kinds whose value is a WPA PSK.
    pub fn is_psk_capture(self) -> bool {
        matches!(self, CaptureType::WpaPsk | CaptureType::WpsPin | CaptureType::WpsPbc)
    }

    /// Kinds that are crackable as `.hc22000`.
    pub fn is_hashline_capture(self) -> bool {
        matches!(self, CaptureType::Hs | CaptureType::Pmkid)
    }
}

impl FromStr for CaptureType {
    type Err = Wifit3Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        CaptureType::ALL
            .iter()
            .copied()
            .find(|kind| kind.as_str() == s)
            .ok_or_else(|| Wifit3Error::Message(format!("invalid capture type: {s}")))
    }
}

/// Derived per-AP password status (`persist.ap_state.PasswordStatus`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PasswordStatus {
    Current,
    NotVerified,
    Stale,
    NotCracked,
}

impl PasswordStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            PasswordStatus::Current => "CURRENT PASSWORD",
            PasswordStatus::NotVerified => "NOT VERIFIED",
            PasswordStatus::Stale => "STALE PASSWORD",
            PasswordStatus::NotCracked => "NOT CRACKED",
        }
    }
}

/// Cracking tool names; the string values are persisted in `jobs.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ToolName {
    CpuCrack,
    SaeCpuCrack,
    Hashcat,
    Hashtopolis,
}

impl ToolName {
    pub const ALL: &'static [ToolName] = &[
        ToolName::CpuCrack,
        ToolName::SaeCpuCrack,
        ToolName::Hashcat,
        ToolName::Hashtopolis,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ToolName::CpuCrack => "cpu_crack",
            ToolName::SaeCpuCrack => "sae_cpu_crack",
            ToolName::Hashcat => "hashcat",
            ToolName::Hashtopolis => "hashtopolis",
        }
    }

    /// True for integrations that need an external program the one-binary build
    /// does not embed. Their absence must degrade gracefully in the UI.
    pub fn requires_external_program(self) -> bool {
        matches!(self, ToolName::Hashcat | ToolName::Hashtopolis)
    }
}

impl FromStr for ToolName {
    type Err = Wifit3Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        ToolName::ALL
            .iter()
            .copied()
            .find(|tool| tool.as_str() == s)
            .ok_or_else(|| Wifit3Error::Message(format!("invalid tool name: {s}")))
    }
}

/// Job lifecycle states persisted in `jobs.json` (`models.jobs.ToolStatus`).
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
    pub const ALL: &'static [ToolStatus] = &[
        ToolStatus::Queued,
        ToolStatus::Running,
        ToolStatus::Success,
        ToolStatus::Failure,
        ToolStatus::Error,
        ToolStatus::Stopped,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ToolStatus::Queued => "QUEUED",
            ToolStatus::Running => "RUNNING",
            ToolStatus::Success => "SUCCESS",
            ToolStatus::Failure => "FAILURE",
            ToolStatus::Error => "ERROR",
            ToolStatus::Stopped => "STOPPED",
        }
    }

    pub fn is_terminal(self) -> bool {
        !matches!(self, ToolStatus::Queued | ToolStatus::Running)
    }
}

impl FromStr for ToolStatus {
    type Err = Wifit3Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        ToolStatus::ALL
            .iter()
            .copied()
            .find(|status| status.as_str() == s)
            .ok_or_else(|| Wifit3Error::Message(format!("invalid tool status: {s}")))
    }
}

/// One persisted job, matching the baseline `JobState` fields. Optional fields
/// stay `Option` so JSON `null` and absence both round-trip as `None`.
#[derive(Debug, Clone, PartialEq)]
pub struct JobRecordV1 {
    pub schema_version: u32,
    pub job_id: String,
    pub tool_name: ToolName,
    pub capture_path: String,
    pub hashlines_path: String,
    pub status: ToolStatus,
    pub progress_msg: String,
    pub display_name: String,
    pub percent: Option<f64>,
    pub detail: String,
    pub key: Option<String>,
    pub auto_crack: bool,
    pub pid: Option<i64>,
    pub log_path: Option<String>,
    pub api_id: Option<String>,
    pub config_json: String,
    pub tool_state_json: String,
}

impl JobRecordV1 {
    /// New queued job for `capture_path`; older files that lack
    /// `hashlines_path` default it to `capture_path`, as the baseline does.
    pub fn new(job_id: &str, tool_name: ToolName, capture_path: &str) -> Self {
        Self {
            schema_version: JOB_RECORD_SCHEMA_VERSION,
            job_id: job_id.to_string(),
            tool_name,
            capture_path: capture_path.to_string(),
            hashlines_path: capture_path.to_string(),
            status: ToolStatus::Queued,
            progress_msg: String::new(),
            display_name: DEFAULT_DISPLAY_NAME.to_string(),
            percent: None,
            detail: String::new(),
            key: None,
            auto_crack: false,
            pid: None,
            log_path: None,
            api_id: None,
            config_json: "{}".to_string(),
            tool_state_json: "{}".to_string(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.job_id.is_empty() {
            return Err("job_id is empty".to_string());
        }
        if self.capture_path.is_empty() {
            return Err("capture_path is empty".to_string());
        }
        if self.hashlines_path.is_empty() {
            return Err("hashlines_path is empty".to_string());
        }
        if self.display_name.is_empty() {
            return Err("display_name is empty".to_string());
        }
        if self.schema_version != JOB_RECORD_SCHEMA_VERSION {
            return Err(format!("unsupported job schema version {}", self.schema_version));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_type_strings_match_baseline() {
        let expected = ["HS", "PMKID", "SAE", "WEP", "WPS_PIN", "WPS_PBC", "WPA_PSK"];
        let actual: Vec<&str> = CaptureType::ALL.iter().map(|c| c.as_str()).collect();
        assert_eq!(actual, expected);
        for kind in CaptureType::ALL {
            assert_eq!(kind.as_str().parse::<CaptureType>().expect("roundtrip"), *kind);
        }
        assert!("hs".parse::<CaptureType>().is_err());
        assert!(CaptureType::WpaPsk.is_psk_capture());
        assert!(CaptureType::WpsPin.is_psk_capture());
        assert!(!CaptureType::Wep.is_psk_capture());
        assert!(CaptureType::Hs.is_hashline_capture());
        assert!(CaptureType::Pmkid.is_hashline_capture());
        assert!(!CaptureType::Sae.is_hashline_capture());
    }

    #[test]
    fn password_status_strings_match_baseline() {
        assert_eq!(PasswordStatus::Current.as_str(), "CURRENT PASSWORD");
        assert_eq!(PasswordStatus::NotVerified.as_str(), "NOT VERIFIED");
        assert_eq!(PasswordStatus::Stale.as_str(), "STALE PASSWORD");
        assert_eq!(PasswordStatus::NotCracked.as_str(), "NOT CRACKED");
    }

    #[test]
    fn tool_names_and_statuses_roundtrip() {
        let tools = ["cpu_crack", "sae_cpu_crack", "hashcat", "hashtopolis"];
        let parsed: Vec<ToolName> = tools.iter().map(|t| t.parse().expect("tool")).collect();
        assert_eq!(parsed, ToolName::ALL.to_vec());
        assert!(!ToolName::CpuCrack.requires_external_program());
        assert!(ToolName::Hashcat.requires_external_program());
        assert!(ToolName::Hashtopolis.requires_external_program());
        assert!("CPU_CRACK".parse::<ToolName>().is_err());
        let statuses = ["QUEUED", "RUNNING", "SUCCESS", "FAILURE", "ERROR", "STOPPED"];
        let parsed: Vec<ToolStatus> = statuses.iter().map(|s| s.parse().expect("status")).collect();
        assert_eq!(parsed, ToolStatus::ALL.to_vec());
        assert!(!ToolStatus::Queued.is_terminal());
        assert!(!ToolStatus::Running.is_terminal());
        assert!(ToolStatus::Success.is_terminal());
        assert!(ToolStatus::Stopped.is_terminal());
        assert!("running".parse::<ToolStatus>().is_err());
        assert!("DONE".parse::<ToolStatus>().is_err());
    }

    #[test]
    fn job_record_defaults_match_job_state_from_dict() {
        let mut job = JobRecordV1::new("cpu_crack_aabbcc_1", ToolName::CpuCrack, "captures/x.pcap");
        assert_eq!(job.schema_version, 1);
        assert_eq!(job.hashlines_path, "captures/x.pcap");
        assert_eq!(job.status, ToolStatus::Queued);
        assert_eq!(job.display_name, "Unknown Job");
        assert_eq!(job.config_json, "{}");
        assert_eq!(job.tool_state_json, "{}");
        assert!(job.validate().is_ok());
        assert!(JOB_PERSISTED_FIELDS.contains(&"auto_crack"));
        assert!(!JOB_PERSISTED_FIELDS.contains(&"actions"));
        job.display_name = "Hashcat (ASUS)".to_string();
        job.status = ToolStatus::Running;
        assert!(job.validate().is_ok());
        job.job_id.clear();
        assert!(job.validate().is_err());
    }
}

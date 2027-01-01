use super::*;
use wifit3_types::{CaptureType, displayable_ssid};

pub const ADD_TITLE: &str = "Add Credential";
#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
pub const ADD_NETWORK: &str = "Network";
#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
pub const ADD_BSSID: &str = "BSSID";
#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
pub const ADD_KIND: &str = "Credential type";
#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
pub const ADD_CREDENTIAL: &str = "Credential";
#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
pub const ADD_CANCEL: &str = "Cancel";
#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
pub const ADD_CONFIRM: &str = "Add";
#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
pub const ADD_SSID_PLACEHOLDER: &str = "SSID";
#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
pub const ADD_BSSID_PLACEHOLDER: &str = "aa:bb:cc:dd:ee:ff";

pub const IMPORT_TITLE: &str = "Vault: Import results";
#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
pub const IMPORT_OK: &str = "OK";
pub const CONFIRM_NO: &str = "No";
#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
pub const CONFIRM_YES: &str = "Yes";

pub const PLACEHOLDER_WPA_PSK: &str = "8-63 character passphrase or 64 hex digits";
pub const PLACEHOLDER_WPS_PIN: &str = "4 or 8 digit PIN";
pub const PLACEHOLDER_WEP: &str = "5/13 ASCII characters or 10/26 hex digits";

#[derive(Debug, Clone)]
pub struct AddCredentialModal {
    ssid: String,
    bssid: String,
    locked_ssid: Option<Vec<u8>>,
    kind: CaptureType,
    value: String,
    status: String,
    dismissed: Option<ManualCredential>,
}

impl AddCredentialModal {
    pub fn new(ssid: &str, bssid: &str, ssid_bytes: Option<&[u8]>) -> Self {
        let locked =
            ssid_bytes.filter(|bytes| bytes != &ssid.as_bytes()).map(|bytes| bytes.to_vec());
        Self {
            ssid: ssid.to_string(),
            bssid: bssid.to_string(),
            locked_ssid: locked,
            kind: CaptureType::WpaPsk,
            value: String::new(),
            status: String::new(),
            dismissed: None,
        }
    }

    pub fn title(&self) -> &'static str {
        ADD_TITLE
    }

    pub fn ssid_input(&self) -> String {
        match &self.locked_ssid {
            Some(bytes) => displayable_ssid(bytes),
            None => self.ssid.clone(),
        }
    }

    pub fn ssid_locked(&self) -> bool {
        self.locked_ssid.is_some()
    }

    pub fn set_ssid(&mut self, ssid: &str) {
        if self.locked_ssid.is_none() {
            self.ssid = ssid.to_string();
        }
    }

    pub fn bssid_input(&mut self, bssid: &str) {
        self.bssid = bssid.to_string();
    }

    pub fn bssid(&self) -> &str {
        &self.bssid
    }

    pub fn kind(&self) -> CaptureType {
        self.kind
    }

    pub fn set_kind(&mut self, kind: CaptureType) {
        self.kind = kind;
    }

    pub fn placeholder(&self) -> &'static str {
        placeholder_for(self.kind)
    }

    pub fn set_value(&mut self, value: &str) {
        self.value = value.to_string();
    }

    pub fn value(&self) -> &str {
        &self.value
    }

    pub fn status(&self) -> &str {
        &self.status
    }

    pub fn dismissed(&self) -> Option<&ManualCredential> {
        self.dismissed.as_ref()
    }

    /// Submit the dialog; on error the status line is set and `None` returned.
    pub fn submit(&mut self) -> Option<ManualCredential> {
        let (ssid, ssid_bytes) = match &self.locked_ssid {
            Some(bytes) => (self.ssid.clone(), bytes.clone()),
            None => {
                let ssid = self.ssid.trim().to_string();
                let bytes = ssid.as_bytes().to_vec();
                (ssid, bytes)
            }
        };
        let bssid = self.bssid.trim().to_lowercase();
        if let Some(error) = credential_error(&ssid_bytes, &bssid, self.kind, &self.value) {
            self.status = error.to_string();
            return None;
        }
        let credential = ManualCredential {
            kind: self.kind,
            ssid,
            bssid,
            value: self.value.clone(),
            ssid_bytes: Some(ssid_bytes),
        };
        self.dismissed = Some(credential.clone());
        Some(credential)
    }

    pub fn cancel(&mut self) {
        self.dismissed = None;
    }
}

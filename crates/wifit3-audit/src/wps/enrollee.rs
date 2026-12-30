//! `WpsEnrollee`: the enrollee-side WSC state machine, for PBC capture
//! (`campaigns/wps/enrollee.py`).
//!
//! When someone presses an AP's WPS button it becomes the **Registrar** and
//! hands the network credential to any **Enrollee** that completes WSC within
//! the ~120 s walk window. We play that enrollee: the message polarity is the
//! mirror of the PIN attack (we build M1/M3/M5/M7, the AP sends
//! WSC_Start/M2/M4/M6/M8), and the **PSK arrives in M8's Credential**.
//!
//! PBC has no secret: the device password is the public constant
//! [`PBC_PASSWORD`](wifit3_protocol::wsc::PBC_PASSWORD), so both sides derive
//! the same PSK1/PSK2 and our E-hashes verify. The exchange's confidentiality
//! rests entirely on the DH key, which is why this must be active: a passive
//! capture can't derive it.
//!
//! Transport-agnostic (same send/recv contract as [`WpsRegistrar`]); the live
//! adapter and the in-process fake-registrar test both satisfy it.
//!
//! Typed differences from the baseline (plan §41.9):
//! - the process-global `UUID_E` becomes [`uuid_e`] backed by a `OnceLock`;
//! - the baseline's `finally` teardown becomes an explicit [`WpsEnrollee::run`]
//!   epilogue (same NACK-then-wait-for-EAP-Failure sequence, `io::Error`s from
//!   the teardown logged at debug instead of swallowing an exception);
//! - the test-patched module-level `eapol_start_wait` becomes the
//!   [`WpsEnrollee::with_eapol_open_wait`] builder;
//! - ported from the live project HEAD (`9f018fe2`), which postdates the audit
//!   baseline `64be4a3e`: the trace lines are plain `[WPS] …` text (the pinned
//!   baseline's treelog markup was dropped upstream), the deauth detail reads
//!   `deauth (<reason>)`, and upstream dropped the M6/M8-before-keys guards as
//!   unreachable — Rust keeps them as non-panicking `PROTO_ERROR` equivalents,
//!   since `Option` cannot flow into the builders as `None`.

use std::collections::HashSet;
use std::io;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use wifit3_crypto::dh::{DhError, dh_generate_keypair, dh_shared_secret, os_random};
use wifit3_crypto::wsc::{derive_keys, derive_psk};
use wifit3_crypto::{AUTHKEY_LEN, KEYWRAPKEY_LEN, NONCE_LEN, SECRET_NONCE_LEN};
use wifit3_protocol::eapol::LLC_SNAP_EAPOL;
use wifit3_protocol::wsc::{
    ATTR_CONFIG_ERROR, ATTR_ENCR_SETTINGS, ATTR_PUBLIC_KEY, ATTR_REGISTRAR_NONCE,
    DEV_PW_PUSHBUTTON, ENROLLEE_IDENTITY, PBC_PASSWORD, WPS_M2, WPS_M2D, WPS_M4, WPS_M6, WPS_M8,
    WPS_WSC_NACK, WSC_DONE, WSC_MSG, WSC_NACK, WSC_START, build_data_frame, build_m1,
    build_m3_enrollee, build_m5_enrollee, build_m7_enrollee, build_wsc_done, build_wsc_nack,
    eap_identity_response, eap_wsc_response, eapol_start, extract_m8_credentials, parse_rx_frame,
    rf_band_for_channel,
};
use wifit3_types::text::displayable_ssid;
use wifit3_wireless::station::WpsTransport;

use crate::wps::registrar::{
    AttemptOutcome, PinResult, config_error_name, describe_frame, disassoc_reason, eapol_start_wait,
};

/// One per process: an AP counts a second UUID-E inside the walk window as a
/// PBC overlap and refuses every enrollee until its button is pressed again
/// (hostapd wps_registrar.c).
static UUID_E: OnceLock<[u8; 16]> = OnceLock::new();

/// The process-global enrollee UUID (`UUID_E`).
pub fn uuid_e() -> [u8; 16] {
    *UUID_E.get_or_init(|| {
        let random = os_random(16).expect("UUID entropy unavailable");
        random.try_into().expect("16-byte UUID")
    })
}

fn contains_eapol(frame: &[u8]) -> bool {
    frame.windows(LLC_SNAP_EAPOL.len()).any(|window| window == LLC_SNAP_EAPOL)
}

fn proto_pbc(detail: &str) -> AttemptOutcome {
    AttemptOutcome {
        result: PinResult::ProtoError,
        pin: "<PBC>".to_string(),
        detail: detail.to_string(),
        ..AttemptOutcome::default()
    }
}

/// The enrollee side of one PBC capture attempt.
pub struct WpsEnrollee<T: WpsTransport> {
    transport: T,
    bssid: Vec<u8>,
    our_mac: Vec<u8>,
    rf_bands: u8,
    wsc_2_0: bool,
    msg_timeout: Duration,
    eapol_start_timeout: Duration,
    overall_timeout: Duration,
    max_resends: usize,
    tx_ack: bool,
    ack_resends: usize,
    eapol_open_wait: Duration,
    should_stop: Box<dyn Fn() -> bool>,
    log: Box<dyn FnMut(String)>,
    // Per-run state the teardown epilogue needs.
    last_1x_frame: Option<Vec<u8>>,
    request_answered: bool,
    sent_done: bool,
    sent_m1: bool,
    last_eap_id: Option<u8>,
    nonce_e: Vec<u8>,
    nonce_r: Option<Vec<u8>>,
}

impl<T: WpsTransport> WpsEnrollee<T> {
    pub fn new(transport: T, bssid: &[u8], our_mac: &[u8], channel: u8, wsc_2_0: bool) -> Self {
        Self {
            transport,
            bssid: bssid.to_vec(),
            our_mac: our_mac.to_vec(),
            rf_bands: rf_band_for_channel(i32::from(channel)),
            wsc_2_0,
            msg_timeout: Duration::from_secs_f64(5.0),
            eapol_start_timeout: Duration::from_secs(2),
            overall_timeout: Duration::from_secs(30),
            max_resends: 2,
            tx_ack: false,
            ack_resends: 0,
            eapol_open_wait: eapol_start_wait(wsc_2_0),
            // Polled before each blocking recv so a user Stop aborts within one
            // msg_timeout.
            should_stop: Box::new(|| false),
            log: Box::new(|message| tracing::debug!("{message}")),
            last_1x_frame: None,
            request_answered: true,
            sent_done: false,
            sent_m1: false,
            last_eap_id: None,
            nonce_e: Vec::new(),
            nonce_r: None,
        }
    }

    /// Per-message receive window override (the baseline's `msg_timeout`).
    pub fn with_msg_timeout(mut self, timeout: Duration) -> Self {
        self.msg_timeout = timeout;
        self
    }

    /// EAPOL-Start-to-first-reply window override (the baseline's
    /// `eapol_start_timeout`).
    pub fn with_eapol_start_timeout(mut self, timeout: Duration) -> Self {
        self.eapol_start_timeout = timeout;
        self
    }

    /// Whole-attempt deadline override (the baseline's `overall_timeout`).
    pub fn with_overall_timeout(mut self, timeout: Duration) -> Self {
        self.overall_timeout = timeout;
        self
    }

    /// In-session resend budget override (the baseline's `max_resends`).
    pub fn with_max_resends(mut self, resends: usize) -> Self {
        self.max_resends = resends;
        self
    }

    /// The initial "wait for the AP to open EAP" window (the baseline's
    /// test-patched `eapol_start_wait`).
    pub fn with_eapol_open_wait(mut self, wait: Duration) -> Self {
        self.eapol_open_wait = wait;
        self
    }

    /// Each frame waits for the AP's ACK and resends up to `ack_resends` times
    /// (the baseline's `tx_ack`/`ack_resends`).
    pub fn with_tx_ack(mut self, tx_ack: bool, ack_resends: usize) -> Self {
        self.tx_ack = tx_ack;
        self.ack_resends = ack_resends;
        self
    }

    /// Cooperative stop, polled before each blocking recv.
    pub fn with_should_stop(mut self, should_stop: impl Fn() -> bool + 'static) -> Self {
        self.should_stop = Box::new(should_stop);
        self
    }

    /// Trace callback (the baseline's `log`, default `logger.debug`).
    pub fn with_log(mut self, log: impl FnMut(String) + 'static) -> Self {
        self.log = Box::new(log);
        self
    }

    /// Drive EAPOL-Start → Identity → M1..M7 → extract the PSK from M8, then
    /// run the session teardown (`run`).
    pub fn run(&mut self) -> AttemptOutcome {
        // Fresh per-run session state.
        self.last_1x_frame = None;
        self.request_answered = true;
        self.sent_done = false;
        self.sent_m1 = false;
        self.last_eap_id = None;
        self.nonce_r = None;

        let (priv_key, pke) = match dh_generate_keypair() {
            Ok(pair) => pair,
            Err(error) => return proto_pbc(&error.to_string()),
        };
        let randoms: Result<_, DhError> = (|| {
            let nonce_e = os_random(NONCE_LEN)?;
            let e_s1 = os_random(SECRET_NONCE_LEN)?;
            let e_s2 = os_random(SECRET_NONCE_LEN)?;
            Ok((nonce_e, e_s1, e_s2))
        })();
        let (nonce_e, e_s1, e_s2) = match randoms {
            Ok(values) => values,
            Err(error) => return proto_pbc(&error.to_string()),
        };
        self.nonce_e = nonce_e;
        let uuid_e = uuid_e();
        let mac_e = self.our_mac.clone();

        let mut authkey: Option<[u8; AUTHKEY_LEN]> = None;
        let mut keywrapkey: Option<[u8; KEYWRAPKEY_LEN]> = None;
        let mut highest_mt: u8 = 0;
        // In-session resend budget; refreshed on every AP frame.
        let mut resends_left = self.max_resends;
        // Deduped "once per stage" headline logs.
        let mut logged: HashSet<String> = HashSet::new();
        // Deduped wire-phase skeleton in the debug log (→ sent, ← received).
        let mut phased: HashSet<String> = HashSet::new();

        let overall_deadline = Instant::now() + self.overall_timeout;
        let mut start_pending = true;
        let mut timeout = self.eapol_open_wait;
        let outcome = loop {
            if (self.should_stop)() {
                break AttemptOutcome {
                    result: PinResult::Aborted,
                    pin: "<PBC>".to_string(),
                    detail: "stopped by user".to_string(),
                    ..AttemptOutcome::default()
                };
            }
            let remaining = overall_deadline.saturating_duration_since(Instant::now());
            if Instant::now() >= overall_deadline {
                break AttemptOutcome {
                    result: PinResult::Timeout,
                    pin: "<PBC>".to_string(),
                    detail: "exchange did not converge".to_string(),
                    ..AttemptOutcome::default()
                };
            }
            let frame = self.transport.recv(timeout.min(remaining));
            if frame.is_none() && start_pending {
                start_pending = false;
                phase(&mut phased, "→ EAPOL-Start");
                if let Err(error) = self.send_1x(&eapol_start()) {
                    break proto_pbc(&error.to_string());
                }
                timeout = self.eapol_start_timeout;
                continue;
            }
            if frame.as_ref().is_some_and(|frame| contains_eapol(frame)) {
                start_pending = false;
            }
            if !start_pending {
                timeout = self.msg_timeout;
            }
            let Some(frame) = frame else {
                // No frame in the window.
                if resends_left > 0 && self.last_1x_frame.is_some() {
                    resends_left -= 1;
                    let last = self.last_1x_frame.clone().unwrap_or_default();
                    if let Err(error) = self.transport.send_no_wait(&last) {
                        break proto_pbc(&error.to_string());
                    }
                    continue;
                }
                break AttemptOutcome {
                    result: PinResult::Timeout,
                    pin: "<PBC>".to_string(),
                    detail: "no EAP response".to_string(),
                    ..AttemptOutcome::default()
                };
            };
            // AP is talking → fresh silence budget.
            resends_left = self.max_resends;

            let Some(parsed) = parse_rx_frame(&frame) else {
                // A DEAUTH/DISASSOC tore down our EAP session.
                let kind = describe_frame(&frame);
                if kind == "mgmt/DEAUTH" || kind == "mgmt/DISASSOC" {
                    let why = disassoc_reason(&frame);
                    (self.log)(format!(
                        "[WPS] ← {kind} reason={why} (AP dropped us), abandoning to retry"
                    ));
                    self.last_eap_id = None;
                    break AttemptOutcome {
                        result: PinResult::Timeout,
                        pin: "<PBC>".to_string(),
                        detail: format!("deauth ({why})"),
                        ..AttemptOutcome::default()
                    };
                }
                continue;
            };
            self.last_eap_id = Some(parsed.eap_id);
            self.request_answered = false;

            if parsed.is_identity_request {
                phase(&mut phased, "← Identity-Req");
                if !self.sent_m1 {
                    phase(&mut phased, "→ Identity");
                    let response = eap_identity_response(parsed.eap_id, ENROLLEE_IDENTITY);
                    if let Err(error) = self.send_1x(&response) {
                        break proto_pbc(&error.to_string());
                    }
                }
                continue;
            }

            if parsed.is_eap_failure
                || parsed.wsc_msg_type == WPS_WSC_NACK
                || parsed.wsc_msg_type == WPS_M2D
            {
                // Decode the AP's stated reason (WSC ATTR_CONFIG_ERROR).
                // Code 12 = "Multiple PBC sessions" = we tripped the AP's
                // overlap guard.
                let config_error = parsed
                    .attrs
                    .get(&ATTR_CONFIG_ERROR)
                    .and_then(|raw| raw.get(..2))
                    .map(|pair| u16::from_be_bytes([pair[0], pair[1]]));
                let refusal = if parsed.wsc_msg_type == WPS_M2D { "M2D" } else { "NACK" };
                phase(&mut phased, &format!("← EAP-FAIL/{refusal}"));
                if parsed.is_eap_failure {
                    // The AP has already closed the session.
                    self.last_eap_id = None;
                }
                if self.nonce_r.is_none() {
                    self.nonce_r = parsed.attrs.get(&ATTR_REGISTRAR_NONCE).cloned();
                }
                break AttemptOutcome {
                    result: PinResult::ProtoError,
                    pin: "<PBC>".to_string(),
                    detail: format!("{refusal}: {}", config_error_name(config_error)),
                    config_error,
                    ..AttemptOutcome::default()
                };
            }

            // WSC_Start (an opcode, not a msg-type) kicks off M1.
            if parsed.wsc_opcode == WSC_START && parsed.wsc_msg_type == 0 {
                phase(&mut phased, "← WSC_Start");
                if !self.sent_m1 {
                    let m1 = build_m1(
                        &uuid_e,
                        &mac_e,
                        &self.nonce_e,
                        &pke,
                        self.rf_bands,
                        self.wsc_2_0,
                        DEV_PW_PUSHBUTTON,
                    );
                    phase(&mut phased, "→ M1");
                    if let Err(error) = self.send_1x(&eap_wsc_response(parsed.eap_id, WSC_MSG, &m1))
                    {
                        break proto_pbc(&error.to_string());
                    }
                    self.sent_m1 = true;
                    once(
                        &mut logged,
                        &mut self.log,
                        "m1",
                        "M1: sending enrollee identity + public key",
                    );
                }
                continue;
            }

            let mt = parsed.wsc_msg_type;
            if mt != 0 && mt < highest_mt {
                // Stale retransmit of a stage we've passed.
                continue;
            }
            if matches!(mt, WPS_M2 | WPS_M4 | WPS_M6 | WPS_M8) {
                highest_mt = mt;
            }

            if mt == WPS_M2 {
                phase(&mut phased, "← M2");
                // PKr/nonce are consumed right here (the enrollee needs no
                // PSK after M3 — unlike the registrar's M4).
                let pkr = parsed.attrs.get(&ATTR_PUBLIC_KEY).cloned();
                self.nonce_r = parsed.attrs.get(&ATTR_REGISTRAR_NONCE).cloned();
                let (Some(pkr), Some(nonce_r)) = (pkr, self.nonce_r.clone()) else {
                    break proto_pbc("M2 missing PKr/nonce");
                };
                let shared = dh_shared_secret(&pkr, &priv_key);
                let (derived_authkey, derived_keywrapkey, _) =
                    derive_keys(&shared, &self.nonce_e, &mac_e, &nonce_r);
                let (derived_psk1, derived_psk2) = match derive_psk(&derived_authkey, PBC_PASSWORD)
                {
                    Ok(psk) => psk,
                    Err(error) => break proto_pbc(&error.to_string()),
                };
                authkey = Some(derived_authkey);
                keywrapkey = Some(derived_keywrapkey);
                let m3 = build_m3_enrollee(
                    &nonce_r,
                    &e_s1,
                    &e_s2,
                    &derived_psk1,
                    &derived_psk2,
                    &pke,
                    &pkr,
                    &derived_authkey,
                    &parsed.raw_wsc_attrs,
                );
                phase(&mut phased, "→ M3");
                if let Err(error) = self.send_1x(&eap_wsc_response(parsed.eap_id, WSC_MSG, &m3)) {
                    break proto_pbc(&error.to_string());
                }
                once(&mut logged, &mut self.log, "m3", "M2 → M3: E-hash committed");
            } else if mt == WPS_M4 {
                phase(&mut phased, "← M4");
                let Some(authkey) = authkey else {
                    break proto_pbc("M4 before keys");
                };
                let m5 = build_m5_enrollee(
                    self.nonce_r.as_deref().unwrap_or(&[]),
                    &e_s1,
                    &authkey,
                    &keywrapkey.unwrap_or([0u8; KEYWRAPKEY_LEN]),
                    &parsed.raw_wsc_attrs,
                );
                let m5 = match m5 {
                    Ok(m5) => m5,
                    Err(error) => break proto_pbc(&error.to_string()),
                };
                phase(&mut phased, "→ M5");
                if let Err(error) = self.send_1x(&eap_wsc_response(parsed.eap_id, WSC_MSG, &m5)) {
                    break proto_pbc(&error.to_string());
                }
                once(&mut logged, &mut self.log, "m5", "M4 → M5: revealing E-S1");
            } else if mt == WPS_M6 {
                phase(&mut phased, "← M6");
                let Some(authkey) = authkey else {
                    break proto_pbc("M6 before keys");
                };
                let m7 = build_m7_enrollee(
                    self.nonce_r.as_deref().unwrap_or(&[]),
                    &e_s2,
                    &authkey,
                    &keywrapkey.unwrap_or([0u8; KEYWRAPKEY_LEN]),
                    &parsed.raw_wsc_attrs,
                );
                let m7 = match m7 {
                    Ok(m7) => m7,
                    Err(error) => break proto_pbc(&error.to_string()),
                };
                phase(&mut phased, "→ M7");
                if let Err(error) = self.send_1x(&eap_wsc_response(parsed.eap_id, WSC_MSG, &m7)) {
                    break proto_pbc(&error.to_string());
                }
                once(&mut logged, &mut self.log, "m7", "M6 → M7: revealing E-S2");
            } else if mt == WPS_M8 {
                phase(&mut phased, "← M8");
                if authkey.is_none() {
                    break proto_pbc("M8 before keys");
                }
                let creds = extract_m8_credentials(
                    parsed.attrs.get(&ATTR_ENCR_SETTINGS).map_or(&[][..], Vec::as_slice),
                    &keywrapkey.unwrap_or([0u8; KEYWRAPKEY_LEN]),
                );
                phase(&mut phased, "→ WSC_DONE");
                let done = build_wsc_done(&self.nonce_e, self.nonce_r.as_deref().unwrap_or(&[]));
                if let Err(error) = self.send_1x(&eap_wsc_response(parsed.eap_id, WSC_DONE, &done))
                {
                    break proto_pbc(&error.to_string());
                }
                self.sent_done = true;
                let Some(creds) = creds else {
                    break proto_pbc("M8 had no Network Key");
                };
                let Some(network_key) = creds.get("network_key") else {
                    break proto_pbc("M8 had no Network Key");
                };
                let ssid = creds
                    .get("ssid")
                    .filter(|bytes| !bytes.is_empty())
                    .map(|bytes| displayable_ssid(bytes));
                let psk = String::from_utf8_lossy(network_key).into_owned();
                once(&mut logged, &mut self.log, "m8", "M8 → SUCCESS: credential decrypted");
                break AttemptOutcome {
                    result: PinResult::Success,
                    pin: "<PBC>".to_string(),
                    psk: Some(psk),
                    ssid,
                    ..AttemptOutcome::default()
                };
            }
        };

        self.teardown();
        outcome
    }

    /// Politely end the session unless it already ended itself: NACK the last
    /// request the AP answered-with-a-new-id, then wait (up to 1 s each) so the
    /// NACK is ACKed and the AP's EAP-Failure lands before we leave.
    fn teardown(&mut self) {
        if self.sent_done || self.last_eap_id.is_none() {
            return;
        }
        // A peer only answers requests: an answered one means the NACK waits
        // for the next. A retransmit of the answered one carries its id, so
        // skip it.
        let last_id = self.last_eap_id.unwrap_or(0);
        let mut eap_id = last_id;
        let deadline = Instant::now() + Duration::from_secs(1);
        while self.request_answered && Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let frame = self.transport.recv(remaining);
            let parsed = frame.as_deref().and_then(parse_rx_frame);
            if let Some(parsed) = parsed {
                if parsed.eap_id != last_id {
                    eap_id = parsed.eap_id;
                    break;
                }
            }
        }
        tracing::debug!("[WPS] → WSC_NACK");
        let nonce_r = self.nonce_r.clone().unwrap_or_else(|| vec![0u8; NONCE_LEN]);
        let nack = build_wsc_nack(&self.nonce_e, &nonce_r, 0);
        if let Err(error) = self.send_1x(&eap_wsc_response(eap_id, WSC_NACK, &nack)) {
            tracing::debug!("[WPS] WSC_NACK teardown failed: {error}");
            return;
        }
        // Stay in active monitor until the AP's EAP-Failure, so it is ACKed
        // before we deauth.
        let deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let frame = self.transport.recv(remaining);
            let parsed = frame.as_deref().and_then(parse_rx_frame);
            if parsed.is_some_and(|parsed| parsed.is_eap_failure) {
                tracing::debug!("[WPS] ← EAP-Failure");
                break;
            }
        }
    }

    fn send_1x(&mut self, payload_1x: &[u8]) -> io::Result<()> {
        let frame = build_data_frame(&self.bssid, &self.our_mac, &self.bssid, payload_1x);
        self.last_1x_frame = Some(frame.clone());
        self.request_answered = true;
        if self.tx_ack {
            let landed = self.transport.send_until_ack(&frame, self.ack_resends)?;
            if !landed {
                (self.log)(format!(
                    "[WPS] → frame un-ACKed after {} sends (AP not hearing us)",
                    self.ack_resends + 1
                ));
            }
        } else {
            self.transport.send_no_wait(&frame)?;
        }
        Ok(())
    }
}

/// Log `msg` the first time `stage` is seen.
fn once(logged: &mut HashSet<String>, log: &mut Box<dyn FnMut(String)>, stage: &str, msg: &str) {
    if logged.insert(stage.to_string()) {
        log(msg.to_string());
    }
}

/// Deduped wire-phase skeleton line in the debug log (module logger, like the
/// baseline's `phase`).
fn phase(phased: &mut HashSet<String>, label: &str) {
    if phased.insert(label.to_string()) {
        tracing::debug!("[WPS] {label}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::{Arc, Condvar, Mutex};

    use wifit3_crypto::wsc::{authenticator, e_or_r_hash, key_wrap_authenticator};
    use wifit3_crypto::{aes128_cbc_decrypt, aes128_cbc_encrypt, pkcs5_pad, pkcs5_unpad};
    use wifit3_protocol::wsc::{
        ATTR_AUTHENTICATOR, ATTR_CRED, ATTR_E_HASH1, ATTR_E_SNONCE1, ATTR_ENROLLEE_NONCE,
        ATTR_KEY_WRAP_AUTH, ATTR_MAC_ADDR, ATTR_MSG_TYPE, ATTR_NETWORK_KEY, ATTR_REGISTRAR_NONCE,
        ATTR_SSID, ATTR_UUID_E, ATTR_VERSION, DOT1X_TYPE_EAP_PACKET, DOT1X_TYPE_EAPOL_START,
        DOT1X_VERSION, EAP_FAILURE, EAP_REQUEST, EAP_RESPONSE, EAP_TYPE_EXPANDED,
        EAP_TYPE_IDENTITY, ParsedEap, RF_BAND_24GHZ, WFA_VENDOR_ID, WFA_VENDOR_TYPE_SIMPLECONFIG,
        WPS_WSC_DONE, build_m2, build_m4, build_m6, parse_tlvs, tlv, tlv_u8, tlv_u16,
    };

    const BSSID: [u8; 6] = [0x34, 0x21, 0x09, 0x00, 0x01, 0xFF];
    const STA: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
    const CHANNEL: u8 = 6;

    /// Loopback transport: sends land in `tx` (and drive the optional
    /// responder, the in-process fake registrar), `recv` pops `rx` honouring
    /// its timeout (the baseline's `asyncio.wait_for` on a Queue).
    type TxQueue = Arc<Mutex<Vec<Vec<u8>>>>;
    type RxQueue = Arc<Mutex<VecDeque<Vec<u8>>>>;
    type Responder<'a> = Box<dyn FnMut(&[u8]) -> Vec<Vec<u8>> + 'a>;

    struct QueueTransport<'a> {
        tx: TxQueue,
        rx: RxQueue,
        ready: Arc<Condvar>,
        responder: Option<Responder<'a>>,
    }

    impl<'a> QueueTransport<'a> {
        fn new() -> (TxQueue, RxQueue, Self) {
            let tx: TxQueue = Arc::default();
            let rx: RxQueue = Arc::default();
            let transport = Self {
                tx: Arc::clone(&tx),
                rx: Arc::clone(&rx),
                ready: Arc::default(),
                responder: None,
            };
            (tx, rx, transport)
        }

        fn with_responder(
            responder: impl FnMut(&[u8]) -> Vec<Vec<u8>> + 'a,
        ) -> (TxQueue, RxQueue, Self) {
            let (tx, rx, mut transport) = Self::new();
            transport.responder = Some(Box::new(responder));
            (tx, rx, transport)
        }

        fn prequeue(&self, frames: Vec<Vec<u8>>) {
            let mut rx = self.rx.lock().unwrap();
            rx.extend(frames);
            drop(rx);
            self.ready.notify_all();
        }

        fn push_reply(&mut self, replies: Vec<Vec<u8>>) {
            let mut rx = self.rx.lock().unwrap();
            rx.extend(replies);
            drop(rx);
            self.ready.notify_all();
        }
    }

    impl WpsTransport for QueueTransport<'_> {
        fn send_until_ack(&mut self, frame: &[u8], _max_retries: usize) -> io::Result<bool> {
            self.tx.lock().unwrap().push(frame.to_vec());
            if let Some(responder) = &mut self.responder {
                let replies = responder(frame);
                self.push_reply(replies);
            }
            Ok(true)
        }

        fn send_no_wait(&mut self, frame: &[u8]) -> io::Result<()> {
            self.tx.lock().unwrap().push(frame.to_vec());
            if let Some(responder) = &mut self.responder {
                let replies = responder(frame);
                self.push_reply(replies);
            }
            Ok(())
        }

        fn recv(&mut self, timeout: Duration) -> Option<Vec<u8>> {
            let deadline = Instant::now() + timeout;
            let mut rx = self.rx.lock().unwrap();
            loop {
                if let Some(frame) = rx.pop_front() {
                    return Some(frame);
                }
                let now = Instant::now();
                if now >= deadline {
                    return None;
                }
                rx = self.ready.wait_timeout(rx, deadline - now).unwrap().0;
            }
        }
    }

    /// Which AP behaviour the fake registrar plays.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Variant {
        /// Normal PBC registrar: hands the credential over in M8.
        Normal,
        /// Answers M1 with M2D: a registrar that won't enroll us (PBC overlap).
        M2D,
        /// Answers M1 with a retransmit of WSC_Start, then a fresh request.
        Retransmitting,
    }

    /// The AP side after the WPS button is pressed (PBC registrar).
    struct FakeRegistrar {
        variant: Variant,
        psk: Vec<u8>,
        ssid: Vec<u8>,
        priv_key: Vec<u8>,
        pkr: Vec<u8>,
        nonce_r: Vec<u8>,
        uuid_r: Vec<u8>,
        r_s1: Vec<u8>,
        r_s2: Vec<u8>,
        pke: Option<Vec<u8>>,
        nonce_e: Option<Vec<u8>>,
        mac_e: Option<Vec<u8>>,
        authkey: Option<Vec<u8>>,
        keywrapkey: Option<Vec<u8>>,
        psk1: Option<Vec<u8>>,
        psk2: Option<Vec<u8>>,
        e_hash1: Option<Vec<u8>>,
        last_recv: Vec<u8>,
        id: u8,
        e_hash1_verified: bool,
        nack: Option<ParsedEap>,
        m1: Option<ParsedEap>,
        m2d_id: u8,
        next_id: u8,
        over: bool,
    }

    impl FakeRegistrar {
        fn new(variant: Variant, psk: &str, ssid: &str) -> Self {
            let (priv_key, pkr) = dh_generate_keypair().expect("dh keypair");
            Self {
                variant,
                psk: psk.as_bytes().to_vec(),
                ssid: ssid.as_bytes().to_vec(),
                priv_key,
                pkr,
                nonce_r: os_random(16).expect("nonce"),
                uuid_r: os_random(16).expect("nonce"),
                r_s1: os_random(16).expect("nonce"),
                r_s2: os_random(16).expect("nonce"),
                pke: None,
                nonce_e: None,
                mac_e: None,
                authkey: None,
                keywrapkey: None,
                psk1: None,
                psk2: None,
                e_hash1: None,
                last_recv: Vec::new(),
                id: 1,
                e_hash1_verified: false,
                nack: None,
                m1: None,
                m2d_id: 0,
                next_id: 0,
                over: false,
            }
        }

        /// Dispatch one frame the enrollee sent; return the frames to queue
        /// for the enrollee (the baseline's concurrent `run()` task).
        fn respond(&mut self, frame: &[u8]) -> Vec<Vec<u8>> {
            if self.over {
                return Vec::new();
            }
            if is_eapol_start(frame) {
                return vec![self.req_identity(self.id)];
            }
            let Some(parsed) = parse_rx_frame(frame) else {
                return Vec::new();
            };
            if parsed.eap_type == EAP_TYPE_IDENTITY && parsed.eap_code == EAP_RESPONSE {
                // Kick off M1.
                let id = self.nid();
                return vec![self.req(id, WSC_START, &[])];
            }
            match parsed.wsc_msg_type {
                wifit3_protocol::wsc::WPS_M1 => self.on_m1(&parsed),
                wifit3_protocol::wsc::WPS_M3 => vec![self.on_m3(&parsed)],
                wifit3_protocol::wsc::WPS_M5 => vec![self.on_m5(&parsed)],
                wifit3_protocol::wsc::WPS_M7 => vec![self.on_m7(&parsed)],
                WPS_WSC_DONE => {
                    self.over = true;
                    Vec::new()
                }
                WPS_WSC_NACK => {
                    let eap_id = parsed.eap_id;
                    self.nack = Some(parsed);
                    self.over = true;
                    vec![self.eap_failure(eap_id)]
                }
                _ => Vec::new(),
            }
        }

        fn nid(&mut self) -> u8 {
            self.id += 1;
            self.id
        }

        fn on_m1(&mut self, parsed: &ParsedEap) -> Vec<Vec<u8>> {
            match self.variant {
                Variant::M2D => {
                    self.m1 = Some(parsed.clone());
                    self.m2d_id = self.nid();
                    let m2d = [
                        tlv_u8(ATTR_VERSION, 0x10),
                        tlv_u8(ATTR_MSG_TYPE, wifit3_protocol::wsc::WPS_M2D),
                        tlv(ATTR_ENROLLEE_NONCE, &parsed.attrs[&ATTR_ENROLLEE_NONCE]),
                        tlv(ATTR_REGISTRAR_NONCE, &self.nonce_r),
                        tlv_u16(ATTR_CONFIG_ERROR, 12),
                    ]
                    .concat();
                    vec![self.req(self.m2d_id, WSC_MSG, &m2d)]
                }
                Variant::Retransmitting => {
                    let retransmit = self.req(self.id, WSC_START, &[]);
                    self.next_id = self.nid();
                    let fresh = self.req(self.next_id, WSC_MSG, &[]);
                    vec![retransmit, fresh]
                }
                Variant::Normal => {
                    self.pke = Some(parsed.attrs[&ATTR_PUBLIC_KEY].clone());
                    self.nonce_e = Some(parsed.attrs[&ATTR_ENROLLEE_NONCE].clone());
                    self.mac_e = Some(parsed.attrs[&ATTR_MAC_ADDR].clone());
                    let shared = dh_shared_secret(self.pke.as_ref().unwrap(), &self.priv_key);
                    let (authkey, keywrapkey, _) = derive_keys(
                        &shared,
                        self.nonce_e.as_ref().unwrap(),
                        self.mac_e.as_ref().unwrap(),
                        &self.nonce_r,
                    );
                    let (psk1, psk2) = derive_psk(&authkey, PBC_PASSWORD).expect("pbc pin");
                    self.authkey = Some(authkey.to_vec());
                    self.keywrapkey = Some(keywrapkey.to_vec());
                    self.psk1 = Some(psk1.to_vec());
                    self.psk2 = Some(psk2.to_vec());
                    self.last_recv = parsed.raw_wsc_attrs.clone();
                    let m2 = build_m2(
                        self.nonce_e.as_ref().unwrap(),
                        &self.nonce_r,
                        &self.uuid_r,
                        &self.pkr,
                        &authkey,
                        &parsed.raw_wsc_attrs,
                        RF_BAND_24GHZ,
                        false,
                        wifit3_protocol::wsc::DEV_PW_DEFAULT,
                    );
                    let id = self.nid();
                    vec![self.req(id, WSC_MSG, &m2)]
                }
            }
        }

        fn on_m3(&mut self, parsed: &ParsedEap) -> Vec<u8> {
            self.e_hash1 = Some(parsed.attrs[&ATTR_E_HASH1].clone());
            let m4 = build_m4(
                self.nonce_e.as_ref().unwrap(),
                &self.r_s1,
                &self.r_s2,
                self.psk1.as_ref().unwrap(),
                self.psk2.as_ref().unwrap(),
                self.pke.as_ref().unwrap(),
                &self.pkr,
                self.authkey.as_ref().unwrap(),
                self.keywrapkey.as_ref().unwrap(),
                &parsed.raw_wsc_attrs,
                false,
            )
            .expect("m4");
            let id = self.nid();
            self.req(id, WSC_MSG, &m4)
        }

        fn on_m5(&mut self, parsed: &ParsedEap) -> Vec<u8> {
            let enc = &parsed.attrs[&ATTR_ENCR_SETTINGS];
            let plain = pkcs5_unpad(
                &aes128_cbc_decrypt(self.keywrapkey.as_ref().unwrap(), &enc[..16], &enc[16..])
                    .expect("decrypt"),
            );
            let e_s1 = parse_tlvs(&plain)[&ATTR_E_SNONCE1].clone();
            // The enrollee's M3 E-Hash1 must reproduce from the E-S1 it just
            // revealed.
            let computed = e_or_r_hash(
                self.authkey.as_ref().unwrap(),
                &e_s1,
                self.psk1.as_ref().unwrap(),
                self.pke.as_ref().unwrap(),
                &self.pkr,
            );
            self.e_hash1_verified = &computed[..] == self.e_hash1.as_deref().unwrap_or(&[]);
            let m6 = build_m6(
                self.nonce_e.as_ref().unwrap(),
                &self.r_s2,
                self.authkey.as_ref().unwrap(),
                self.keywrapkey.as_ref().unwrap(),
                &parsed.raw_wsc_attrs,
                false,
            )
            .expect("m6");
            let id = self.nid();
            self.req(id, WSC_MSG, &m6)
        }

        fn on_m7(&mut self, parsed: &ParsedEap) -> Vec<u8> {
            // Disclose the network credential in M8 (nested ATTR_CRED).
            let cred = [
                tlv(ATTR_SSID, &self.ssid),
                tlv(ATTR_MAC_ADDR, &BSSID),
                tlv(ATTR_NETWORK_KEY, &self.psk),
            ]
            .concat();
            let inner = tlv(ATTR_CRED, &cred);
            let kwa = key_wrap_authenticator(self.authkey.as_ref().unwrap(), &inner);
            let mut plain = inner;
            plain.extend_from_slice(&tlv(ATTR_KEY_WRAP_AUTH, &kwa));
            let plain = pkcs5_pad(&plain, 16);
            let iv = os_random(16).expect("iv");
            let mut enc = iv.clone();
            enc.extend_from_slice(
                &aes128_cbc_encrypt(self.keywrapkey.as_ref().unwrap(), &iv, &plain)
                    .expect("encrypt"),
            );
            let mut body = [
                tlv_u8(ATTR_VERSION, 0x10),
                tlv_u8(ATTR_MSG_TYPE, wifit3_protocol::wsc::WPS_M8),
                tlv(ATTR_ENROLLEE_NONCE, self.nonce_e.as_ref().unwrap()),
                tlv(ATTR_ENCR_SETTINGS, &enc),
            ]
            .concat();
            let auth = authenticator(self.authkey.as_ref().unwrap(), &parsed.raw_wsc_attrs, &body);
            body.extend_from_slice(&tlv(ATTR_AUTHENTICATOR, &auth));
            let id = self.nid();
            self.req(id, WSC_MSG, &body)
        }

        // ----- registrar-side framing (EAP-Request, FromDS) -----------------

        fn req(&self, eap_id: u8, opcode: u8, attrs: &[u8]) -> Vec<u8> {
            let mut exp = vec![EAP_TYPE_EXPANDED];
            exp.extend_from_slice(&WFA_VENDOR_ID);
            exp.extend_from_slice(&WFA_VENDOR_TYPE_SIMPLECONFIG);
            exp.extend_from_slice(&[opcode, 0x00]);
            exp.extend_from_slice(attrs);
            let mut eap = vec![EAP_REQUEST, eap_id];
            eap.extend_from_slice(&u16::try_from(4 + exp.len()).unwrap_or(u16::MAX).to_be_bytes());
            eap.extend_from_slice(&exp);
            self.wrap_eapol(&eap)
        }

        fn req_identity(&self, eap_id: u8) -> Vec<u8> {
            let mut eap = vec![EAP_REQUEST, eap_id];
            eap.extend_from_slice(&5u16.to_be_bytes());
            eap.push(EAP_TYPE_IDENTITY);
            self.wrap_eapol(&eap)
        }

        fn eap_failure(&self, eap_id: u8) -> Vec<u8> {
            let mut eap = vec![EAP_FAILURE, eap_id];
            eap.extend_from_slice(&4u16.to_be_bytes());
            self.wrap_eapol(&eap)
        }

        fn wrap_eapol(&self, eap: &[u8]) -> Vec<u8> {
            let mut x = vec![DOT1X_VERSION, DOT1X_TYPE_EAP_PACKET];
            x.extend_from_slice(&u16::try_from(eap.len()).unwrap_or(u16::MAX).to_be_bytes());
            x.extend_from_slice(eap);
            let mut frame = vec![0x08, 0x02, 0x00, 0x00];
            frame.extend_from_slice(&STA);
            frame.extend_from_slice(&BSSID);
            frame.extend_from_slice(&BSSID);
            frame.extend_from_slice(&[0x00, 0x00]);
            frame.extend_from_slice(&LLC_SNAP_EAPOL);
            frame.extend_from_slice(&x);
            frame
        }
    }

    fn is_eapol_start(frame: &[u8]) -> bool {
        let end = frame.len().min(40);
        (22..end).any(|index| {
            index + 8 <= end
                && frame[index..index + 8] == LLC_SNAP_EAPOL
                && frame.get(index + 9).copied() == Some(DOT1X_TYPE_EAPOL_START)
        })
    }

    fn enrollee(transport: QueueTransport<'static>) -> WpsEnrollee<QueueTransport<'static>> {
        WpsEnrollee::new(transport, &BSSID, &STA, CHANNEL, false)
            .with_msg_timeout(Duration::from_secs_f64(1.0))
            .with_eapol_start_timeout(Duration::from_secs_f64(1.0))
            .with_eapol_open_wait(Duration::ZERO)
    }

    /// One enrollee run against a fake registrar; the registrar comes back
    /// shared so the test can inspect what the AP side saw (the baseline's
    /// concurrent task keeps `reg` observable the same way).
    fn run(
        psk: &str,
        ssid: &str,
        variant: Variant,
        should_stop: Option<Box<dyn Fn() -> bool>>,
    ) -> (AttemptOutcome, Arc<Mutex<FakeRegistrar>>) {
        let registrar = Arc::new(Mutex::new(FakeRegistrar::new(variant, psk, ssid)));
        let shared = Arc::clone(&registrar);
        let (_tx, _rx, transport) =
            QueueTransport::with_responder(move |frame| shared.lock().unwrap().respond(frame));
        let mut enrollee = enrollee(transport);
        if let Some(should_stop) = should_stop {
            enrollee = enrollee.with_should_stop(should_stop);
        }
        let outcome = enrollee.run();
        (outcome, registrar)
    }

    #[test]
    fn pbc_capture_recovers_psk() {
        let (out, reg) = run("correct horse 9", "HomeNet", Variant::Normal, None);
        assert_eq!(out.result, PinResult::Success);
        assert_eq!(out.psk.as_deref(), Some("correct horse 9"));
        assert_eq!(out.ssid.as_deref(), Some("HomeNet"));
        assert!(reg.lock().unwrap().nack.is_none());
        // The headline log line the orchestrator will emit:
        assert_eq!(
            format!(
                "PBC: captured PSK for {}: {}",
                out.ssid.as_deref().unwrap_or(""),
                out.psk.as_deref().unwrap_or("")
            ),
            "PBC: captured PSK for HomeNet: correct horse 9"
        );
    }

    #[test]
    fn pbc_enrollee_ehash_is_valid() {
        // The registrar independently verified our M3 E-Hash1 against the
        // E-S1 we revealed: proves our enrollee PBC crypto (PSK from
        // "00000000") is right.
        let (_, reg) = run("correct horse 9", "HomeNet", Variant::Normal, None);
        assert!(reg.lock().unwrap().e_hash1_verified);
    }

    #[test]
    fn pbc_psk_with_binary_safe_decode() {
        let (out, _) = run("p@ss:w0rd!", "café", Variant::Normal, None);
        assert_eq!(out.psk.as_deref(), Some("p@ss:w0rd!"));
        assert_eq!(out.ssid.as_deref(), Some("café"));
    }

    #[test]
    fn enrollee_is_patient_by_default() {
        // tests/campaigns/test_wps_pbc_recovery.py: the 5s default covers a
        // slow 5 GHz AP's ~4.6s M6 without abandoning it mid-exchange.
        let (_tx, _rx, transport) = QueueTransport::new();
        let enrollee = WpsEnrollee::new(transport, &BSSID, &STA, CHANNEL, false);
        assert_eq!(enrollee.msg_timeout, Duration::from_secs(5));
    }

    #[test]
    fn pbc_enrollee_aborts_on_should_stop() {
        // A cooperative stop (Campaign.stopped, polled via should_stop) bails
        // the enrollee with ABORTED before it blocks on recv: this is what lets
        // the 'Stop PBC' button free the radio promptly instead of running to
        // the ~30 s deadline.
        let (_tx, _rx, transport) = QueueTransport::new();
        let mut enrollee = enrollee(transport).with_should_stop(|| true);
        let out = enrollee.run();
        assert_eq!(out.result, PinResult::Aborted);
        assert!(out.detail.contains("stopped"));
    }

    #[test]
    fn pbc_m2d_is_refused_and_nacked_with_its_eap_id() {
        let (out, reg) = run("correct horse 9", "HomeNet", Variant::M2D, None);
        assert_eq!(out.result, PinResult::ProtoError);
        assert!(out.detail.starts_with("M2D:"));
        assert_eq!(out.config_error, Some(12));
        let registrar = reg.lock().unwrap();
        assert_eq!(registrar.nack.as_ref().map(|nack| nack.eap_id), Some(registrar.m2d_id));
        assert_eq!(
            registrar.nack.as_ref().and_then(|nack| nack.attrs.get(&ATTR_REGISTRAR_NONCE)),
            Some(&registrar.nonce_r)
        );
    }

    #[test]
    fn pbc_uuid_e_is_the_same_every_attempt() {
        let (_, first) = run("correct horse 9", "HomeNet", Variant::M2D, None);
        let (_, second) = run("correct horse 9", "HomeNet", Variant::M2D, None);
        let first_uuid =
            first.lock().unwrap().m1.as_ref().and_then(|m1| m1.attrs.get(&ATTR_UUID_E)).cloned();
        let second_uuid =
            second.lock().unwrap().m1.as_ref().and_then(|m1| m1.attrs.get(&ATTR_UUID_E)).cloned();
        assert!(first_uuid.is_some());
        assert_eq!(first_uuid, second_uuid);
        assert_eq!(first_uuid.unwrap(), uuid_e());
    }

    #[test]
    fn pbc_stop_after_answering_nacks_the_next_request() {
        // Polls: before the EAPOL-Start wait, before Identity-Req, before
        // WSC_Start, then right after M1 is sent.
        let polls: Mutex<VecDeque<bool>> = Mutex::new([false, false, false].into());
        let (out, reg) = run(
            "correct horse 9",
            "HomeNet",
            Variant::Retransmitting,
            Some(Box::new(move || polls.lock().unwrap().pop_front().unwrap_or(true))),
        );
        assert_eq!(out.result, PinResult::Aborted);
        let registrar = reg.lock().unwrap();
        assert_eq!(registrar.nack.as_ref().map(|nack| nack.eap_id), Some(registrar.next_id));
    }

    #[test]
    fn an_m6_or_m8_before_m2_is_a_protocol_error() {
        for msg_type in [wifit3_protocol::wsc::WPS_M6, wifit3_protocol::wsc::WPS_M8] {
            let (_tx, _rx, transport) = QueueTransport::new();
            let registrar = FakeRegistrar::new(Variant::Normal, "correct horse 9", "HomeNet");
            let mut prequeued = vec![registrar.req(
                1,
                WSC_MSG,
                &[tlv_u8(ATTR_VERSION, 0x10), tlv_u8(ATTR_MSG_TYPE, msg_type)].concat(),
            )];
            // Answers our NACK, so the teardown doesn't wait it out.
            prequeued.push(registrar.eap_failure(2));
            transport.prequeue(prequeued);
            let mut enrollee = enrollee(transport)
                .with_msg_timeout(Duration::from_millis(200))
                .with_eapol_start_timeout(Duration::from_millis(200));
            let out = enrollee.run();
            assert_eq!(out.result, PinResult::ProtoError, "msg_type {msg_type:#04x}");
        }
    }
}

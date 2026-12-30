//! Verify campaigns: one stored credential checked against the live target
//! (`campaigns/verify/{campaign,psk,wep}.py`).
//!
//! `VerifyCampaign` leases the Focus channel, confirms the target is on the
//! air, runs one protocol exchange as a client on the lease, and leaves the
//! BSS with a client-leaving deauth whatever the exchange's verdict. The PSK
//! exchange associates, answers M1 with an M2 MIC'd from the stored PSK, and
//! accepts an M3; the WEP exchange decrypts the AP's data to an LLC/SNAP
//! header, passively or after the AP relays an ARP request we encrypted with
//! the stored key.
//!
//! Typed differences (plan §41.9):
//! - the baseline's `asyncio` waits become blocking calls on the campaign's
//!   worker thread (`RadioArray::next_frame`); the exchange runs under
//!   `catch_unwind` so a panic becomes `VerifyOutcome::Error` with its message
//!   (the baseline's `except Exception`), and the leaving deauth still runs;
//! - the WEP relay listen runs after the ARP sends instead of as a concurrent
//!   task (the Phase 6 array buffers relayed replies until `next_frame` waits);
//! - the association exchange is the injectable [`AssociationBuilder`]; the
//!   PSK trailer IEs reach it through `Association::set_assoc_trailer_ies`
//!   (the baseline's `assoc_trailer_ies` constructor kwarg);
//! - the test-patched sleep knobs (`_LEAVING_ECHO_S` and the WEP ARP send
//!   gap) become `with_leaving_echo` / `with_arp_gap` builders;
//! - the PIN campaign's registrar attempt is injectable
//!   (`with_try_pin`; the baseline monkeypatches `WpsRegistrar.try_pin`), and
//!   the production path drives [`WpsRegistrar`] over a `WlanTransport`.

use std::any::Any;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use wifit3_crypto::dh::os_random;
use wifit3_crypto::wep::rc4_keystream;
use wifit3_protocol::deauth::{REASON_4WAY_HANDSHAKE_TIMEOUT, build_client_leaving};
use wifit3_protocol::eapol::{KEY_DESCRIPTOR_VERSION_MASK, KeyDescriptorVersion};
use wifit3_protocol::ie::{force_psk_akm, generic_rsn_ie};
use wifit3_protocol::mac::{BROADCAST_MAC, mac_header, mac_to_str, str_to_mac};
use wifit3_protocol::packet::{EapolPacketData, Packet, PacketBody};
use wifit3_protocol::wep::{arp_request_plaintext, wep_encrypt};
use wifit3_protocol::wpa::{KCK_LEN, build_eapol_m2, derive_pmk, derive_ptk, random_nonce};
use wifit3_protocol::wsc::{WPS_REQ_REGISTRAR, wps_assoc_ie};
use wifit3_types::dot11::AKM_PSK;
use wifit3_types::models::{AccessPoint, CaptureType, credential_name};
use wifit3_types::newtypes::Channel;
use wifit3_wireless::radio::{LeaseSpec, RadioArray, RadioInterface};
use wifit3_wireless::station::{AssociationBuilder, LiveTransport, WlanTransport};

use crate::campaign::{Campaign, CampaignContext};
use crate::treelog;
use crate::wps::registrar::{AttemptOutcome, PinResult};
use crate::wps::{EMPTY_PIN_LABEL, WpsRegistrar};

/// The target counts as on the air when heard this recently (`_BEACON_AGE_S`).
const BEACON_AGE: Duration = Duration::from_secs(2);
/// How long to wait for the target to be heard (`_BEACON_WAIT_S`).
const BEACON_WAIT: Duration = Duration::from_millis(1500);
/// Our MAC stays registered while the leaving deauth echoes back (`_LEAVING_ECHO_S`).
const LEAVING_ECHO: Duration = Duration::from_millis(500);
/// The baseline's `wait_until` poll interval.
const POLL: Duration = Duration::from_millis(50);
/// Association rounds before giving up (the baseline's `associate(attempts=2)`).
const ASSOC_ATTEMPTS: usize = 2;

/// M1s answered before an AP that keeps re-sending M1 means a wrong PSK (`_M2_ATTEMPTS`).
const M2_ATTEMPTS: usize = 3;
/// M2 resends while the AP hasn't ACKed it (`_M2_RESENDS`).
const M2_RESENDS: usize = 3;
/// M1 wait per exchange (`_M1_TIMEOUT_S`).
const M1_TIMEOUT: Duration = Duration::from_secs(2);
/// Hostapd re-sends M1 or M3 about once a second (`_EAPOL_REPLY_TIMEOUT_S`).
const EAPOL_REPLY_TIMEOUT: Duration = Duration::from_secs(3);

/// LLC/SNAP header the WEP key must decrypt (`_LLC_SNAP_HEADER`).
const LLC_SNAP_HEADER: [u8; 6] = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00];
/// How long to listen for the AP's WEP data before associating (`_PASSIVE_LISTEN_S`).
const PASSIVE_LISTEN: Duration = Duration::from_millis(500);
/// How long to listen for the AP relaying our ARP request (`_RELAY_LISTEN_S`).
const RELAY_LISTEN: Duration = Duration::from_millis(2500);
/// ARP frames sent to provoke a relayed reply (`_ARP_SENDS`).
const ARP_SENDS: usize = 3;
/// Gap between those ARP sends (`asyncio.sleep(0.1)`).
const ARP_SEND_GAP: Duration = Duration::from_millis(100);

/// The verdict of one live credential check (`VerifyOutcome`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyOutcome {
    Verified,
    Rejected,
    Error,
}

type ExchangeResult = Result<(VerifyOutcome, Option<String>), String>;

struct VerifyCore {
    array: Box<dyn RadioArray + Send>,
    ap: AccessPoint,
    value: String,
    association_builder: AssociationBuilder,
    credential_type: CaptureType,
    step: String,
    outcome: Option<VerifyOutcome>,
    error: Option<String>,
    leaving_echo: Duration,
}

impl VerifyCore {
    fn new(
        array: Box<dyn RadioArray + Send>,
        ap: AccessPoint,
        value: String,
        association_builder: AssociationBuilder,
        credential_type: CaptureType,
    ) -> Self {
        Self {
            array,
            ap,
            value,
            association_builder,
            credential_type,
            step: "waiting for a beacon".to_string(),
            outcome: None,
            error: None,
            leaving_echo: LEAVING_ECHO,
        }
    }

    fn outcome(&self) -> Option<VerifyOutcome> {
        self.outcome
    }

    fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    fn step(&self) -> &str {
        &self.step
    }

    fn value(&self) -> &str {
        &self.value
    }

    fn log_step(&mut self, cx: &mut CampaignContext, step: &str) {
        self.step = step.to_string();
        cx.log(treelog::branch(step));
    }

    fn run<F>(&mut self, cx: &mut CampaignContext, exchange: F) -> Result<(), String>
    where
        F: FnOnce(
            &mut VerifyCore,
            &mut dyn RadioInterface,
            [u8; 6],
            &str,
            &mut CampaignContext,
        ) -> ExchangeResult,
    {
        let bssid = self.ap.bssid.to_string().to_lowercase();
        let heard = {
            let array = &self.array;
            let ap = &self.ap;
            array.wait_until(
                &mut || {
                    let seen = array.access_point(&bssid).unwrap_or_else(|| ap.clone());
                    now_seconds() - seen.last_seen <= BEACON_AGE.as_secs_f64()
                },
                BEACON_WAIT,
                POLL,
            )
        };
        if !heard {
            self.outcome = Some(VerifyOutcome::Error);
            self.error = Some(format!("AP not heard on channel {}", self.ap.channel.get()));
            return Ok(());
        }
        let bssid_mac = str_to_mac(&bssid).map_err(|error| error.to_string())?;
        let mut lease = self
            .array
            .lease(LeaseSpec {
                channel: self.ap.channel,
                bssid: Some(self.ap.bssid),
                enable_rx_acks: true,
                active_monitor: true,
            })
            .map_err(|error| error.to_string())?;
        let Some(our_mac) = lease.active_monitor_mac() else {
            self.outcome = Some(VerifyOutcome::Error);
            self.error = Some("lease has no active-monitor MAC".to_string());
            return Ok(());
        };
        let our_mac_str = mac_to_str(&our_mac);
        let verdict = catch_unwind(AssertUnwindSafe(|| {
            exchange(self, lease.interface(), our_mac, &our_mac_str, cx)
        }));
        match verdict {
            Ok(Ok((outcome, error))) => {
                self.outcome = Some(outcome);
                self.error = error;
            }
            Ok(Err(message)) => {
                self.outcome = Some(VerifyOutcome::Error);
                self.error = Some(message);
            }
            Err(payload) => {
                let message = panic_message(payload.as_ref());
                let name = credential_name(self.credential_type).unwrap_or("credential");
                tracing::error!("verify {name} crashed: {message}");
                self.outcome = Some(VerifyOutcome::Error);
                self.error = Some(message);
            }
        }
        let leaving = build_client_leaving(&bssid_mac, &our_mac, true);
        let _ = lease.interface().send_no_wait(&leaving);
        if !self.leaving_echo.is_zero() {
            thread::sleep(self.leaving_echo);
        }
        Ok(())
    }
}

/// Verify a stored PSK: associate, answer M1 with an M2 MIC'd from the PSK;
/// an M3 means the AP accepted the MIC.
pub struct VerifyPskCampaign {
    core: VerifyCore,
}

impl VerifyPskCampaign {
    pub fn new(
        array: Box<dyn RadioArray + Send>,
        ap: AccessPoint,
        value: impl Into<String>,
        association_builder: AssociationBuilder,
    ) -> Self {
        Self {
            core: VerifyCore::new(
                array,
                ap,
                value.into(),
                association_builder,
                CaptureType::WpaPsk,
            ),
        }
    }

    /// Override the post-leaving-deauth settle wait (the baseline's test-patched
    /// `_LEAVING_ECHO_S`).
    pub fn with_leaving_echo(mut self, echo: Duration) -> Self {
        self.core.leaving_echo = echo;
        self
    }

    pub fn outcome(&self) -> Option<VerifyOutcome> {
        self.core.outcome()
    }

    pub fn error(&self) -> Option<&str> {
        self.core.error()
    }

    pub fn step(&self) -> &str {
        self.core.step()
    }

    pub fn value(&self) -> &str {
        self.core.value()
    }
}

impl Campaign for VerifyPskCampaign {
    fn key(&self) -> &'static str {
        "verify"
    }

    fn stoppable(&self) -> bool {
        false
    }

    fn idle_label(&self) -> &'static str {
        "Verify"
    }

    fn ineligible_reason(ap: &AccessPoint) -> Option<String>
    where
        Self: Sized,
    {
        hidden_ssid_reason(ap)
    }

    fn channel(&self) -> Option<Channel> {
        Some(self.core.ap.channel)
    }

    fn loop_body(&mut self, cx: &mut CampaignContext) -> Result<(), String> {
        self.core.run(cx, psk_exchange)
    }
}

/// Verify a stored WEP key: it decrypts the AP's data to an LLC/SNAP header,
/// heard passively or after the AP relays an ARP request we encrypted with it.
pub struct VerifyWepCampaign {
    core: VerifyCore,
    arp_gap: Duration,
}

impl VerifyWepCampaign {
    pub fn new(
        array: Box<dyn RadioArray + Send>,
        ap: AccessPoint,
        value: impl Into<String>,
        association_builder: AssociationBuilder,
    ) -> Self {
        Self {
            core: VerifyCore::new(array, ap, value.into(), association_builder, CaptureType::Wep),
            arp_gap: ARP_SEND_GAP,
        }
    }

    /// Override the post-leaving-deauth settle wait (the baseline's test-patched
    /// `_LEAVING_ECHO_S`).
    pub fn with_leaving_echo(mut self, echo: Duration) -> Self {
        self.core.leaving_echo = echo;
        self
    }

    /// Override the gap between the ARP sends (the baseline's test-patched
    /// `asyncio.sleep`).
    pub fn with_arp_gap(mut self, gap: Duration) -> Self {
        self.arp_gap = gap;
        self
    }

    pub fn outcome(&self) -> Option<VerifyOutcome> {
        self.core.outcome()
    }

    pub fn error(&self) -> Option<&str> {
        self.core.error()
    }

    pub fn step(&self) -> &str {
        self.core.step()
    }

    pub fn value(&self) -> &str {
        self.core.value()
    }
}

impl Campaign for VerifyWepCampaign {
    fn key(&self) -> &'static str {
        "verify"
    }

    fn stoppable(&self) -> bool {
        false
    }

    fn idle_label(&self) -> &'static str {
        "Verify"
    }

    fn ineligible_reason(ap: &AccessPoint) -> Option<String>
    where
        Self: Sized,
    {
        hidden_ssid_reason(ap)
    }

    fn channel(&self) -> Option<Channel> {
        Some(self.core.ap.channel)
    }

    fn loop_body(&mut self, cx: &mut CampaignContext) -> Result<(), String> {
        let gap = self.arp_gap;
        self.core.run(cx, move |core, iface, our_mac, our_mac_str, cx| {
            wep_exchange(core, iface, our_mac, our_mac_str, cx, gap)
        })
    }
}

/// The registrar attempt the PIN campaign runs after associating: the real
/// path drives [`WpsRegistrar`] over a [`WlanTransport`]; tests inject a
/// scripted outcome (the baseline monkeypatches `WpsRegistrar.try_pin`).
pub type PinAttempt =
    Box<dyn FnMut(&AccessPoint, &str, &mut dyn RadioInterface, [u8; 6]) -> AttemptOutcome + Send>;

/// Verify a stored WPS PIN: associate with the WPS registrar IE and run one
/// registrar session with the PIN; an M7 means the AP accepted it.
pub struct VerifyPinCampaign {
    core: VerifyCore,
    try_pin: Option<PinAttempt>,
}

impl VerifyPinCampaign {
    pub fn new(
        array: Box<dyn RadioArray + Send>,
        ap: AccessPoint,
        value: impl Into<String>,
        association_builder: AssociationBuilder,
    ) -> Self {
        Self {
            core: VerifyCore::new(
                array,
                ap,
                value.into(),
                association_builder,
                CaptureType::WpsPin,
            ),
            try_pin: None,
        }
    }

    /// Override the post-leaving-deauth settle wait (the baseline's test-patched
    /// `_LEAVING_ECHO_S`).
    pub fn with_leaving_echo(mut self, echo: Duration) -> Self {
        self.core.leaving_echo = echo;
        self
    }

    /// Inject the registrar attempt (tests); the default drives the real
    /// [`WpsRegistrar`].
    pub fn with_try_pin<F>(mut self, try_pin: F) -> Self
    where
        F: FnMut(&AccessPoint, &str, &mut dyn RadioInterface, [u8; 6]) -> AttemptOutcome
            + Send
            + 'static,
    {
        self.try_pin = Some(Box::new(try_pin));
        self
    }

    pub fn outcome(&self) -> Option<VerifyOutcome> {
        self.core.outcome()
    }

    pub fn error(&self) -> Option<&str> {
        self.core.error()
    }

    pub fn step(&self) -> &str {
        self.core.step()
    }

    pub fn value(&self) -> &str {
        self.core.value()
    }
}

impl Campaign for VerifyPinCampaign {
    fn key(&self) -> &'static str {
        "verify"
    }

    fn stoppable(&self) -> bool {
        false
    }

    fn idle_label(&self) -> &'static str {
        "Verify"
    }

    fn ineligible_reason(ap: &AccessPoint) -> Option<String>
    where
        Self: Sized,
    {
        hidden_ssid_reason(ap)
    }

    fn channel(&self) -> Option<Channel> {
        Some(self.core.ap.channel)
    }

    fn loop_body(&mut self, cx: &mut CampaignContext) -> Result<(), String> {
        self.core.run(cx, |core, iface, our_mac, our_mac_str, cx| {
            pin_exchange(core, iface, our_mac, our_mac_str, cx, &mut self.try_pin)
        })
    }
}

fn pin_exchange(
    core: &mut VerifyCore,
    iface: &mut dyn RadioInterface,
    our_mac: [u8; 6],
    _our_mac_str: &str,
    cx: &mut CampaignContext,
    try_pin: &mut Option<PinAttempt>,
) -> ExchangeResult {
    let wsc_2_0 = core.ap.wps_version.as_deref() == Some("2.0");
    let trailer = wps_assoc_ie(WPS_REQ_REGISTRAR, wsc_2_0);
    if let Some(reason) = associate_for_verify(core, iface, our_mac, Some(&trailer), cx)? {
        return Ok((VerifyOutcome::Error, Some(reason)));
    }
    let label = if core.value.is_empty() { EMPTY_PIN_LABEL } else { core.value.as_str() };
    core.log_step(cx, &format!("trying PIN {label}"));
    let outcome = match try_pin {
        Some(try_pin) => try_pin(&core.ap, &core.value, iface, our_mac),
        None => live_pin_attempt(&core.ap, &core.value, iface, our_mac),
    };
    match outcome.result {
        PinResult::Success => {
            core.log_step(cx, "M7 received");
            Ok((VerifyOutcome::Verified, None))
        }
        PinResult::FirstHalfWrong | PinResult::SecondHalfWrong => {
            Ok((VerifyOutcome::Rejected, None))
        }
        result => Ok((
            VerifyOutcome::Error,
            Some(if outcome.detail.is_empty() {
                result.as_str().to_string()
            } else {
                outcome.detail.clone()
            }),
        )),
    }
}

/// The production registrar attempt: EAP/WSC over the lease's live interface.
fn live_pin_attempt(
    ap: &AccessPoint,
    pin: &str,
    iface: &mut dyn RadioInterface,
    our_mac: [u8; 6],
) -> AttemptOutcome {
    let bssid = str_to_mac(&ap.bssid.to_string().to_lowercase()).unwrap_or([0u8; 6]);
    let wsc_2_0 = ap.wps_version.as_deref() == Some("2.0");
    let mut transport = WlanTransport::new(bssid, our_mac);
    transport.start(iface);
    let mut registrar = WpsRegistrar::new(
        LiveTransport::new(&transport, iface),
        &bssid,
        &our_mac,
        ap.channel.get(),
        wsc_2_0,
    );
    let outcome = registrar.try_pin(pin);
    drop(registrar);
    transport.stop(iface);
    outcome
}

fn hidden_ssid_reason(ap: &AccessPoint) -> Option<String> {
    if ap.is_hidden() { Some("hidden SSID: can't associate".to_string()) } else { None }
}

fn now_seconds() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs_f64())
        .unwrap_or(0.0)
}

fn panic_message(payload: &(dyn Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|message| (*message).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "unknown panic".to_string())
}

fn eapol_data(packet: &Packet) -> Option<&EapolPacketData> {
    match &packet.body {
        PacketBody::Eapol(data) => Some(data),
        _ => None,
    }
}

fn replay_counter(packet: &Packet) -> u64 {
    let Some(data) = eapol_data(packet) else {
        return 0;
    };
    let Some(bytes) = data.replay_counter.as_deref() else {
        return 0;
    };
    bytes.iter().fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte))
}

fn capitalize(word: &str) -> String {
    let mut chars = word.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

fn associate_for_verify(
    core: &mut VerifyCore,
    iface: &mut dyn RadioInterface,
    our_mac: [u8; 6],
    trailer: Option<&[u8]>,
    cx: &mut CampaignContext,
) -> Result<Option<String>, String> {
    let mut association = (core.association_builder)(iface, our_mac);
    if let Some(ies) = trailer {
        association.set_assoc_trailer_ies(ies);
    }
    association.start();
    core.step = "associating".to_string();
    let verdict = catch_unwind(AssertUnwindSafe(|| association.associate(ASSOC_ATTEMPTS)));
    association.stop();
    let associated = match verdict {
        Ok(associated) => associated,
        Err(payload) => resume_unwind(payload),
    };
    if associated {
        core.log_step(cx, "associated");
        Ok(None)
    } else {
        Ok(Some(association.fail_reason().unwrap_or_else(|| "association rejected".to_string())))
    }
}

fn psk_exchange(
    core: &mut VerifyCore,
    iface: &mut dyn RadioInterface,
    our_mac: [u8; 6],
    our_mac_str: &str,
    cx: &mut CampaignContext,
) -> ExchangeResult {
    let bssid = core.ap.bssid.to_string().to_lowercase();
    let base_rsn = core.ap.rsn_ie.clone().unwrap_or_else(generic_rsn_ie);
    let trailer = force_psk_akm(&base_rsn, AKM_PSK, false).unwrap_or_else(generic_rsn_ie);
    if let Some(reason) = associate_for_verify(core, iface, our_mac, Some(&trailer), cx)? {
        return Ok((VerifyOutcome::Error, Some(reason)));
    }

    let m1_predicate = |packet: &Packet| {
        let PacketBody::Eapol(data) = &packet.body else {
            return false;
        };
        data.msg_num == 1
            && data.nonce.is_some()
            && packet.base.dest == our_mac_str
            && packet.base.bssid == bssid
    };
    let Some(mut m1) = core.array.next_frame(&m1_predicate, M1_TIMEOUT) else {
        return Ok((VerifyOutcome::Error, Some("AP never sent M1".to_string())));
    };
    let mut replay = replay_counter(&m1);
    let ssid = core.ap.ssid_bytes.as_ref().map(|bytes| bytes.as_bytes()).unwrap_or_default();
    let pmk = derive_pmk(&core.value, ssid);
    let bssid_mac = str_to_mac(&bssid).map_err(|error| error.to_string())?;

    for attempt in 0..M2_ATTEMPTS {
        let Some(data) = eapol_data(&m1) else {
            return Ok((VerifyOutcome::Error, Some("AP never sent M1".to_string())));
        };
        let m1_nonce = data.nonce.clone().unwrap_or_default();
        let m1_key_info = data.key_info.unwrap_or(0);
        let snonce = random_nonce().map_err(|error| error.to_string())?;
        let kck = derive_ptk(&pmk, &bssid_mac, &our_mac, &m1_nonce, &snonce, KCK_LEN);
        let descriptor_bits = m1_key_info & KEY_DESCRIPTOR_VERSION_MASK;
        let version = KeyDescriptorVersion::from_u8(descriptor_bits as u8)
            .ok_or_else(|| format!("unsupported key descriptor version {descriptor_bits}"))?;
        let m2 = build_eapol_m2(&bssid_mac, &our_mac, &snonce, &kck, version, replay, &trailer)
            .map_err(|error| error.to_string())?;
        if !iface.send_until_ack(&m2, M2_RESENDS).map_err(|error| error.to_string())? {
            return Ok((VerifyOutcome::Error, Some("AP never ACKed M2".to_string())));
        }
        core.log_step(cx, "[cyan bold]M1 → M2[/]: sending our MIC");
        let reply = core.array.next_frame(
            &|packet| answers_m2(packet, our_mac_str, &bssid, replay),
            EAPOL_REPLY_TIMEOUT,
        );
        let Some(reply) = reply else {
            return Ok((VerifyOutcome::Error, Some("no reply after M2".to_string())));
        };
        if let PacketBody::Deauth { reason } = &reply.body {
            let kind = reply.base.type_label.as_str();
            let reason = reason.unwrap_or(0);
            core.log_step(cx, &format!("{} received (reason {reason})", capitalize(kind)));
            // hostapd stops re-sending M1 at its retry limit and deauths instead
            if attempt > 0 && reason == REASON_4WAY_HANDSHAKE_TIMEOUT {
                return Ok((VerifyOutcome::Rejected, None));
            }
            return Ok((
                VerifyOutcome::Error,
                Some(format!("AP sent {kind} (reason {reason}) after M2")),
            ));
        }
        let msg_num = eapol_data(&reply).map(|data| data.msg_num).unwrap_or(0);
        if msg_num == 3 {
            core.log_step(cx, "[cyan bold]M3[/]: AP accepted our MIC");
            return Ok((VerifyOutcome::Verified, None));
        }
        replay = replay_counter(&reply);
        m1 = reply;
    }
    Ok((VerifyOutcome::Rejected, None))
}

fn answers_m2(packet: &Packet, our_mac_str: &str, bssid: &str, replay: u64) -> bool {
    if packet.base.dest != our_mac_str || packet.base.bssid != bssid {
        return false;
    }
    match &packet.body {
        PacketBody::Deauth { .. } => true,
        PacketBody::Eapol(data) => {
            (data.msg_num == 1 && data.nonce.is_some() && replay_counter(packet) > replay)
                || data.msg_num == 3
        }
        _ => false,
    }
}

fn wep_exchange(
    core: &mut VerifyCore,
    iface: &mut dyn RadioInterface,
    our_mac: [u8; 6],
    _our_mac_str: &str,
    cx: &mut CampaignContext,
    arp_gap: Duration,
) -> ExchangeResult {
    let bssid = core.ap.bssid.to_string().to_lowercase();
    let key = parse_wep_key(&core.value);
    core.log_step(cx, "listening for WEP data");
    if core.array.next_frame(&|packet| decrypts(packet, &bssid, &key), PASSIVE_LISTEN).is_some() {
        core.log_step(cx, "WEP data decrypted");
        return Ok((VerifyOutcome::Verified, None));
    }

    if let Some(reason) = associate_for_verify(core, iface, our_mac, None, cx)? {
        return Ok((VerifyOutcome::Error, Some(reason)));
    }
    let plaintext =
        arp_request_plaintext(&our_mac, &[0xc0, 0xa8, 0x01, 0xfe], &[0xc0, 0xa8, 0x01, 0x01])
            .map_err(|error| error.to_string())?;
    let iv = os_random(3).map_err(|error| error.to_string())?;
    let mut seed = iv.clone();
    seed.extend_from_slice(&key);
    let keystream = rc4_keystream(&seed, plaintext.len() + 4);
    let bssid_mac = str_to_mac(&bssid).map_err(|error| error.to_string())?;
    // ToDS + Protected data to broadcast, through the AP
    let mut frame = mac_header([0x08, 0x41], &bssid_mac, &our_mac, &BROADCAST_MAC, [0, 0]);
    frame.extend_from_slice(&iv);
    frame.push(0x00);
    let encrypted = wep_encrypt(&keystream, &plaintext).map_err(|error| error.to_string())?;
    frame.extend_from_slice(&encrypted);
    for _ in 0..ARP_SENDS {
        iface.send_no_wait(&frame).map_err(|error| error.to_string())?;
        if !arp_gap.is_zero() {
            thread::sleep(arp_gap);
        }
    }
    core.log_step(cx, "encrypted ARP request sent");
    let relayed = core.array.next_frame(&|packet| decrypts(packet, &bssid, &key), RELAY_LISTEN);
    if relayed.is_some() {
        core.log_step(cx, "AP relayed our ARP; decrypted");
        return Ok((VerifyOutcome::Verified, None));
    }
    Ok((VerifyOutcome::Rejected, None))
}

fn decrypts(packet: &Packet, bssid: &str, key: &[u8]) -> bool {
    if packet.base.bssid != bssid {
        return false;
    }
    let PacketBody::WepData { iv: Some(iv), cipher: Some(cipher) } = &packet.body else {
        return false;
    };
    if iv.is_empty() || cipher.len() < LLC_SNAP_HEADER.len() {
        return false;
    }
    let mut seed = iv.clone();
    seed.extend_from_slice(key);
    let keystream = rc4_keystream(&seed, LLC_SNAP_HEADER.len());
    cipher.iter().zip(keystream.iter()).map(|(c, k)| c ^ k).eq(LLC_SNAP_HEADER)
}

fn parse_wep_key(value: &str) -> Vec<u8> {
    decode_hex(value).unwrap_or_else(|| value.as_bytes().to_vec())
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    let cleaned: Vec<u8> = value.bytes().filter(|byte| !byte.is_ascii_whitespace()).collect();
    if cleaned.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    for pair in cleaned.chunks_exact(2) {
        out.push((hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?);
    }
    Some(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::io;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};

    use wifit3_protocol::eapol::{HMAC_MD5_RC4, HMAC_SHA1_AES, LLC_SNAP_EAPOL};
    use wifit3_protocol::packet::PacketBase;
    use wifit3_protocol::parser::WlanFrameParser;
    use wifit3_protocol::wep::icv;
    use wifit3_protocol::wpa::eapol_mic;
    use wifit3_types::newtypes::{Bssid, SsidBytes};
    use wifit3_wireless::radio::{RadioLease, RxCallback};
    use wifit3_wireless::station::{AssocState, Association};

    const BSSID: &str = "00:11:22:33:44:55";
    const OUR_MAC: &str = "00:aa:bb:cc:dd:ee";
    const OUR_MAC_BYTES: [u8; 6] = [0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];

    // ----- fakes ---------------------------------------------------------------

    #[derive(Default)]
    struct IfaceLog {
        acked_sends: Vec<Vec<u8>>,
        plain_sends: Vec<Vec<u8>>,
        ack_calls: usize,
    }

    #[derive(Clone)]
    struct FakeIface {
        log: Arc<Mutex<IfaceLog>>,
        acked: bool,
    }

    impl FakeIface {
        fn new(acked: bool) -> Self {
            Self { log: Arc::default(), acked }
        }
        fn acked_sends(&self) -> Vec<Vec<u8>> {
            self.log.lock().unwrap().acked_sends.clone()
        }
        fn plain_sends(&self) -> Vec<Vec<u8>> {
            self.log.lock().unwrap().plain_sends.clone()
        }
        fn all_sent(&self) -> Vec<Vec<u8>> {
            let log = self.log.lock().unwrap();
            log.acked_sends.iter().chain(log.plain_sends.iter()).cloned().collect()
        }
        fn ack_calls(&self) -> usize {
            self.log.lock().unwrap().ack_calls
        }
    }

    impl RadioInterface for FakeIface {
        fn current_channel(&self) -> Channel {
            Channel::new(1)
        }
        fn set_channel(&mut self, _channel: Channel) -> io::Result<()> {
            Ok(())
        }
        fn send_no_wait(&mut self, frame: &[u8]) -> io::Result<()> {
            self.log.lock().unwrap().plain_sends.push(frame.to_vec());
            Ok(())
        }
        fn send_until_ack(&mut self, frame: &[u8], _max_retries: usize) -> io::Result<bool> {
            let mut log = self.log.lock().unwrap();
            log.acked_sends.push(frame.to_vec());
            log.ack_calls += 1;
            Ok(self.acked)
        }
        fn enable_rx_acks(&mut self) -> io::Result<()> {
            Ok(())
        }
        fn disable_rx_acks(&mut self) -> io::Result<()> {
            Ok(())
        }
        fn register_rx_callback(&mut self, _callback: RxCallback) -> u64 {
            0
        }
        fn unregister_rx_callback(&mut self, _id: u64) {}
    }

    struct FakeLease {
        iface: FakeIface,
        am_mac: [u8; 6],
    }

    impl RadioLease for FakeLease {
        fn interface(&mut self) -> &mut dyn RadioInterface {
            &mut self.iface
        }
        fn active_monitor_mac(&self) -> Option<[u8; 6]> {
            Some(self.am_mac)
        }
        fn set_random_mac(&mut self) -> io::Result<[u8; 6]> {
            Ok(self.am_mac)
        }
    }

    /// Scripted RX: `next_frame` hands out `frames` in order (`None` = a
    /// timeout; `None` once they run out), consuming one entry per call;
    /// `wait_until` evaluates once, since its waits are wall-clock.
    struct FakeArray {
        ap: AccessPoint,
        frames: Mutex<VecDeque<Option<Packet>>>,
        iface: FakeIface,
        leased: Arc<Mutex<Vec<LeaseSpec>>>,
    }

    impl FakeArray {
        fn new(ap: AccessPoint, frames: Vec<Option<Packet>>, acked: bool) -> Self {
            Self {
                ap,
                frames: Mutex::new(frames.into()),
                iface: FakeIface::new(acked),
                leased: Arc::default(),
            }
        }
    }

    impl RadioArray for FakeArray {
        fn wait_until(
            &self,
            condition: &mut dyn FnMut() -> bool,
            _timeout: Duration,
            _poll: Duration,
        ) -> bool {
            condition()
        }
        fn lease(&self, spec: LeaseSpec) -> io::Result<Box<dyn RadioLease + Send>> {
            self.leased.lock().unwrap().push(spec);
            Ok(Box::new(FakeLease { iface: self.iface.clone(), am_mac: OUR_MAC_BYTES }))
        }
        fn access_point(&self, bssid: &str) -> Option<AccessPoint> {
            self.ap.bssid.to_string().eq_ignore_ascii_case(bssid).then(|| self.ap.clone())
        }
        fn clients(&self) -> Vec<(String, wifit3_types::models::Client)> {
            Vec::new()
        }
        fn forged_macs(&self) -> Vec<String> {
            Vec::new()
        }
        fn guessid(&self, _ap: &AccessPoint) -> String {
            String::new()
        }
        fn decloak(
            &self,
            _ap: &AccessPoint,
            _ssid: &str,
            _method: &str,
            _reveal_frame: Option<Vec<u8>>,
        ) {
        }
        fn next_frame(
            &self,
            predicate: &dyn Fn(&Packet) -> bool,
            _timeout: Duration,
        ) -> Option<Packet> {
            let frame = self.frames.lock().unwrap().pop_front()??;
            predicate(&frame).then_some(frame)
        }
        fn set_handshake_pmkid_akm(&self, _bssid: &str, _client_mac: &str, _akm: u8) {}
    }

    #[derive(Clone)]
    struct AssocScript {
        associated: bool,
        panic_message: Option<String>,
        trailer: Arc<Mutex<Vec<u8>>>,
    }

    impl AssocScript {
        fn new(associated: bool) -> Self {
            Self { associated, panic_message: None, trailer: Arc::default() }
        }
        fn crashing(message: &str) -> Self {
            Self {
                associated: false,
                panic_message: Some(message.to_string()),
                trailer: Arc::default(),
            }
        }
        fn builder(&self) -> AssociationBuilder {
            let script = self.clone();
            Box::new(move |_iface: &mut dyn RadioInterface, _our_mac: [u8; 6]| {
                Box::new(ScriptedAssociation { script: script.clone() }) as Box<dyn Association>
            })
        }
    }

    struct ScriptedAssociation {
        script: AssocScript,
    }

    impl Association for ScriptedAssociation {
        fn start(&mut self) {}
        fn stop(&mut self) {}
        fn set_assoc_trailer_ies(&mut self, ies: &[u8]) {
            *self.script.trailer.lock().unwrap() = ies.to_vec();
        }
        fn authenticate(&mut self) -> bool {
            true
        }
        fn auth_status(&self) -> Option<u16> {
            Some(0)
        }
        fn associate(&mut self, _attempts: usize) -> bool {
            if let Some(message) = &self.script.panic_message {
                panic!("{message}");
            }
            self.script.associated
        }
        fn fail_reason(&self) -> Option<String> {
            None
        }
        fn associate_as(&mut self, _ssid_bytes: &[u8]) -> Option<u16> {
            Some(0)
        }
        fn state(&self) -> AssocState {
            AssocState::Associated
        }
        fn assoc_req_frame(&self, _ssid_bytes: &[u8]) -> Vec<u8> {
            Vec::new()
        }
    }

    // ----- fixtures --------------------------------------------------------------

    fn test_ap(heard: bool) -> AccessPoint {
        let mut ap = AccessPoint::new(Bssid::parse(BSSID).expect("bssid"));
        ap.ssid = Some("TestNet".to_string());
        ap.ssid_bytes = Some(SsidBytes::new(b"TestNet"));
        ap.channel = Channel::new(1);
        if !heard {
            ap.last_seen = 0.0;
        }
        ap
    }

    struct Built<C> {
        campaign: C,
        iface: FakeIface,
        leased: Arc<Mutex<Vec<LeaseSpec>>>,
    }

    impl<C: Campaign> Built<C> {
        fn run(mut self) -> (C, Vec<String>, FakeIface, Vec<LeaseSpec>) {
            let logs = Arc::new(Mutex::new(Vec::new()));
            let sink = Arc::clone(&logs);
            let mut cx = CampaignContext::new(
                Arc::new(AtomicBool::new(false)),
                Box::new(move |message| sink.lock().unwrap().push(message)),
            );
            self.campaign.loop_body(&mut cx).expect("loop");
            let lines = logs.lock().unwrap().clone();
            let leased = self.leased.lock().unwrap().clone();
            (self.campaign, lines, self.iface, leased)
        }
    }

    fn build_psk(
        ap: AccessPoint,
        frames: Vec<Option<Packet>>,
        acked: bool,
        value: &str,
        script: &AssocScript,
    ) -> Built<VerifyPskCampaign> {
        let array = FakeArray::new(ap.clone(), frames, acked);
        let iface = array.iface.clone();
        let leased = Arc::clone(&array.leased);
        let campaign = VerifyPskCampaign::new(Box::new(array), ap, value, script.builder())
            .with_leaving_echo(Duration::ZERO);
        Built { campaign, iface, leased }
    }

    fn build_wep(
        ap: AccessPoint,
        frames: Vec<Option<Packet>>,
        acked: bool,
        value: &str,
        script: &AssocScript,
    ) -> Built<VerifyWepCampaign> {
        let array = FakeArray::new(ap.clone(), frames, acked);
        let iface = array.iface.clone();
        let leased = Arc::clone(&array.leased);
        let campaign = VerifyWepCampaign::new(Box::new(array), ap, value, script.builder())
            .with_leaving_echo(Duration::ZERO)
            .with_arp_gap(Duration::ZERO);
        Built { campaign, iface, leased }
    }

    /// A `TestNet` AP, PSK verify, association scripted to succeed.
    fn psk(
        frames: Vec<Option<Packet>>,
        acked: bool,
        ap: AccessPoint,
        value: &str,
    ) -> Built<VerifyPskCampaign> {
        build_psk(ap, frames, acked, value, &AssocScript::new(true))
    }

    /// A PIN verify with the registrar attempt scripted (the baseline
    /// monkeypatches `WpsRegistrar.try_pin`); `seen` records the PINs tried.
    fn build_pin(
        ap: AccessPoint,
        value: &str,
        outcome: AttemptOutcome,
        seen: Arc<Mutex<Vec<String>>>,
    ) -> Built<VerifyPinCampaign> {
        let array = FakeArray::new(ap.clone(), Vec::new(), true);
        let iface = array.iface.clone();
        let leased = Arc::clone(&array.leased);
        let recorder = Arc::clone(&seen);
        let campaign =
            VerifyPinCampaign::new(Box::new(array), ap, value, AssocScript::new(true).builder())
                .with_leaving_echo(Duration::ZERO)
                .with_try_pin(move |_ap, pin, _iface, _mac| {
                    recorder.lock().unwrap().push(pin.to_string());
                    outcome.clone()
                });
        Built { campaign, iface, leased }
    }

    fn pin(
        ap: AccessPoint,
        value: &str,
        outcome: AttemptOutcome,
    ) -> (Built<VerifyPinCampaign>, Arc<Mutex<Vec<String>>>) {
        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        (build_pin(ap, value, outcome, Arc::clone(&seen)), seen)
    }

    fn eapol_from_ap(msg_num: u8, replay: u64, version: KeyDescriptorVersion) -> Packet {
        Packet {
            base: PacketBase {
                type_label: "eapol".to_string(),
                type_id: 2,
                subtype_id: 0,
                bssid: BSSID.to_string(),
                source: BSSID.to_string(),
                dest: OUR_MAC.to_string(),
                to_ds: false,
                from_ds: true,
                rssi: -50,
                raw: vec![0u8; 30],
                ssid: None,
                ssid_bytes: None,
            },
            body: PacketBody::Eapol(EapolPacketData {
                msg_num,
                replay_counter: Some(replay.to_be_bytes().to_vec()),
                nonce: Some(vec![0x11; 32]),
                key_info: Some(0x0088 | u16::from(version.as_u8())),
                ..EapolPacketData::default()
            }),
        }
    }

    fn deauth_from_ap(reason: u16) -> Packet {
        Packet {
            base: PacketBase {
                type_label: "deauth".to_string(),
                type_id: 0,
                subtype_id: 12,
                bssid: BSSID.to_string(),
                source: BSSID.to_string(),
                dest: OUR_MAC.to_string(),
                to_ds: false,
                from_ds: false,
                rssi: -50,
                raw: vec![0u8; 26],
                ssid: None,
                ssid_bytes: None,
            },
            body: PacketBody::Deauth { reason: Some(reason) },
        }
    }

    fn wep_data_from_ap(key_hex: &str) -> Packet {
        let iv = vec![0x01, 0x02, 0x03];
        let mut plain = LLC_SNAP_HEADER.to_vec();
        plain.extend_from_slice(&[0x08, 0x06]);
        plain.extend_from_slice(b"arp-body");
        let mut blob = plain.clone();
        blob.extend_from_slice(&icv(&plain));
        let mut seed = iv.clone();
        seed.extend_from_slice(&parse_wep_key(key_hex));
        let keystream = rc4_keystream(&seed, blob.len());
        let cipher = blob.iter().zip(keystream.iter()).map(|(b, k)| b ^ k).collect();
        Packet {
            base: PacketBase {
                type_label: "wep_data".to_string(),
                type_id: 2,
                subtype_id: 0,
                bssid: BSSID.to_string(),
                source: BSSID.to_string(),
                dest: "ff:ff:ff:ff:ff:ff".to_string(),
                to_ds: false,
                from_ds: true,
                rssi: -50,
                raw: vec![0u8; 30],
                ssid: None,
                ssid_bytes: None,
            },
            body: PacketBody::WepData { iv: Some(iv), cipher: Some(cipher) },
        }
    }

    // ----- the mirrored tests ----------------------------------------------------

    #[test]
    fn verify_runs_on_a_lease_of_the_targets_channel() {
        let built = psk(
            vec![
                Some(eapol_from_ap(1, 1, HMAC_SHA1_AES)),
                Some(eapol_from_ap(3, 2, HMAC_SHA1_AES)),
            ],
            true,
            test_ap(true),
            "pw",
        );
        let (_, _, _, leased) = built.run();
        assert_eq!(leased.len(), 1);
        assert_eq!(leased[0].channel, Channel::new(1));
        assert_eq!(leased[0].bssid, Some(Bssid::parse(BSSID).expect("bssid")));
        assert!(leased[0].enable_rx_acks);
        assert!(leased[0].active_monitor);
    }

    #[test]
    fn verify_psk_m3_is_verified() {
        let built = psk(
            vec![
                Some(eapol_from_ap(1, 1, HMAC_SHA1_AES)),
                Some(eapol_from_ap(3, 2, HMAC_SHA1_AES)),
            ],
            true,
            test_ap(true),
            "pw",
        );
        let (campaign, logs, _, _) = built.run();
        assert_eq!((campaign.outcome(), campaign.error()), (Some(VerifyOutcome::Verified), None));
        assert_eq!(
            logs,
            vec![
                treelog::branch("associated"),
                treelog::branch("[cyan bold]M1 → M2[/]: sending our MIC"),
                treelog::branch("[cyan bold]M3[/]: AP accepted our MIC"),
            ]
        );
    }

    #[test]
    fn verify_psk_m2_takes_the_m1s_key_descriptor_version() {
        let built = psk(
            vec![Some(eapol_from_ap(1, 1, HMAC_MD5_RC4)), Some(eapol_from_ap(3, 2, HMAC_MD5_RC4))],
            true,
            test_ap(true),
            "pw",
        );
        let (_, _, iface, _) = built.run();
        let sent = iface.acked_sends();
        let m2 = WlanFrameParser::parse_80211_frame(&sent[0], 0).expect("parse M2");
        assert_eq!(m2.eapol().and_then(|data| data.key_info), Some(0x0109));
    }

    #[test]
    fn verify_psk_m3_after_a_resent_m1_is_verified() {
        let built = psk(
            vec![
                Some(eapol_from_ap(1, 1, HMAC_SHA1_AES)),
                Some(eapol_from_ap(1, 2, HMAC_SHA1_AES)),
                Some(eapol_from_ap(3, 3, HMAC_SHA1_AES)),
            ],
            true,
            test_ap(true),
            "pw",
        );
        let (campaign, _, _, _) = built.run();
        assert_eq!(campaign.outcome(), Some(VerifyOutcome::Verified));
    }

    #[test]
    fn verify_psk_m1_resent_after_each_m2_is_rejected() {
        let built = psk(
            vec![
                Some(eapol_from_ap(1, 1, HMAC_SHA1_AES)),
                Some(eapol_from_ap(1, 2, HMAC_SHA1_AES)),
                Some(eapol_from_ap(1, 3, HMAC_SHA1_AES)),
                Some(eapol_from_ap(1, 4, HMAC_SHA1_AES)),
            ],
            true,
            test_ap(true),
            "pw",
        );
        let (campaign, _, iface, _) = built.run();
        assert_eq!((campaign.outcome(), campaign.error()), (Some(VerifyOutcome::Rejected), None));
        assert_eq!(iface.ack_calls(), 3);
    }

    #[test]
    fn verify_psk_deauth_after_a_resent_m1_is_rejected() {
        let built = psk(
            vec![
                Some(eapol_from_ap(1, 2, HMAC_SHA1_AES)),
                Some(eapol_from_ap(1, 3, HMAC_SHA1_AES)),
                Some(deauth_from_ap(15)),
            ],
            true,
            test_ap(true),
            "pw",
        );
        let (campaign, _, _, _) = built.run();
        assert_eq!((campaign.outcome(), campaign.error()), (Some(VerifyOutcome::Rejected), None));
    }

    #[test]
    fn verify_psk_deauth_after_a_resent_m1_for_another_reason_is_an_error() {
        let built = psk(
            vec![
                Some(eapol_from_ap(1, 2, HMAC_SHA1_AES)),
                Some(eapol_from_ap(1, 3, HMAC_SHA1_AES)),
                Some(deauth_from_ap(2)),
            ],
            true,
            test_ap(true),
            "pw",
        );
        let (campaign, _, _, _) = built.run();
        assert_eq!(
            (campaign.outcome(), campaign.error()),
            (Some(VerifyOutcome::Error), Some("AP sent deauth (reason 2) after M2"))
        );
    }

    #[test]
    fn verify_psk_deauth_before_any_resent_m1_is_an_error() {
        let built = psk(
            vec![Some(eapol_from_ap(1, 1, HMAC_SHA1_AES)), Some(deauth_from_ap(15))],
            true,
            test_ap(true),
            "pw",
        );
        let (campaign, _, _, _) = built.run();
        assert_eq!(
            (campaign.outcome(), campaign.error()),
            (Some(VerifyOutcome::Error), Some("AP sent deauth (reason 15) after M2"))
        );
    }

    #[test]
    fn verify_psk_no_reply_after_m2_is_an_error() {
        let built =
            psk(vec![Some(eapol_from_ap(1, 1, HMAC_SHA1_AES)), None], true, test_ap(true), "pw");
        let (campaign, _, _, _) = built.run();
        assert_eq!(
            (campaign.outcome(), campaign.error()),
            (Some(VerifyOutcome::Error), Some("no reply after M2"))
        );
    }

    #[test]
    fn verify_psk_unacked_m2_is_an_error() {
        let built = psk(vec![Some(eapol_from_ap(1, 1, HMAC_SHA1_AES))], false, test_ap(true), "pw");
        let (campaign, _, _, _) = built.run();
        assert_eq!(
            (campaign.outcome(), campaign.error()),
            (Some(VerifyOutcome::Error), Some("AP never ACKed M2"))
        );
    }

    #[test]
    fn verify_psk_no_m1_is_an_error() {
        let built = psk(vec![None], true, test_ap(true), "pw");
        let (campaign, _, _, _) = built.run();
        assert_eq!(
            (campaign.outcome(), campaign.error()),
            (Some(VerifyOutcome::Error), Some("AP never sent M1"))
        );
    }

    #[test]
    fn verify_errors_when_the_association_fails() {
        let built = build_psk(test_ap(true), Vec::new(), true, "pw", &AssocScript::new(false));
        let (campaign, _, _, _) = built.run();
        assert_eq!(
            (campaign.outcome(), campaign.error()),
            (Some(VerifyOutcome::Error), Some("association rejected"))
        );
    }

    #[test]
    fn verify_errors_when_the_ap_is_not_heard() {
        let built = psk(Vec::new(), true, test_ap(false), "pw");
        let (campaign, _, _, leased) = built.run();
        assert_eq!(
            (campaign.outcome(), campaign.error()),
            (Some(VerifyOutcome::Error), Some("AP not heard on channel 1"))
        );
        assert!(leased.is_empty());
    }

    #[test]
    fn a_crashed_exchange_is_an_error_and_still_sends_the_leaving_deauth() {
        let built =
            build_psk(test_ap(true), Vec::new(), true, "pw", &AssocScript::crashing("USB gone"));
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let (campaign, _, iface, _) = built.run();
        std::panic::set_hook(previous);
        assert_eq!(
            (campaign.outcome(), campaign.error()),
            (Some(VerifyOutcome::Error), Some("USB gone"))
        );
        let leaving = iface.plain_sends().first().cloned().expect("leaving deauth");
        assert_eq!(leaving[0], 0xc0);
        assert_eq!(&leaving[4..10], &str_to_mac(BSSID).expect("bssid"));
        assert_eq!(&leaving[10..16], &OUR_MAC_BYTES);
    }

    #[test]
    fn verify_wep_key_decrypting_passive_data_is_verified() {
        let packet = wep_data_from_ap("1234567890");
        let built = build_wep(
            test_ap(true),
            vec![Some(packet.clone()), Some(packet)],
            true,
            "1234567890",
            &AssocScript::new(true),
        );
        let (campaign, _, _, _) = built.run();
        assert_eq!((campaign.outcome(), campaign.error()), (Some(VerifyOutcome::Verified), None));
    }

    #[test]
    fn verify_wep_key_that_decrypts_nothing_is_rejected() {
        let packet = wep_data_from_ap("1234567890");
        let built = build_wep(
            test_ap(true),
            vec![Some(packet.clone()), Some(packet)],
            true,
            "0987654321",
            &AssocScript::new(true),
        );
        let (campaign, _, _, _) = built.run();
        assert_eq!((campaign.outcome(), campaign.error()), (Some(VerifyOutcome::Rejected), None));
    }

    #[test]
    fn verify_is_ineligible_on_a_hidden_ssid() {
        let mut hidden = AccessPoint::new(Bssid::parse(BSSID).expect("bssid"));
        hidden.channel = Channel::new(1);
        for campaign in [
            VerifyPskCampaign::ineligible_reason,
            VerifyWepCampaign::ineligible_reason,
            VerifyPinCampaign::ineligible_reason,
        ] {
            assert_eq!(campaign(&hidden), Some("hidden SSID: can't associate".to_string()));
            assert_eq!(campaign(&test_ap(true)), None);
        }
    }

    #[test]
    fn verify_pin_success_is_verified() {
        let (built, seen) = pin(
            test_ap(true),
            "12345670",
            AttemptOutcome {
                result: PinResult::Success,
                pin: "12345670".to_string(),
                ..AttemptOutcome::default()
            },
        );
        let (campaign, logs, _, _) = built.run();
        assert_eq!((campaign.outcome(), campaign.error()), (Some(VerifyOutcome::Verified), None));
        assert_eq!(*seen.lock().unwrap(), vec!["12345670".to_string()]);
        assert!(logs.contains(&treelog::branch("associated")));
        assert!(logs.contains(&treelog::branch("trying PIN 12345670")));
        assert!(logs.contains(&treelog::branch("M7 received")));
    }

    #[test]
    fn verify_pin_wrong_halves_are_rejected() {
        for result in [PinResult::FirstHalfWrong, PinResult::SecondHalfWrong] {
            let (built, _) = pin(
                test_ap(true),
                "12345670",
                AttemptOutcome { result, pin: "12345670".to_string(), ..AttemptOutcome::default() },
            );
            let (campaign, _, _, _) = built.run();
            assert_eq!(
                (campaign.outcome(), campaign.error()),
                (Some(VerifyOutcome::Rejected), None)
            );
        }
    }

    #[test]
    fn verify_pin_tries_an_empty_pin() {
        let (built, seen) = pin(
            test_ap(true),
            "",
            AttemptOutcome {
                result: PinResult::Success,
                pin: String::new(),
                ..AttemptOutcome::default()
            },
        );
        let (campaign, logs, _, _) = built.run();
        assert_eq!(campaign.outcome(), Some(VerifyOutcome::Verified));
        assert_eq!(*seen.lock().unwrap(), vec![String::new()]);
        assert!(logs.contains(&treelog::branch("trying PIN <empty>")));
    }

    #[test]
    fn verify_pin_session_failure_is_an_error() {
        let (built, _) = pin(
            test_ap(true),
            "12345670",
            AttemptOutcome {
                result: PinResult::ProtoError,
                pin: "1".to_string(),
                detail: "AP locked".to_string(),
                ..AttemptOutcome::default()
            },
        );
        let (campaign, _, _, _) = built.run();
        assert_eq!(
            (campaign.outcome(), campaign.error()),
            (Some(VerifyOutcome::Error), Some("AP locked"))
        );
    }

    #[test]
    fn verify_psk_m2_mic_is_keyed_by_the_ssid_bytes() {
        // (SSID element, ap.ssid as the parser decodes it)
        let cases: [(&[u8], &str); 2] = [(b"Caf\xc3\xa9", "Café"), (b"Caf\xe9", "Caf")];
        for (ssid_bytes, ssid) in cases {
            let mut ap = test_ap(true);
            ap.ssid = Some(ssid.to_string());
            ap.ssid_bytes = Some(SsidBytes::new(ssid_bytes));
            let built = psk(
                vec![
                    Some(eapol_from_ap(1, 1, HMAC_SHA1_AES)),
                    Some(eapol_from_ap(3, 2, HMAC_SHA1_AES)),
                ],
                true,
                ap,
                "pw",
            );
            let (_, _, iface, _) = built.run();
            let sent = iface.all_sent();
            let m2_frame = sent
                .iter()
                .find(|frame| frame.windows(LLC_SNAP_EAPOL.len()).any(|w| w == LLC_SNAP_EAPOL))
                .expect("M2 frame");
            let eapol_start = m2_frame
                .windows(LLC_SNAP_EAPOL.len())
                .position(|w| w == LLC_SNAP_EAPOL)
                .expect("EAPOL marker")
                + LLC_SNAP_EAPOL.len();
            let eapol = &m2_frame[eapol_start..];
            let snonce = &eapol[17..49];
            let mic = &eapol[81..97];
            let kck = derive_ptk(
                &derive_pmk("pw", ssid_bytes),
                &str_to_mac(BSSID).expect("bssid"),
                &OUR_MAC_BYTES,
                &[0x11; 32],
                snonce,
                KCK_LEN,
            );
            let mut zeroed = eapol[..81].to_vec();
            zeroed.extend_from_slice(&[0u8; 16]);
            zeroed.extend_from_slice(&eapol[97..]);
            assert_eq!(eapol_mic(&kck, &zeroed), mic);
        }
    }
}

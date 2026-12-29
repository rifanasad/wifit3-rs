//! Active decloak: guess a hidden AP's SSID by naming candidates at it, one
//! method at a time (`campaigns/decloak.py`).
//!
//! Each enabled method sweeps every candidate before the next begins,
//! cheapest first: directed Probe Requests (hardware-retried, so a miss is a
//! real miss), then broadcast Probe Requests (one frame, never ACKed, but
//! some radios answer only these), then Association Requests (no SSID in the
//! Auth exchange, so it reaches a radio that ignores probes entirely). All of
//! it runs inside one device claim, so the card HW-ACKs the AP's replies
//! throughout instead of making it retransmit them.
//!
//! Typed differences (plan §41.9): the baseline's `async with lease` /
//! awaited TX becomes the blocking [`RadioInterface`] surface on the
//! campaign's worker thread (lease released on Drop); the reveal poll watches
//! `array.access_point(...)` instead of a live `ap.ssid` alias (the registry
//! is the source of truth); the auth/assoc exchange is the injectable
//! [`Association`] boundary — the baseline's own tests inject a fake the same
//! way; and `KnownDecloakCampaign` reads the remembered SSID from a passed
//! `Config` at construction (the baseline reads the process-global config
//! inside `visible()`), so `new` returns `None` when nothing is remembered.

use std::io;
use std::thread;
use std::time::{Duration, Instant};

use wifit3_fingerprint::strip_suffix;
use wifit3_protocol::deauth::build_client_leaving;
use wifit3_protocol::ie::SSID_MAX_OCTETS;
use wifit3_protocol::mac::{
    BROADCAST_MAC, mac_to_str, random_client_mac, random_hex_token, str_to_mac,
};
use wifit3_protocol::probe::probe_req;
use wifit3_storage::config::Config;
use wifit3_types::models::AccessPoint;
use wifit3_types::newtypes::Channel;
use wifit3_wireless::radio::{LeaseSpec, RadioArray, RadioInterface};
use wifit3_wireless::station::{AssocState, Association};

use crate::campaign::{Campaign, CampaignContext};
use crate::treelog;

/// How long to watch for the AP naming itself after one probe.
pub const PROBE_RESPONSE_WAIT: Duration = Duration::from_millis(150);
/// Open-System auth wait (the baseline's `AUTH_TIMEOUT_S`).
pub const AUTH_TIMEOUT: Duration = Duration::from_millis(500);
/// Association wait (the baseline's `ASSOC_TIMEOUT_S`).
pub const ASSOC_TIMEOUT: Duration = Duration::from_secs(1);
/// Reveal-poll interval (the baseline's `asyncio.sleep(0.03)`).
const PROBE_POLL: Duration = Duration::from_millis(30);

/// In-house list: keep growing it, do not import anyone else's.
pub const SIBLING_SUFFIXES: &[&str] = &[
    "",
    "-Guest",
    "_Guest",
    " Guest",
    "-guest",
    "_guest",
    " guest",
    "-GUEST",
    "_GUEST",
    " GUEST",
    "-Visitor",
    "_Visitor",
    " Visitor",
    // IoT / Smart Home (Segmented 2.4GHz networks)
    "-IoT",
    "_IoT",
    " IoT",
    "-iot",
    "_iot",
    " iot",
    "-IOT",
    "_IOT",
    " IOT",
    "-Smart",
    "_Smart",
    " Smart",
    "-2.4G",
    "_2.4G",
    " 2.4G",
    "-2.4GHz",
    "_2.4GHz",
    " 2.4GHz",
    "-2G",
    "_2G",
    " 2G",
    "-2",
    "_2",
    " 2",
    "2",
    "-5G",
    "_5G",
    " 5G",
    "-5GHz",
    "_5GHz",
    " 5GHz",
    "-5",
    "_5",
    // Guest <-> Band
    "-Guest-2.4G",
    "_Guest_2G",
    "-Guest 2G",
    "-Guest-2.4G",
    "-Guest-5G",
    "_Guest_5G",
    "-Guest 5G",
    "-Guest-5G",
    "-5G-GUEST",
    "_5G-GUEST",
    "-2.4G-GUEST",
    "_2.4G-GUEST",
    "-5G_Guest",
    "_5G_Guest",
    "-2.4G_Guest",
    "_2.4G_Guest",
    // Extenders & Repeaters
    "-EXT",
    "_EXT",
    " EXT",
    "-Ext",
    "_Ext",
    " Ext",
    "-ext",
    "_ext",
    " ext",
    "-EXT2G",
    "_EXT2G",
    "-EXT5G",
    "_EXT5G",
    "-RE",
    "_RE",
];

/// The modal's output: the exact SSIDs to send and which methods send them.
/// Methods run in this order, each sweeping every SSID before the next starts.
#[derive(Debug, Clone)]
pub struct DecloakInput {
    pub candidate_ssids: Vec<String>,
    pub use_directed_probe: bool,
    pub use_broadcast_probe: bool,
    pub use_authassoc_probe: bool,
}

impl Default for DecloakInput {
    fn default() -> Self {
        Self {
            candidate_ssids: Vec::new(),
            use_directed_probe: true,
            use_broadcast_probe: false,
            use_authassoc_probe: false,
        }
    }
}

impl DecloakInput {
    /// The baseline's `DecloakInput(candidates_from_sibling(sibling))`:
    /// sibling-derived candidates with only the directed probe enabled.
    pub fn from_sibling(sibling_ssid: &str) -> Self {
        Self { candidate_ssids: candidates_from_sibling(sibling_ssid), ..Self::default() }
    }
}

/// `sibling_ssid`, then every [`SIBLING_SUFFIXES`] entry appended to it
/// without its own band/type suffix, minus duplicates and names over 32
/// octets. Empty when `sibling_ssid` is empty.
pub fn candidates_from_sibling(sibling_ssid: &str) -> Vec<String> {
    if sibling_ssid.is_empty() {
        return Vec::new();
    }
    let base_ssid = strip_suffix(sibling_ssid);
    let mut candidates: Vec<String> = vec![sibling_ssid.to_string()];
    for suffix in SIBLING_SUFFIXES {
        let candidate = format!("{base_ssid}{suffix}");
        let candidate = candidate.trim_end();
        if !candidate.is_empty()
            && !candidates.iter().any(|existing| existing == candidate)
            && candidate.len() <= SSID_MAX_OCTETS
        {
            candidates.push(candidate.to_string());
        }
    }
    candidates
}

/// Builds the auth/assoc exchange for one leased interface (the baseline's
/// `Association(iface, ...)` constructor call, injected so the exchange stays
/// a boundary until Phase 6; the baseline's tests inject a fake the same way).
pub use wifit3_wireless::station::AssociationBuilder;

/// Names every candidate SSID at one hidden AP until the AP names itself back.
pub struct DecloakCampaign {
    array: Box<dyn RadioArray + Send>,
    ap: AccessPoint,
    sibling_ssid: String,
    candidate_ssids: Vec<String>,
    use_directed_probe: bool,
    use_broadcast_probe: bool,
    use_authassoc_probe: bool,
    bssid_bytes: [u8; 6],
    source_mac: [u8; 6],
    revealed: Option<String>,
    sent: usize,
    association_builder: AssociationBuilder,
}

impl DecloakCampaign {
    pub fn new(
        array: Box<dyn RadioArray + Send>,
        ap: AccessPoint,
        decloak_input: Option<DecloakInput>,
        association_builder: AssociationBuilder,
    ) -> Self {
        let sibling_ssid = array.guessid(&ap);
        let chosen = decloak_input.unwrap_or_else(|| DecloakInput::from_sibling(&sibling_ssid));
        let bssid_bytes = str_to_mac(&ap.bssid.to_string()).expect("ap bssid");
        Self {
            array,
            ap,
            sibling_ssid,
            candidate_ssids: chosen.candidate_ssids,
            use_directed_probe: chosen.use_directed_probe,
            use_broadcast_probe: chosen.use_broadcast_probe,
            use_authassoc_probe: chosen.use_authassoc_probe,
            bssid_bytes,
            source_mac: random_client_mac().expect("random client mac"),
            revealed: None,
            sent: 0,
            association_builder,
        }
    }

    /// Candidates × enabled methods: every method sweeps the whole list.
    pub fn planned(&self) -> usize {
        let methods = usize::from(self.use_directed_probe)
            + usize::from(self.use_broadcast_probe)
            + usize::from(self.use_authassoc_probe);
        self.candidate_ssids.len() * methods
    }

    /// The AP's SSID as the registry currently knows it.
    fn live_ssid(&self) -> Option<String> {
        self.array.access_point(&self.ap.bssid.to_string()).and_then(|ap| ap.ssid)
    }

    /// The AP's name once the sink has it, else `None` after
    /// [`PROBE_RESPONSE_WAIT`]. The sink sets it off our own Probe Response
    /// or off one the AP sent another client.
    fn revealed_ssid(&self, cx: &CampaignContext, before: Option<&str>) -> Option<String> {
        let deadline = Instant::now() + PROBE_RESPONSE_WAIT;
        while Instant::now() < deadline && !cx.stopped() {
            if let Some(ssid) = self.live_ssid() {
                if Some(ssid.as_str()) != before {
                    return Some(ssid);
                }
            }
            thread::sleep(PROBE_POLL);
        }
        None
    }

    /// Addr1 and Addr3 both the BSSID: the AP ACKs it, so the card stops at
    /// one copy and an unanswered probe is the AP declining rather than a
    /// lost frame.
    fn probe_directed(
        &mut self,
        cx: &CampaignContext,
        iface: &mut dyn RadioInterface,
    ) -> io::Result<Option<String>> {
        let addressee = self.bssid_bytes;
        self.sweep_probes(cx, iface, &addressee, "directed")
    }

    /// Addr1 and Addr3 both broadcast. Group-addressed, so never ACKed and
    /// never retried; some radios answer only this shape.
    fn probe_broadcast(
        &mut self,
        cx: &CampaignContext,
        iface: &mut dyn RadioInterface,
    ) -> io::Result<Option<String>> {
        self.sweep_probes(cx, iface, &BROADCAST_MAC, "broadcast")
    }

    fn sweep_probes(
        &mut self,
        cx: &CampaignContext,
        iface: &mut dyn RadioInterface,
        addressee: &[u8],
        method: &str,
    ) -> io::Result<Option<String>> {
        let before = self.live_ssid();
        for ssid in self.candidate_ssids.clone() {
            if cx.stopped() {
                return Ok(None);
            }
            tracing::debug!("[DECLOAK] {}: {method} probe for {ssid:?}", self.ap.bssid);
            iface.send_no_wait(&probe_req(
                addressee,
                &self.source_mac,
                &ssid,
                i32::from(self.ap.channel.get()),
            ))?;
            self.sent += 1;
            if let Some(revealed) = self.revealed_ssid(cx, before.as_deref()) {
                tracing::info!(
                    "[DECLOAK] {} {method} probe hit on {ssid:?} -> {revealed:?}",
                    self.ap.bssid
                );
                return Ok(Some(revealed));
            }
        }
        Ok(None)
    }

    /// Authenticate, check the AP refuses an invented SSID, then claim each
    /// candidate. The `finally` (stop + client-leaving) runs on every path.
    fn claim_candidates(
        &mut self,
        cx: &mut CampaignContext,
        iface: &mut dyn RadioInterface,
    ) -> io::Result<Option<String>> {
        tracing::info!("[DECLOAK] associating through {} candidate(s)", self.candidate_ssids.len());
        let source_mac = self.source_mac;
        let mut association = (self.association_builder)(iface, source_mac);
        association.start();
        let outcome = self.claim_flow(cx, association.as_mut());
        association.stop();
        self.announce_leaving(iface);
        outcome
    }

    fn claim_flow(
        &mut self,
        cx: &mut CampaignContext,
        association: &mut dyn Association,
    ) -> io::Result<Option<String>> {
        if !association.authenticate() {
            tracing::info!("[DECLOAK] {} will not authenticate us", self.ap.bssid);
            match association.auth_status() {
                None => cx.log(treelog::branch(&treelog::on_orange("No Auth response"))),
                Some(status) => cx.log(treelog::branch(&format!(
                    "{} [dim](status {status})[/dim]",
                    treelog::on_orange("Auth refused")
                ))),
            }
            return Ok(None);
        }
        let invented = random_hex_token(8).map_err(|error| io::Error::other(error.to_string()))?;
        if association.associate_as(invented.as_bytes()) == Some(0) {
            tracing::info!(
                "[DECLOAK] {} accepts any SSID; association proves nothing",
                self.ap.bssid
            );
            cx.log(treelog::branch(&format!(
                "{} [dim](association can't reveal it)[/dim]",
                treelog::on_orange("AP accepts any SSID")
            )));
            return Ok(None);
        }
        Ok(self.claim_each(cx, association))
    }

    /// Claim each candidate in turn; the one the AP accepts is the AP's own
    /// SSID.
    fn claim_each(
        &mut self,
        cx: &mut CampaignContext,
        association: &mut dyn Association,
    ) -> Option<String> {
        for ssid in self.candidate_ssids.clone() {
            if cx.stopped() {
                return None;
            }
            // A refusal leaves us AUTHENTICATED and a disassoc returns us to
            // it; only a deauth drops us to UNAUTHENTICATED, where we have to
            // authenticate again.
            if association.state() == AssocState::Unauthenticated && !association.authenticate() {
                tracing::info!("[DECLOAK] {} deauthenticated us mid-sweep", self.ap.bssid);
                cx.log(treelog::branch(&format!(
                    "{} [dim](after {} guesses)[/dim]",
                    treelog::on_orange("Deauthenticated"),
                    self.sent
                )));
                return None;
            }
            self.sent += 1;
            tracing::debug!("[DECLOAK] {}: association request for {ssid:?}", self.ap.bssid);
            if association.associate_as(ssid.as_bytes()) == Some(0) {
                let frame = association.assoc_req_frame(ssid.as_bytes());
                self.array.decloak(&self.ap, &ssid, "assoc", Some(frame));
                tracing::info!("[DECLOAK] {} accepted {ssid:?}", self.ap.bssid);
                return Some(ssid);
            }
        }
        None
    }

    fn announce_leaving(&self, iface: &mut dyn RadioInterface) {
        let frame = build_client_leaving(&self.bssid_bytes, &self.source_mac, true);
        if let Err(error) = iface.send_no_wait(&frame) {
            tracing::debug!("[DECLOAK] client-leaving cleanup failed: {error}");
        }
    }
}

impl Campaign for DecloakCampaign {
    fn key(&self) -> &'static str {
        "decloak"
    }

    fn button_id(&self) -> Option<&'static str> {
        Some("btn-decloak")
    }

    fn idle_label(&self) -> &'static str {
        "Decloak"
    }

    fn run_label(&self) -> &'static str {
        "Stop Decloak"
    }

    /// Hidden-SSIDs-only: the button exists when the AP never named itself.
    fn visible(ap: &AccessPoint) -> bool
    where
        Self: Sized,
    {
        ap.is_hidden()
    }

    fn channel(&self) -> Option<Channel> {
        Some(self.ap.channel)
    }

    fn loop_body(&mut self, cx: &mut CampaignContext) -> Result<(), String> {
        if self.candidate_ssids.is_empty() {
            cx.log(treelog::branch(&format!(
                "{} [dim](no named sibling SSID)[/dim]",
                treelog::on_orange("No guesses")
            )));
            return Ok(());
        }
        if self.candidate_ssids.len() == 1 {
            cx.log(treelog::branch(&format!(
                "Trying [bold]{}[/bold]",
                treelog::escape(&self.candidate_ssids[0])
            )));
        } else {
            cx.log(treelog::branch(&format!(
                "Guessing from [bold]{}[/bold] [dim]({} candidates)[/dim]",
                treelog::escape(&self.sibling_ssid),
                self.candidate_ssids.len()
            )));
        }
        let mut lease = self
            .array
            .lease(LeaseSpec {
                channel: self.ap.channel,
                bssid: Some(self.ap.bssid),
                enable_rx_acks: false,
                active_monitor: true,
            })
            .map_err(|error| error.to_string())?;
        if let Some(mac) = lease.active_monitor_mac() {
            self.source_mac = mac;
        }
        tracing::info!(
            "[DECLOAK] {}: sweeping {} candidate(s) as STA {}",
            self.ap.bssid,
            self.candidate_ssids.len(),
            mac_to_str(&self.source_mac)
        );
        if !(cx.stopped() || self.revealed.is_some()) && self.use_directed_probe {
            self.revealed =
                self.probe_directed(cx, lease.interface()).map_err(|error| error.to_string())?;
        }
        if !(cx.stopped() || self.revealed.is_some()) && self.use_broadcast_probe {
            self.revealed =
                self.probe_broadcast(cx, lease.interface()).map_err(|error| error.to_string())?;
        }
        if !(cx.stopped() || self.revealed.is_some()) && self.use_authassoc_probe {
            self.revealed =
                self.claim_candidates(cx, lease.interface()).map_err(|error| error.to_string())?;
        }
        if self.revealed.is_none() && !cx.stopped() {
            tracing::info!("[DECLOAK] {}: no candidate matched", self.ap.bssid);
        }
        Ok(())
    }
}

/// Decloak with the SSID this AP revealed in an earlier session, every method
/// on.
///
/// Typed difference: the baseline reads the remembered SSID from the
/// process-global `Config` inside `visible()`; here the caller passes the
/// `Config` and [`KnownDecloakCampaign::new`] returns `None` when the AP has
/// nothing remembered, so the trait's `visible` stays the hidden-AP check the
/// button grid renders.
pub struct KnownDecloakCampaign {
    inner: DecloakCampaign,
    known_ssid: String,
}

impl KnownDecloakCampaign {
    pub fn new(
        array: Box<dyn RadioArray + Send>,
        ap: AccessPoint,
        config: &Config,
        association_builder: AssociationBuilder,
    ) -> Option<Self> {
        if !ap.is_hidden() {
            return None;
        }
        let known_ssid = config.decloaked_ssid(&ap.bssid.to_string())?.to_string();
        let inner = DecloakCampaign::new(
            array,
            ap,
            Some(DecloakInput {
                candidate_ssids: vec![known_ssid.clone()],
                use_directed_probe: true,
                use_broadcast_probe: true,
                use_authassoc_probe: true,
            }),
            association_builder,
        );
        Some(Self { inner, known_ssid })
    }

    /// The wrapped sweep (candidate list + method flags + loop).
    pub fn inner(&self) -> &DecloakCampaign {
        &self.inner
    }
}

impl Campaign for KnownDecloakCampaign {
    fn key(&self) -> &'static str {
        "known_decloak"
    }

    fn button_id(&self) -> Option<&'static str> {
        Some("btn-known-decloak")
    }

    fn idle_label(&self) -> &'static str {
        self.inner.idle_label()
    }

    fn run_label(&self) -> &'static str {
        self.inner.run_label()
    }

    fn idle_variant(&self) -> &'static str {
        "success"
    }

    fn visible(ap: &AccessPoint) -> bool
    where
        Self: Sized,
    {
        ap.is_hidden()
    }

    fn button_label(&self, _ap: &AccessPoint) -> String {
        format!("Decloak {}", self.known_ssid)
    }

    fn channel(&self) -> Option<Channel> {
        self.inner.channel()
    }

    fn loop_body(&mut self, cx: &mut CampaignContext) -> Result<(), String> {
        self.inner.loop_body(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};

    use std::collections::BTreeMap;

    use wifit3_protocol::parser::WlanFrameParser;
    use wifit3_types::newtypes::{Bssid, SsidBytes};
    use wifit3_wireless::radio::RadioLease;

    const BSSID: &str = "aa:bb:cc:dd:ee:ff";

    // ----- fakes ---------------------------------------------------------------

    /// Records the reveal records a sweep makes (the baseline's
    /// `array.decloak.assert_called_once_with(...)`).
    type DecloakRecord = (String, String, String, Option<Vec<u8>>);

    #[derive(Clone, Default)]
    struct DecloakLog(Arc<Mutex<Vec<DecloakRecord>>>);

    struct FakeArray {
        ap: AccessPoint,
        guess: String,
        log: DecloakLog,
    }

    impl FakeArray {
        fn new(ap: AccessPoint, guess: &str) -> (Self, DecloakLog) {
            let log = DecloakLog::default();
            (Self { ap, guess: guess.to_string(), log: log.clone() }, log)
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
        fn lease(&self, _spec: LeaseSpec) -> io::Result<Box<dyn RadioLease + Send>> {
            Err(io::Error::other("the claim_each tests inject the association directly"))
        }
        fn access_point(&self, bssid: &str) -> Option<AccessPoint> {
            (self.ap.bssid.to_string().to_lowercase() == bssid.to_lowercase())
                .then(|| self.ap.clone())
        }
        fn clients(&self) -> Vec<(String, wifit3_types::models::Client)> {
            Vec::new()
        }
        fn forged_macs(&self) -> Vec<String> {
            Vec::new()
        }
        fn guessid(&self, _ap: &AccessPoint) -> String {
            self.guess.clone()
        }
        fn decloak(
            &self,
            ap: &AccessPoint,
            ssid: &str,
            method: &str,
            reveal_frame: Option<Vec<u8>>,
        ) {
            self.log.0.lock().unwrap().push((
                ap.bssid.to_string(),
                ssid.to_string(),
                method.to_string(),
                reveal_frame,
            ));
        }
        fn set_handshake_pmkid_akm(&self, _bssid: &str, _client_mac: &str, _akm: u8) {}
    }

    /// Records the auth/assoc calls a sweep makes, and replays scripted
    /// verdicts (the baseline's `_FakeAssociation`).
    struct FakeAssociation {
        verdicts: BTreeMap<String, u16>,
        deauth_after: String,
        state: AssocState,
        calls: Vec<String>,
    }

    impl FakeAssociation {
        fn new(verdicts: &[(&str, u16)], deauth_after: &str) -> Self {
            Self {
                verdicts: verdicts
                    .iter()
                    .map(|(ssid, status)| ((*ssid).to_string(), *status))
                    .collect(),
                deauth_after: deauth_after.to_string(),
                // _claim_each's caller authenticates first.
                state: AssocState::Authenticated,
                calls: Vec::new(),
            }
        }
    }

    impl Association for FakeAssociation {
        fn start(&mut self) {}
        fn stop(&mut self) {}
        fn authenticate(&mut self) -> bool {
            self.calls.push("auth".to_string());
            self.state = AssocState::Authenticated;
            true
        }
        fn auth_status(&self) -> Option<u16> {
            Some(0)
        }
        fn associate_as(&mut self, ssid_bytes: &[u8]) -> Option<u16> {
            let ssid = String::from_utf8_lossy(ssid_bytes).into_owned();
            self.calls.push(format!("assoc:{ssid}"));
            let status = self.verdicts.get(ssid.as_str()).copied();
            if status == Some(0) {
                self.state = AssocState::Associated;
            } else if ssid == self.deauth_after {
                self.state = AssocState::Unauthenticated;
            }
            status
        }
        fn associate(&mut self, attempts: usize) -> bool {
            // The decloak fake drives authenticate/associate_as directly; the
            // full exchange is never exercised here.
            for _ in 0..attempts {
                if self.authenticate() && self.associate_as(b"").is_some() {
                    return true;
                }
            }
            false
        }
        fn fail_reason(&self) -> Option<String> {
            None
        }
        fn state(&self) -> AssocState {
            self.state
        }
        fn assoc_req_frame(&self, ssid_bytes: &[u8]) -> Vec<u8> {
            let mut frame = b"assoc req ".to_vec();
            frame.extend_from_slice(ssid_bytes);
            frame
        }
    }

    /// The builder is never called by the `claim_each` tests (they inject the
    /// association directly, like the baseline).
    fn no_builder() -> AssociationBuilder {
        Box::new(|_, _| unreachable!("the claim_each tests inject the association"))
    }

    // ----- fixtures ------------------------------------------------------------

    fn hidden_ap() -> AccessPoint {
        let mut ap = AccessPoint::new(Bssid::parse(BSSID).expect("bssid"));
        ap.channel = Channel::new(6);
        ap
    }

    fn campaign(candidates: &[&str]) -> (DecloakCampaign, DecloakLog) {
        let (array, log) = FakeArray::new(hidden_ap(), "");
        let camp = DecloakCampaign::new(
            Box::new(array),
            hidden_ap(),
            Some(DecloakInput {
                candidate_ssids: candidates.iter().map(|ssid| ssid.to_string()).collect(),
                ..DecloakInput::default()
            }),
            no_builder(),
        );
        (camp, log)
    }

    fn context(stop: bool) -> CampaignContext {
        CampaignContext::new(Arc::new(AtomicBool::new(stop)), Box::new(|_message| {}))
    }

    // ----- candidate generation (test_decloak.py) -------------------------------

    #[test]
    fn no_sibling_ssid_yields_no_candidates() {
        assert!(candidates_from_sibling("").is_empty());
    }

    #[test]
    fn candidates_dedup_and_keep_suffix_order() {
        let out = candidates_from_sibling("Foo");
        assert_eq!(out[0], "Foo"); // empty suffix: the same-SSID dual-band case
        let unique: Vec<&String> = out.iter().collect();
        let mut deduped = unique.clone();
        deduped.dedup();
        assert_eq!(unique.len(), deduped.len());
        let guest = out.iter().position(|ssid| ssid == "Foo-Guest").expect("Foo-Guest");
        let ext = out.iter().position(|ssid| ssid == "Foo-EXT").expect("Foo-EXT");
        assert!(guest < ext);
        assert!(out.len() <= SIBLING_SUFFIXES.len());
    }

    #[test]
    fn candidates_replace_the_siblings_band_suffix() {
        let out = candidates_from_sibling("TestSSID 2.4");
        assert!(out.iter().any(|ssid| ssid == "TestSSID"));
        assert!(out.iter().any(|ssid| ssid == "TestSSID-Guest"));
        assert!(!out.iter().any(|ssid| ssid == "TestSSID 2.4-2.4G"));
    }

    #[test]
    fn candidates_drop_names_over_32_octets() {
        let out = candidates_from_sibling(&"X".repeat(31));
        assert!(out.iter().any(|ssid| ssid == &"X".repeat(31))); // the bare sibling still fits
        assert!(out.iter().all(|ssid| ssid.len() <= 32));
        assert!(!out.iter().any(|ssid| ssid == &format!("{}-Guest", "X".repeat(31))));
    }

    // ----- frame building --------------------------------------------------------

    #[test]
    fn probe_req_round_trips_with_the_candidate_ssid() {
        // Feed a frame we built back through the parser the receive path
        // uses: the wire format is well formed and the SSID we asked for is
        // what an AP would see.
        let (camp, _log) = campaign(&["Foo-Guest"]);
        let frame = probe_req(&camp.bssid_bytes, &camp.source_mac, "Foo-Guest", 6);
        let parsed = WlanFrameParser::parse_80211_frame(&frame, -30).expect("parses");
        assert_eq!(parsed.base.type_label, "probe_req");
        assert_eq!(parsed.base.bssid, BSSID);
        assert_eq!(parsed.base.dest, BSSID);
        assert_eq!(parsed.base.ssid.as_deref(), Some("Foo-Guest"));
    }

    #[test]
    fn probe_req_round_trips_a_full_length_ssid() {
        let mut ap = AccessPoint::new(Bssid::parse("11:22:33:44:55:66").expect("bssid"));
        ap.channel = Channel::new(44);
        let ssid = "X".repeat(32);
        let (array, _log) = FakeArray::new(ap.clone(), "");
        let camp = DecloakCampaign::new(
            Box::new(array),
            ap,
            Some(DecloakInput { candidate_ssids: vec![ssid.clone()], ..DecloakInput::default() }),
            no_builder(),
        );
        let frame = probe_req(&camp.bssid_bytes, &camp.source_mac, &ssid, 44);
        let parsed = WlanFrameParser::parse_80211_frame(&frame, -30).expect("parses");
        assert_eq!(parsed.base.ssid.as_deref(), Some(ssid.as_str()));
    }

    // ----- association sweep -------------------------------------------------------

    #[test]
    fn sweep_authenticates_once_for_every_candidate() {
        let (mut camp, log) = campaign(&["A", "B", "C"]);
        let mut association = FakeAssociation::new(&[("C", 0)], "");
        let mut cx = context(false);
        let found = camp.claim_each(&mut cx, &mut association);

        assert_eq!(found.as_deref(), Some("C"));
        assert_eq!(
            association.calls,
            vec!["assoc:A", "assoc:B", "assoc:C"] // no re-auth
        );
        let records = log.0.lock().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0],
            (
                BSSID.to_string(),
                "C".to_string(),
                "assoc".to_string(),
                Some(b"assoc req C".to_vec())
            )
        );
    }

    #[test]
    fn sweep_reauthenticates_only_after_a_deauth() {
        let (mut camp, _log) = campaign(&["A", "B"]);
        let mut association = FakeAssociation::new(&[], "A");
        let mut cx = context(false);
        let found = camp.claim_each(&mut cx, &mut association);

        assert_eq!(found, None);
        assert_eq!(association.calls, vec!["assoc:A", "auth", "assoc:B"]);
    }

    #[test]
    fn sweep_stops_when_asked() {
        let (mut camp, _log) = campaign(&["A", "B"]);
        let mut association = FakeAssociation::new(&[("B", 0)], "");
        let mut cx = context(true);
        assert_eq!(camp.claim_each(&mut cx, &mut association), None);
        assert!(association.calls.is_empty());
    }

    // ----- known decloak ---------------------------------------------------------------

    #[test]
    fn known_decloak_needs_a_hidden_ap_with_a_remembered_ssid() {
        let mut config = Config::default();
        config.decloaked_ssids.insert(BSSID.to_string(), "MyRouter-Guest".to_string());

        let hidden = hidden_ap();
        let (array, _log) = FakeArray::new(hidden.clone(), "");
        let known =
            KnownDecloakCampaign::new(Box::new(array), hidden.clone(), &config, no_builder());
        assert!(known.is_some());
        assert_eq!(known.as_ref().expect("known").button_label(&hidden), "Decloak MyRouter-Guest");

        // A named AP is not a decloak target (`is_hidden` reads `ssid_bytes`).
        let mut named = hidden_ap();
        named.ssid = Some("MyRouter-Guest".to_string());
        named.ssid_bytes = Some(SsidBytes::new(b"MyRouter-Guest"));
        let (array, _log) = FakeArray::new(named.clone(), "");
        assert!(
            KnownDecloakCampaign::new(Box::new(array), named.clone(), &config, no_builder())
                .is_none()
        );

        // A hidden AP with nothing remembered has no campaign (the baseline's
        // config-gated `visible`; here the gate lives in `new`).
        let other = {
            let mut ap = AccessPoint::new(Bssid::parse("aa:bb:cc:dd:ee:01").expect("bssid"));
            ap.channel = Channel::new(6);
            ap
        };
        let (array, _log) = FakeArray::new(other.clone(), "");
        assert!(
            KnownDecloakCampaign::new(Box::new(array), other.clone(), &config, no_builder())
                .is_none()
        );

        // The trait gate stays the hidden-AP check the button grid renders.
        assert!(<KnownDecloakCampaign as Campaign>::visible(&hidden));
        assert!(!<KnownDecloakCampaign as Campaign>::visible(&named));
    }

    #[test]
    fn known_decloak_sends_only_the_remembered_ssid_with_every_method() {
        let mut config = Config::default();
        config.decloaked_ssids.insert(BSSID.to_string(), "MyRouter-Guest".to_string());
        let ap = hidden_ap();
        let (array, _log) = FakeArray::new(ap.clone(), "");
        let known =
            KnownDecloakCampaign::new(Box::new(array), ap, &config, no_builder()).expect("known");
        let inner = known.inner();
        assert_eq!(inner.candidate_ssids, vec!["MyRouter-Guest".to_string()]);
        assert!(inner.use_directed_probe);
        assert!(inner.use_broadcast_probe);
        assert!(inner.use_authassoc_probe);
    }
}

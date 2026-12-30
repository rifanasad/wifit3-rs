//! Probe orchestrator (`campaigns/probe/ap_probe.py`): run every applicable
//! probe in order on its own leased card and return the first success, or a
//! joined failure summary.

use wifit3_types::models::AccessPoint;
use wifit3_wireless::radio::RadioArray;
use wifit3_wireless::station::AssociationBuilder;

use crate::probe::base::{BaseApProbe, ProbeResult};
use crate::probe::wps_m1::WpsM1Probe;

/// The probes the Focus identity action runs by default.
pub static DEFAULT_PROBES: &[&dyn BaseApProbe] = &[&WpsM1Probe];

/// Run the applicable probes against `ap`, each leasing its own card.
pub fn probe_ap(
    array: &dyn RadioArray,
    ap: &mut AccessPoint,
    probes: &[&dyn BaseApProbe],
    association_builder: &mut AssociationBuilder,
) -> ProbeResult {
    let applicable: Vec<&dyn BaseApProbe> =
        probes.iter().copied().filter(|probe| probe.can_probe(ap)).collect();
    if applicable.is_empty() {
        return ProbeResult {
            ok: false,
            detail: "no suitable probes for network type".to_string(),
            ..ProbeResult::default()
        };
    }

    let mut failures = Vec::new();
    for probe in applicable {
        let result = probe.probe(array, ap, association_builder);
        if result.ok {
            return result;
        }
        failures.push(format!("{}: {}", probe.name(), result.detail));
    }

    ProbeResult { ok: false, detail: failures.join("; "), ..ProbeResult::default() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::time::Duration;

    use wifit3_protocol::packet::Packet;
    use wifit3_types::models::{Client, IdKey, IdSource};
    use wifit3_types::newtypes::{Bssid, Channel};
    use wifit3_wireless::radio::{LeaseSpec, RadioLease};

    struct NoArray;

    impl RadioArray for NoArray {
        fn wait_until(
            &self,
            condition: &mut dyn FnMut() -> bool,
            _timeout: Duration,
            _poll: Duration,
        ) -> bool {
            condition()
        }
        fn lease(&self, _spec: LeaseSpec) -> io::Result<Box<dyn RadioLease + Send>> {
            Err(io::Error::other("no device"))
        }
        fn access_point(&self, _bssid: &str) -> Option<AccessPoint> {
            None
        }
        fn clients(&self) -> Vec<(String, Client)> {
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
            _predicate: &dyn Fn(&Packet) -> bool,
            _timeout: Duration,
        ) -> Option<Packet> {
            None
        }
        fn set_handshake_pmkid_akm(&self, _bssid: &str, _client_mac: &str, _akm: u8) {}
    }

    struct DummyProbe;

    impl BaseApProbe for DummyProbe {
        fn name(&self) -> &'static str {
            "dummy"
        }
        fn can_probe(&self, _ap: &AccessPoint) -> bool {
            true
        }
        fn probe(
            &self,
            _array: &dyn RadioArray,
            ap: &mut AccessPoint,
            _association_builder: &mut AssociationBuilder,
        ) -> ProbeResult {
            ap.identity.set(IdSource::WscM1, IdKey::Manufacturer, Some("Dummy"));
            ProbeResult {
                ok: true,
                source: "dummy".to_string(),
                vendor: Some("Dummy".to_string()),
                ..ProbeResult::default()
            }
        }
    }

    fn test_ap(encryption: &str, wps: bool) -> AccessPoint {
        let mut ap = AccessPoint::new(Bssid::parse("aa:bb:cc:dd:ee:ff").expect("bssid"));
        ap.channel = Channel::new(6);
        ap.encryption = encryption.to_string();
        ap.wps = wps;
        ap
    }

    fn no_builder() -> AssociationBuilder {
        Box::new(|_iface, _mac| unreachable!("builder unused by these probes"))
    }

    #[test]
    fn probe_ap_runs_applicable_probes() {
        let array = NoArray;
        let mut ap = test_ap("Unknown", false);
        let mut builder = no_builder();
        let result = probe_ap(&array, &mut ap, &[&DummyProbe], &mut builder);
        assert!(result.ok);
        assert_eq!(result.source, "dummy");
        assert_eq!(result.vendor.as_deref(), Some("Dummy"));
        assert_eq!(ap.identity.manufacturer(), Some("Dummy"));
    }

    #[test]
    fn probe_ap_rejects_when_no_suitable_probes() {
        let array = NoArray;
        let mut ap = test_ap("WPA2", false);
        let mut builder = no_builder();
        let result = probe_ap(&array, &mut ap, DEFAULT_PROBES, &mut builder);
        assert!(!result.ok);
        assert!(result.detail.contains("no suitable probes"));
    }

    #[test]
    fn probe_ap_joins_applicable_failures() {
        struct Failing;
        impl BaseApProbe for Failing {
            fn name(&self) -> &'static str {
                "failing"
            }
            fn can_probe(&self, _ap: &AccessPoint) -> bool {
                true
            }
            fn probe(
                &self,
                _array: &dyn RadioArray,
                _ap: &mut AccessPoint,
                _builder: &mut AssociationBuilder,
            ) -> ProbeResult {
                ProbeResult { ok: false, detail: "boom".to_string(), ..ProbeResult::default() }
            }
        }
        let array = NoArray;
        let mut ap = test_ap("WPA2", true);
        let mut builder = no_builder();
        let result = probe_ap(&array, &mut ap, &[&Failing, &WpsM1Probe], &mut builder);
        assert!(!result.ok);
        assert!(result.detail.starts_with("failing: boom; wps_m1: "));
    }

    #[test]
    fn probe_gates() {
        let wpa_ap = test_ap("WPA2", false);
        let wps_ap = test_ap("WPA2", true);
        assert!(WpsM1Probe.can_probe(&wps_ap));
        assert!(!WpsM1Probe.can_probe(&wpa_ap));
    }
}

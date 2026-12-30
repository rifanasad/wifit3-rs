//! Captive-probe detection for the portal twin's data path.

/// Hostnames that OS connectivity checks fire at first connect.
const PROBE_HOSTS: &[&[u8]] = &[
    b"captive.apple.com",
    b"captive.g.aaplimg.com",
    b"www.apple.com",
    b"connectivitycheck.gstatic.com",
    b"clients3.google.com",
    b"clients.google.com",
    b"connectivitycheck.platform.hicloud.com",
    b"connectivity.oppo.com",
    b"connectivitycheck.data.android.com",
    b"www.msftconnecttest.com",
    b"dns.msftncsi.com",
    b"connectivity-check.ubuntu.com",
    b"detectportal.firefox.com",
    b"networktest.biglobe.ne.jp",
];

/// URL paths that OS connectivity checks fire at first connect.
const PROBE_PATHS: &[&[u8]] = &[
    b"/generate_204",
    b"/connecttest.txt",
    b"/hotspot-detect.html",
    b"/success.txt",
    b"/phone_indicator",
    b"/library/test/success.html",
    b"/proxy.pac",
];

/// True for connectivity checks OSes fire at first connect: those get the portal
/// redirect. Requests to any foreign host are redirected by the caller regardless.
pub fn is_captive_probe(host: &[u8], target: &[u8]) -> bool {
    let path = target.split(|b| *b == b'?').next().unwrap_or(b"");
    if PROBE_HOSTS.contains(&host) {
        return true;
    }
    if PROBE_PATHS.contains(&path) {
        return true;
    }
    path.ends_with(b"/generate_204")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captive_probe_matches_known_hosts_and_paths() {
        assert!(is_captive_probe(b"captive.apple.com", b"/"));
        assert!(is_captive_probe(b"clients3.google.com", b"/generate_204"));
        assert!(is_captive_probe(b"anyhost", b"/generate_204"));
        assert!(!is_captive_probe(b"example.com", b"/index.html"));
    }
}

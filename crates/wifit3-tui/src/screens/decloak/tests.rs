use super::*;

#[test]
fn strip_suffix_repeats_until_stable() {
    assert_eq!(strip_suffix("MyRouter-Guest 5G"), "MyRouter");
    assert_eq!(strip_suffix("MyRouter"), "MyRouter");
    assert_eq!(strip_suffix("MyRouter_2.4GHz"), "MyRouter");
    assert_eq!(strip_suffix("MyRouter-iot-5G"), "MyRouter");
    assert_eq!(strip_suffix("Net 6"), "Net");
    assert_eq!(strip_suffix("Net2"), "Net2");
}

#[test]
fn sibling_candidates_dedupe_and_respect_32_octets() {
    assert!(candidates_from_sibling("").is_empty());
    let names = candidates_from_sibling("Alpha-Guest");
    assert_eq!(names[0], "Alpha-Guest");
    assert!(names.contains(&"Alpha".to_string()));
    assert!(names.contains(&"Alpha-2.4G".to_string()));
    assert!(names.iter().all(|name| name.len() <= SSID_MAX_OCTETS));
    let long = candidates_from_sibling(&"x".repeat(40));
    assert_eq!(long, vec!["x".repeat(40)]);
}

#[test]
fn sendable_and_base_candidates_follow_baseline() {
    let names = vec![
        "".to_string(),
        "  ".to_string(),
        "Alpha".to_string(),
        "Alpha".to_string(),
        "y".repeat(33),
    ];
    assert_eq!(sendable_ssids(&names), vec!["Alpha".to_string()]);
    let base = candidates_from_base("Alpha", "Alpha5G");
    assert_eq!(base[0], "Alpha5G");
    assert!(base.contains(&"Alpha".to_string()));
    let base = candidates_from_base("Alpha", "");
    assert_eq!(base[0], "Alpha");
}

#[test]
fn seconds_eta_and_truncate_constants() {
    let mut methods = DecloakInput::default();
    assert_eq!(seconds_per_ssid(&methods), 0.15);
    methods.use_broadcast_probe = true;
    assert!((seconds_per_ssid(&methods) - 0.30).abs() < 1e-9);
    methods.use_authassoc_probe = true;
    assert!((seconds_per_ssid(&methods) - 1.30).abs() < 1e-9);
    methods.use_directed_probe = false;
    assert!((seconds_per_ssid(&methods) - 1.15).abs() < 1e-9);
    let none = DecloakInput {
        use_directed_probe: false,
        use_broadcast_probe: false,
        use_authassoc_probe: false,
        ..DecloakInput::default()
    };
    assert_eq!(seconds_per_ssid(&none), 0.0);
    assert_eq!(eta_text(4.0), "4s");
    assert_eq!(eta_text(180.0), "3 min");
    assert_eq!(eta_text(5400.0), "1.5 h");
    assert_eq!(eta_text(172800.0), "2.0 d");
    assert_eq!(TRUNCATE_SECONDS, [300, 1200, 3600]);
}

#[test]
fn wordlist_count_and_head_handle_bytes() {
    assert_eq!(line_count_bytes(b""), 0);
    assert_eq!(line_count_bytes(b"a\nb\n"), 2);
    assert_eq!(line_count_bytes(b"a\nb"), 2);
    let bytes = b"one\r\n\n two \n\xff\nthree\nfour\n";
    assert_eq!(wordlist_head_bytes(bytes, 2), vec!["one", " two "]);
    assert_eq!(wordlist_head_bytes(bytes, 0), Vec::<String>::new());
    assert_eq!(basename("/tmp/lists/words.txt"), "words.txt");
    assert_eq!(basename("words.txt"), "words.txt");
}

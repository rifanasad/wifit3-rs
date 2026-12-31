//! Parity tests for the `scripts/generators/` ports.
//!
//! Expectations are pinned from the Python originals run over the same
//! snippets (see the porting notes in each module); the full-feed cross-check
//! against the live feeds is documented in the lane report.

use wifit3_devtools::generators::fingerprint_vendors::{
    clean_vendor_name, load_manuf, parse_manuf_line,
};
use wifit3_devtools::generators::scan_rules::rule_scan_report;

const MANUF_SNIPPET: &str = "000000\tXeroxCorp\tXerox Corporation Inc.\n\
000001\tQ\t\"Quoted Name Ltd.\"\n\
000002\tS\tFoo Bar Systems Holding\n\
000003\tS\tShenzhen Delan Technology Co., Ltd.\n\
000004\tS\tAdvanced Micro Devices\n\
000005\tS\tAT&T INC.\n\
000006\tS\tPlanet Bingo\u{ae} \u{2014} 3rd Rock Gaming\u{ae}\n\
000007\tS\tIEEE Registration Authority\n\
000008\tS\tPrivate\n\
00:1B:C5:00:00/36\tConv\tConverging Systems Inc.\n\
0000090/28\tM\tSome MA-M Vendor Ltd\n\
00000A/30\tS\tBadWidth30\n\
00000B\tS\t\n\
notaoui\tS\tNoOui\n\
00:00:0G\tS\tBadHex\n\
00000C\tS\t\tOnlyShort\n\
00000D\tS\tdup\n\
00000D\tS\tdup2 winner\n\
#comment line\n\
\n";

#[test]
fn manuf_snippet_matches_python_reference() {
    let table = load_manuf(MANUF_SNIPPET).unwrap();
    let expected: Vec<(&str, &str)> = vec![
        ("000000", "Xerox"),
        ("000001", "Quoted Name"),
        ("000002", "Foo Bar"),
        ("000003", "Delan Technology"),
        ("000004", "AMD"),
        ("000005", "AT&T"),
        ("000006", "Planet Bingo - 3rd Rock Gaming"),
        ("0000090", "Some MA-M Vendor"),
        ("00000B", "S"),
        ("00000C", "OnlyShort"),
        ("00000D", "dup2 winner"),
        ("001BC5000", "Converging"),
    ];
    let got: Vec<(String, String)> = table;
    assert_eq!(got.len(), expected.len());
    for ((k, v), (ek, ev)) in got.iter().zip(&expected) {
        assert_eq!(k, ek, "prefix mismatch");
        assert_eq!(v, ev, "vendor mismatch for {k}");
    }
}

#[test]
fn manuf_line_edges() {
    assert!(parse_manuf_line("# comment").unwrap().is_none());
    assert!(parse_manuf_line("").unwrap().is_none());
    assert!(parse_manuf_line("onlyone").unwrap().is_none());
    // 30-bit width is not an IEEE allocation width: skipped like the Python.
    assert!(parse_manuf_line("00000A/30\tS\tBadWidth30").unwrap().is_none());
    // Non-hex prefix: skipped.
    assert!(parse_manuf_line("notaoui\tS\tNoOui").unwrap().is_none());
    assert!(parse_manuf_line("00:00:0G\tS\tBadHex").unwrap().is_none());
    // Empty vendor falls back to the short name, exactly like the Python.
    let entry = parse_manuf_line("00000B\tS\t").unwrap().unwrap();
    assert_eq!(entry.prefix, "00000B");
    assert_eq!(entry.long_name, "S");
    // MA-M / MA-S nibble keys.
    let mam = parse_manuf_line("0055DA0/28\tS\tShinko Technos").unwrap().unwrap();
    assert_eq!(mam.prefix, "0055DA0");
    assert_eq!(clean_vendor_name(&mam.long_name), "Shinko Technos");
    let mas = parse_manuf_line("001BC5000/36\tS\tConverging").unwrap().unwrap();
    assert_eq!(mas.prefix, "001BC5000");
    // Non-numeric /N width: the Python crashes with ValueError; typed error here.
    assert!(parse_manuf_line("00000E/abc\tS\tX").is_err());
}

#[test]
fn clean_name_cases() {
    assert_eq!(clean_vendor_name("Xerox Corporation Inc."), "Xerox");
    assert_eq!(clean_vendor_name("\"Quoted Name Ltd.\""), "Quoted Name");
    assert_eq!(clean_vendor_name("Foo Bar Systems Holding"), "Foo Bar");
    assert_eq!(clean_vendor_name("Shenzhen Delan Technology Co., Ltd."), "Delan Technology");
    assert_eq!(clean_vendor_name("Advanced Micro Devices"), "AMD");
    assert_eq!(clean_vendor_name("AT&T INC."), "AT&T");
    assert_eq!(clean_vendor_name("IEEE Registration Authority"), "IEEE Registration Authority");
}

#[test]
fn scan_report_shape_matches_baseline_layout() {
    let table: Vec<(&str, &str)> = vec![
        ("18B430", "Nest Labs"),
        ("641666", "Nest Labs"),
        ("000000", "Amazon Technologies"),
        ("000001", "Samsung Electronics"),
    ];
    let lines = rule_scan_report(&table);
    assert!(lines[0].starts_with("4 OUIs, 3 distinct vendor names. Generic ="));
    // One blank line after the header, one after every rule (baseline print()).
    assert_eq!(lines[1], "");
    let joined = lines.join("\n");
    assert!(joined.contains("📦  pattern Word(\"amazon\")  ->  1 distinct vendors"));
    assert!(joined.contains("      Amazon Technologies"));
    assert!(joined.contains("🍎  pattern Word(\"apple\")  ->  0 distinct vendors"));
    assert!(joined.contains("🏠  2 OUIs  ->  table names: [\"Nest Labs\"]"));
    assert!(joined.contains("(none in table)"));
    assert_eq!(lines.last(), Some(&String::new()));
}

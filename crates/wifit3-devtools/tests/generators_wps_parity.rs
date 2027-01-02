//! Parity tests for the `gen_wps_pindb.py` port; expectations pinned from the
//! Python original over the same snippets.

use wifit3_crypto::wps_pindb;
use wifit3_devtools::generators::wps_pindb::{
    MODEL_PINS, load_airgeddon, load_fulvius, normalize_pin,
};

const AIR_SNIPPET: &str = "PINDB[\"000138\"]=\"35606543\"\n\
PINDB[\"00026F\"]=\"07651564 07651564\"\n\
PINDB[\"0004ED\"]=\"1234567\"\n\
PINDB[\"0005CA\"]=\"123456789\"\n\
PINDB[\"0005CB\"]=\"\"\n\
PINDB[\"ZZZZZZ\"]=\"12345670\"\n\
PINDB[\"000abc\"]=\"9876543\"\n";

const PINS_SNIPPET: &str = "00000000,A0:0B:BA\n\
1234567,B8:A3:86\n\
zhao,F4:C7:14\n\
computepin,20:2B:C1\n\
ZHAO,30:87:30\n\
thirtytwo,5C:4C:A9\n\
trend,62:A8:E4\n\
arcady,64:E8:E8\n\
foo,66:66:66\n\
00000,A0:B\n\
12345670,000123\n\
zhao,F4:C7:14\n";

#[test]
fn airgeddon_snippet_matches_python_reference() {
    let rows = load_airgeddon(AIR_SNIPPET);
    let expected: Vec<(&str, &[&str])> = vec![
        ("000138", &["35606543"]),
        ("00026F", &["07651564"]),
        ("0004ED", &["12345670"]),
        ("000ABC", &["98765430"]),
    ];
    assert_eq!(rows.len(), expected.len());
    for ((oui, pins), (eoui, epins)) in rows.iter().zip(&expected) {
        assert_eq!(oui, eoui);
        assert_eq!(pins, epins);
    }
}

#[test]
fn fulvius_snippet_matches_python_reference() {
    let air = load_airgeddon(AIR_SNIPPET);
    let existing: wifit3_devtools::generators::wps_pindb::PinRows = air;
    let (merged, algos) = load_fulvius(PINS_SNIPPET, &existing);
    let expected_pins: Vec<(&str, &[&str])> = vec![
        ("000123", &["12345670"]),
        ("000138", &["35606543"]),
        ("00026F", &["07651564"]),
        ("0004ED", &["12345670"]),
        ("000ABC", &["98765430"]),
        ("A00BBA", &["00000000"]),
        ("B8A386", &["12345670"]),
    ];
    assert_eq!(merged.len(), expected_pins.len());
    for ((oui, pins), (eoui, epins)) in merged.iter().zip(&expected_pins) {
        assert_eq!(oui, eoui);
        assert_eq!(pins, epins);
    }
    let expected_algos: Vec<(&str, &[&str])> = vec![
        ("202BC1", &["zhao"]),
        ("308730", &["zhao"]),
        ("5C4CA9", &["computepin_32"]),
        ("62A8E4", &["trendnet"]),
        ("64E8E8", &["arcadyan"]),
        ("F4C714", &["zhao"]),
    ];
    assert_eq!(algos.len(), expected_algos.len());
    for ((oui, alg), (eoui, ealg)) in algos.iter().zip(&expected_algos) {
        assert_eq!(oui, eoui);
        assert_eq!(alg, ealg);
    }
}

#[test]
fn pin_normalization_and_checksum_parity() {
    assert_eq!(normalize_pin("1234567").as_deref(), Some("12345670"));
    assert_eq!(normalize_pin("9876543").as_deref(), Some("98765430"));
    assert_eq!(normalize_pin("0000000").as_deref(), Some("00000000"));
    assert_eq!(normalize_pin("12345678").as_deref(), Some("12345678"));
    assert_eq!(normalize_pin("123456789"), None);
    assert_eq!(normalize_pin("12x45"), None);
    assert_eq!(normalize_pin(""), None);
    assert_eq!(normalize_pin("  7654321 ").as_deref(), Some("76543210"));
}

#[test]
fn model_pins_matches_embedded_asset() {
    let db = wps_pindb();
    assert_eq!(MODEL_PINS.len(), 7);
    for (model, pins) in MODEL_PINS {
        let asset = db.model_pins(model).unwrap_or_default();
        let ours: Vec<&str> = pins.to_vec();
        let theirs: Vec<String> = asset.to_vec();
        assert_eq!(ours.len(), theirs.len(), "model {model}");
        for (a, b) in ours.iter().zip(&theirs) {
            assert_eq!(*a, b.as_str());
        }
    }
    assert_eq!(MODEL_PINS[0].1, vec!["12345670", "68175542"].as_slice());
    assert_eq!(
        db.model_pins("DIR-615").unwrap().to_vec(),
        vec!["12345670".to_string(), "68175542".to_string()]
    );
}

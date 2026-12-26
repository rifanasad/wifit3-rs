use wifit3_fingerprint::client::{fingerprint, fingerprint_client, rule_emojis};
use wifit3_fingerprint::product::{
    OUI_VENDOR_PATTERNS, display_name, oui_vendor_pattern, pattern_matches, resolve_product,
};
use wifit3_fingerprint::ssid::strip_suffix;
use wifit3_fingerprint::{
    canonical_vendor, hex_mac, lookup_oui, oui_vendors, vendor_for_mac,
};
use wifit3_types::models::identity::clean_text;
use wifit3_types::{
    AccessPoint, ApIdentity, Bssid, ClientIdentity, IdKey, IdSource, IdentityAttrs, ProductName,
};

fn product(brand: &str, model: &str) -> ProductName {
    ProductName::new(brand, model)
}

fn fp(mac: &str) -> ClientIdentity {
    fingerprint(mac).expect("fingerprint")
}

#[test]
fn strip_suffix_cases() {
    let cases = [
        ("MyRouter 2.4", "MyRouter"),
        ("MyRouter-2.4G", "MyRouter"),
        ("MyRouter_5GHz", "MyRouter"),
        ("MyRouter-6g", "MyRouter"),
        ("MyRouter-Guest 5G", "MyRouter"),
        ("MyRouter-IoT", "MyRouter"),
        ("MyRouter", "MyRouter"),
        ("Lab5", "Lab5"),
        ("5G", "5G"),
    ];
    for (ssid, expected) in cases {
        assert_eq!(strip_suffix(ssid), expected, "ssid {ssid:?}");
    }
}

#[test]
fn hex_mac_normalises_separators_and_case() {
    assert_eq!(hex_mac("18-7f:88:AA:bb:cc"), "187F88AABBCC");
}

#[test]
fn ring_oui_recognized() {
    let identity = fp("18:7f:88:aa:bb:cc");
    assert_eq!(identity.emoji, "🔔");
    assert_eq!(identity.label, "Ring device");
}

#[test]
fn roku_oui_recognized() {
    let identity = fp("b0:a7:37:11:22:33");
    assert_eq!(identity.emoji, "📺");
    assert_eq!(identity.label, "Roku");
}

#[test]
fn sonos_oui_recognized() {
    let identity = fp("b8:e9:37:00:00:00");
    assert!(identity.label.contains("Sonos"));
}

#[test]
fn nintendo_playstation_nest_irobot_tesla_ouis() {
    assert!(fp("7c:bb:8a:aa:bb:cc").label.contains("Nintendo"));
    assert!(fp("00:04:1f:aa:bb:cc").label.contains("PlayStation"));
    assert!(fp("18:b4:30:aa:bb:cc").label.contains("Nest"));
    assert!(fp("4c:b9:ea:aa:bb:cc").label.contains("iRobot"));
    assert!(fp("4c:fc:aa:aa:bb:cc").label.contains("Tesla"));
}

#[test]
fn tesla_28_bit_sub_block_recognized_precisely() {
    let tesla = fp("dc:44:27:15:22:33");
    assert!(tesla.label.contains("Tesla"));
    let neighbor = fp("dc:44:27:05:22:33");
    assert_eq!(neighbor.emoji, " ");
    assert!(neighbor.label.contains("Suritel"));
}

#[test]
fn hard_coded_rule_wins_over_the_vendor_table() {
    let identity = fp("18:7f:88:aa:bb:cc");
    assert_eq!(identity.emoji, "🔔");
    assert!(identity.label.contains("Ring"));
}

#[test]
fn apple_and_samsung_matched_by_name() {
    let apple = fp("dc:a4:ca:11:22:33");
    assert_eq!(apple.emoji, "🍎");
    assert!(apple.label.contains("Apple"));
    let samsung = fp("00:00:f0:aa:bb:cc");
    assert_eq!(samsung.emoji, "🔵");
    assert!(samsung.label.to_lowercase().contains("samsung electronics"));
}

#[test]
fn low_confidence_resolves_a_36_bit_sub_block() {
    let a = fp("00:1b:c5:00:0a:bb");
    let b = fp("00:1b:c5:00:1a:bb");
    assert!(a.label.contains("Converging"));
    assert!(b.label.contains("OpenRB"));
}

#[test]
fn generated_table_never_names_an_ieee_registration_authority_block() {
    for vendor in oui_vendors() {
        assert_ne!(vendor, "IEEE Registration Authority");
        assert_ne!(vendor, "Private");
    }
}

#[test]
fn amazon_regex_matches_the_brand_not_a_substring() {
    let real_amazon = fp("3c:a0:70:aa:bb:cc");
    let unrelated = fp("60:c7:27:aa:bb:cc");
    assert_ne!(real_amazon.emoji, unrelated.emoji);
}

#[test]
fn uncategorized_vendors_get_the_generic_tag() {
    let matrix = fp("00:00:0b:aa:bb:cc");
    assert_eq!(matrix.emoji, " ");
    assert!(matrix.label.contains("Matrix"));
    let intel = fp("74:3a:f4:aa:bb:cc");
    assert_eq!(intel.emoji, " ");
    assert!(intel.label.contains("Intel"));
}

#[test]
fn all_rule_emojis_are_fixed_double_width_without_variation_selectors() {
    assert_eq!(rule_emojis().count(), 38);
    for emoji in rule_emojis() {
        assert!(!emoji.contains('\u{fe0f}'), "{emoji:?} carries a variation selector");
        assert!(emoji == " " || emoji.chars().count() == 1, "{emoji:?} is not one scalar");
    }
}

#[test]
fn unknown_oui_returns_none() {
    assert!(fingerprint("02:00:00:00:00:01").is_none());
    assert_eq!(fingerprint_client("02:00:00:00:00:01"), None);
}

#[test]
fn case_and_separator_insensitive() {
    let dashed = fp("18-7F-88-AA-BB-CC");
    let upper = fp("18:7F:88:AA:BB:CC");
    let lower = fp("18:7f:88:aa:bb:cc");
    assert_eq!(dashed, upper);
    assert_eq!(upper, lower);
}

#[test]
fn one_product_on_a_brand_vid_needs_no_mac() {
    let archer = product("TP-Link", "Archer T4U v3");
    let products = [archer.clone()];
    assert_eq!(resolve_product(&products, Some(0x2357), None), Some(&archer));
}

#[test]
fn one_product_on_a_chip_maker_vid_needs_its_oui_vendor() {
    let product = product("ALFA", "AWUS036AC/H");
    let products = [product.clone()];
    assert_eq!(
        resolve_product(&products, Some(0x0bda), Some("00:c0:ca:00:00:01")),
        Some(&product)
    );
}

#[test]
fn one_product_on_a_chip_maker_vid_without_its_oui_vendor_resolves_to_none() {
    let product = product("ALFA", "AWUS036AC/H");
    let products = [product];
    for mac in [None, Some("00:e0:4c:00:00:01"), Some("02:00:00:00:00:01")] {
        assert_eq!(resolve_product(&products, Some(0x0bda), mac), None, "mac {mac:?}");
    }
}

#[test]
fn no_products_resolve_to_none() {
    assert_eq!(resolve_product(&[], Some(0x0bda), Some("00:c0:ca:00:00:01")), None);
}

#[test]
fn several_products_split_by_oui_vendor() {
    let ar9271 = [product("TP-Link", "TL-WN722N v1"), product("ALFA", "AWUS036NHA")];
    let mt7610u = [
        product("ALFA", "AWUS036ACHM"),
        product("Panda", "PAU0B"),
        product("LB-LINK", "BL-WDN600"),
    ];
    let mt7921au = [product("ALFA", "AWUS036AXM/L"), product("Panda", "PAU0F")];
    let mt7612u = [product("ALFA", "AWUS036ACM"), product("EDUP", "EP-AC1605")];
    let slot_7392 = [product("Edimax", "EW-7722UAC"), product("Elecom", "WDC-433SU2M")];
    let rtl8912au = [product("EDUP", "EP-BE1703S"), product("Fenvi", "BE6500")];

    let cases: [(&[ProductName], u16, &str, &str); 12] = [
        (ar9271.as_slice(), 0x0cf3, "f4:ec:38:00:00:01", "TL-WN722N v1"),
        (ar9271.as_slice(), 0x0cf3, "00:c0:ca:00:00:01", "AWUS036NHA"),
        (mt7610u.as_slice(), 0x0e8d, "9c:ef:d5:00:00:01", "PAU0B"),
        (mt7610u.as_slice(), 0x0e8d, "08:ea:40:00:00:01", "BL-WDN600"),
        (mt7610u.as_slice(), 0x0e8d, "00:c0:ca:00:00:01", "AWUS036ACHM"),
        (mt7612u.as_slice(), 0x0e8d, "e8:4e:06:00:00:01", "EP-AC1605"),
        (mt7921au.as_slice(), 0x0e8d, "00:c0:ca:00:00:01", "AWUS036AXM/L"),
        (mt7921au.as_slice(), 0x0e8d, "9c:ef:d5:00:00:01", "PAU0F"),
        (slot_7392.as_slice(), 0x7392, "00:1f:1f:00:00:01", "EW-7722UAC"),
        (slot_7392.as_slice(), 0x7392, "38:97:a4:00:00:01", "WDC-433SU2M"),
        (rtl8912au.as_slice(), 0x0bda, "e8:4e:06:00:00:01", "EP-BE1703S"),
        (rtl8912au.as_slice(), 0x0bda, "90:de:80:00:00:01", "BE6500"),
    ];
    for (products, vid, mac, expected_model) in cases {
        let resolved = resolve_product(products, Some(vid), Some(mac)).expect("product");
        assert_eq!(resolved.model, expected_model, "mac {mac}");
    }

    let mercusys = [product("Mercusys", "MU6H v1.0")];
    assert_eq!(
        resolve_product(&mercusys, Some(0x0bda), Some("00:eb:d8:00:00:01")),
        Some(&mercusys[0])
    );
}

#[test]
fn several_products_without_a_matching_oui_resolve_to_none() {
    let ar9271 = [product("TP-Link", "TL-WN722N v1"), product("ALFA", "AWUS036NHA")];
    let mt7610u =
        [product("ALFA", "AWUS036ACHM"), product("Panda", "PAU0B"), product("LB-LINK", "BL-WDN600")];
    let slot_7392 = [product("Edimax", "EW-7722UAC"), product("Elecom", "WDC-433SU2M")];
    let cases: [(&[ProductName], u16, Option<&str>); 5] = [
        (ar9271.as_slice(), 0x0cf3, None),
        (ar9271.as_slice(), 0x0cf3, Some("02:00:00:00:00:01")),
        (ar9271.as_slice(), 0x0cf3, Some("00:80:94:00:00:01")),
        (mt7610u.as_slice(), 0x0e8d, Some("00:1d:37:00:00:01")),
        (slot_7392.as_slice(), 0x7392, Some("1c:ee:e8:00:00:01")),
    ];
    for (products, vid, mac) in cases {
        assert_eq!(resolve_product(products, Some(vid), mac), None, "mac {mac:?}");
    }
}

#[test]
fn display_name_uses_brand_and_model_model_or_chipset() {
    let alfa = [product("ALFA", "AWUS036NHA")];
    assert_eq!(display_name("AR9271", &alfa, None, None), "ALFA AWUS036NHA");
    let on_networks = [product("On Networks", "N150MA")];
    assert_eq!(display_name("RTL8188CUS", &on_networks, None, None), "N150MA");
    let shared = [product("TP-Link", "TL-WN722N v1"), product("ALFA", "AWUS036NHA")];
    assert_eq!(
        display_name("AR9271", &shared, None, Some("02:00:00:00:00:01")),
        "AR9271"
    );
    assert_eq!(display_name("", &shared, None, Some("02:00:00:00:00:01")), "card");
}

#[test]
fn every_oui_vendor_pattern_matches_a_known_vendor() {
    let vendors: Vec<&str> = oui_vendors().collect();
    for &(brand, pattern) in OUI_VENDOR_PATTERNS {
        assert!(
            vendors.iter().any(|vendor| pattern_matches(pattern, vendor)),
            "brand {brand} pattern {pattern}"
        );
        assert_eq!(oui_vendor_pattern(brand), Some(pattern));
    }
    assert_eq!(oui_vendor_pattern("Unknown Brand"), None);
}

#[test]
fn oui_seeded_on_access_point_creation() {
    let bssid = Bssid::parse("00:00:0b:aa:bb:cc").expect("bssid");
    let ap = AccessPoint::new(bssid).with_oui_vendor(vendor_for_mac("00:00:0b:aa:bb:cc"));
    assert_eq!(ap.identity.manufacturer(), Some("Matrix"));
    assert_eq!(ap.identity.model(), None);
    assert_eq!(ap.identity.summary(), "Matrix");
    let (value, source) = ap.identity.get(IdKey::Manufacturer);
    assert_eq!(value, Some("Matrix"));
    assert_eq!(source, Some(IdSource::Oui));

    let local_bssid = Bssid::parse("02:00:00:00:00:01").expect("bssid");
    let local_ap = AccessPoint::new(local_bssid)
        .with_oui_vendor(vendor_for_mac("02:00:00:00:00:01"));
    assert_eq!(local_ap.identity.manufacturer(), None);
    assert_eq!(local_ap.identity.summary(), "");
}

#[test]
fn priority_ladder_m1_beats_beacon_beats_oui() {
    let bssid = Bssid::parse("00:0a:eb:11:22:33").expect("bssid");
    let mut ap = AccessPoint::new(bssid).with_oui_vendor(vendor_for_mac("00:0a:eb:11:22:33"));
    assert_eq!(ap.identity.manufacturer(), Some("TP-Link"));
    assert_eq!(ap.identity.summary(), "TP-Link");

    ap.identity.set(IdSource::WscBeacon, IdKey::Manufacturer, Some("D-Link"));
    ap.identity.set(IdSource::WscBeacon, IdKey::ModelName, Some("DIR-882"));
    assert_eq!(ap.identity.manufacturer(), Some("D-Link"));
    assert_eq!(ap.identity.model(), Some("DIR-882"));
    assert_eq!(ap.identity.summary(), "D-Link DIR-882");

    ap.identity.set(IdSource::WscM1, IdKey::Manufacturer, Some("Netgear"));
    ap.identity.set(IdSource::WscM1, IdKey::ModelName, Some("RAX10"));
    assert_eq!(ap.identity.manufacturer(), Some("Netgear"));
    assert_eq!(ap.identity.model(), Some("RAX10"));
    assert_eq!(ap.identity.summary(), "Netgear RAX10");

    ap.identity.set(IdSource::WscBeacon, IdKey::Manufacturer, Some("Late Beacon"));
    assert_eq!(ap.identity.manufacturer(), Some("Netgear"));
}

#[test]
fn historical_provenance_preserved() {
    let bssid = Bssid::parse("00:0a:eb:11:22:33").expect("bssid");
    let mut ap = AccessPoint::new(bssid).with_oui_vendor(vendor_for_mac("00:0a:eb:11:22:33"));
    ap.identity.set(IdSource::WscBeacon, IdKey::Manufacturer, Some("Realtek"));
    ap.identity.set(IdSource::WscM1, IdKey::Manufacturer, Some("Netgear"));

    assert_eq!(ap.identity.manufacturer(), Some("Netgear"));
    assert_eq!(ap.identity.get_source_value(IdKey::Manufacturer, IdSource::Oui), Some("TP-Link"));
    assert_eq!(
        ap.identity.get_source_value(IdKey::Manufacturer, IdSource::WscBeacon),
        Some("Realtek")
    );
    assert_eq!(
        ap.identity.get_source_value(IdKey::Manufacturer, IdSource::WscM1),
        Some("Netgear")
    );
}

#[test]
fn clean_text_rejects_dummy_strings() {
    for dummy in [
        "12345",
        "123456",
        "00000000",
        "none",
        "NONE",
        "default",
        "n/a",
        "N/A",
        "unknown",
        "???",
        "   ",
        "",
        "Wi-Fi Protected Setup Router",
        "wifi protected setup router",
        "WPS Router",
        "Ralink Wireless Access Point",
        "ralink wireless ap",
        "RalinkAPS",
        "Realtek Wireless Access Point",
        "realtek wireless ap",
    ] {
        assert_eq!(clean_text(Some(dummy)), None, "dummy {dummy:?}");
    }

    let mut ident = ApIdentity::new();
    ident.set(IdSource::WscBeacon, IdKey::ModelName, Some("12345"));
    ident.set(IdSource::WscBeacon, IdKey::Manufacturer, Some("none"));
    assert_eq!(ident.model(), None);
    assert_eq!(ident.manufacturer(), None);
    assert_eq!(ident.summary(), "");
}

#[test]
fn vendor_names_are_canonicalized() {
    let cases = [
        ("ASUSTeK Computer Inc.", "ASUS"),
        ("ASUSTek COMPUTER", "ASUS"),
        ("Netgear, Inc.", "Netgear"),
        ("Cisco Systems, Inc.", "Cisco"),
        ("Tp-Link Technologies", "TP-Link"),
        ("TP-Link", "TP-Link"),
        ("AVM Audiovisuelles Marketing und Computersysteme", "AVM"),
        ("AMV Audio", "AMV"),
        ("Kaon Group", "Kaon"),
        ("Kaon", "Kaon"),
        ("Routerboard.com", "MikroTik"),
        ("MikroTik", "MikroTik"),
        ("Seiko Epson", "Epson"),
        ("Apple, Inc.", "Apple"),
        ("Ralink Technology, Corp.", "Ralink"),
        ("Nokia Solutions and Networks GmbH & Co. KG", "Nokia"),
        ("Hewlett-Packard Company", "HP"),
        ("HP Inc.", "HP"),
        ("CommScope, Inc.", "CommScope"),
        ("Custom Vendor LLC", "Custom Vendor LLC"),
    ];
    for (input, expected) in cases {
        assert_eq!(canonical_vendor(input), Some(expected), "input {input:?}");
    }
    assert_eq!(lookup_oui("00:00:0c:11:22:33"), Some("Cisco"));
}

#[test]
fn model_resolution_and_fallbacks() {
    let mut ident = ApIdentity::new();
    ident.set(IdSource::WscBeacon, IdKey::ModelNumber, Some("R9000"));
    assert_eq!(ident.model(), Some("R9000"));
    ident.set(IdSource::WscBeacon, IdKey::ModelName, Some("Nighthawk X10"));
    assert_eq!(ident.model(), Some("Nighthawk X10"));

    let mut fallback = ApIdentity::new();
    fallback.set(IdSource::WscBeacon, IdKey::Manufacturer, Some("ASUSTeK Computer Inc."));
    fallback.set(IdSource::WscBeacon, IdKey::ModelName, Some("Wi-Fi Protected Setup Router"));
    fallback.set(IdSource::WscBeacon, IdKey::DeviceName, Some("RT-AC66U"));
    assert_eq!(fallback.manufacturer(), Some("ASUS"));
    assert_eq!(fallback.model_name(), None);
    assert_eq!(fallback.device_name(), Some("RT-AC66U"));
    assert_eq!(fallback.model(), Some("RT-AC66U"));
    assert_eq!(fallback.model_source(), Some(IdSource::WscBeacon));
    assert_eq!(fallback.summary(), "ASUS RT-AC66U");

    let mut equals_mfr = ApIdentity::new();
    equals_mfr.set(IdSource::WscM1, IdKey::Manufacturer, Some("Netgear"));
    equals_mfr.set(IdSource::WscM1, IdKey::ModelName, Some("Netgear"));
    equals_mfr.set(IdSource::WscM1, IdKey::DeviceName, Some("C3700-100NAS"));
    assert_eq!(equals_mfr.manufacturer(), Some("Netgear"));
    assert_eq!(equals_mfr.model(), Some("C3700-100NAS"));
    assert_eq!(equals_mfr.model_source(), Some(IdSource::WscM1));
    assert_eq!(equals_mfr.summary(), "Netgear C3700-100NAS");

    let mut dummy_model = ApIdentity::new();
    dummy_model.set(IdSource::WscBeacon, IdKey::Manufacturer, Some("Netgear"));
    dummy_model.set(IdSource::WscBeacon, IdKey::ModelName, Some("123456"));
    dummy_model.set(IdSource::WscBeacon, IdKey::DeviceName, Some("C6900"));
    assert_eq!(dummy_model.model(), Some("C6900"));
    assert_eq!(dummy_model.model_source(), Some(IdSource::WscBeacon));
    assert_eq!(dummy_model.summary(), "Netgear C6900");
}

#[test]
fn identity_summary_formatting() {
    let mut ident = ApIdentity::new();
    assert_eq!(ident.summary(), "");
    ident.set(IdSource::WscBeacon, IdKey::Manufacturer, Some("TP-Link"));
    assert_eq!(ident.summary(), "TP-Link");
    ident.set(IdSource::WscBeacon, IdKey::ModelName, Some("Archer AX10"));
    assert_eq!(ident.summary(), "TP-Link Archer AX10");

    let mut ident2 = ApIdentity::new();
    ident2.set(IdSource::WscBeacon, IdKey::Manufacturer, Some("Netgear"));
    ident2.set(IdSource::WscBeacon, IdKey::ModelName, Some("Netgear Nighthawk"));
    assert_eq!(ident2.summary(), "Netgear Nighthawk");

    let mut ident3 = ApIdentity::new();
    ident3.set(IdSource::WscBeacon, IdKey::ModelName, Some("Archer AX10"));
    assert_eq!(ident3.summary(), "Archer AX10");
}

#[test]
fn silicon_odm_yields_to_branded_oui() {
    let mut ident = ApIdentity::new();
    ident.set(IdSource::Oui, IdKey::Manufacturer, Some("Jensen Scandinavia AS"));
    ident.set(IdSource::WscBeacon, IdKey::Manufacturer, Some("Ralink Technology, Corp."));
    ident.set(IdSource::WscBeacon, IdKey::ModelName, Some("Ralink Wireless Access Point"));
    ident.set(
        IdSource::WscBeacon,
        IdKey::DeviceName,
        Some("Jensen of Scandinavia Air:Link 5000AC"),
    );
    assert_eq!(ident.manufacturer(), Some("Jensen"));
    assert_eq!(ident.manufacturer_source(), Some(IdSource::Oui));
    assert_eq!(ident.model(), Some("Jensen of Scandinavia Air:Link 5000AC"));
    assert_eq!(ident.summary(), "Jensen of Scandinavia Air:Link 5000AC");
    assert_eq!(
        ident.get_source_value(IdKey::Manufacturer, IdSource::WscBeacon),
        Some("Ralink")
    );

    let mut odm = ApIdentity::new();
    odm.set(IdSource::WscBeacon, IdKey::Manufacturer, Some("Realtek"));
    odm.set(IdSource::WscBeacon, IdKey::ModelName, Some("RTL8196"));
    assert_eq!(odm.manufacturer(), Some("Realtek"));
    assert_eq!(odm.manufacturer_source(), Some(IdSource::WscBeacon));
    assert_eq!(odm.summary(), "Realtek RTL8196");
}

#[test]
fn device_type_formatting_in_summary() {
    let attrs = IdentityAttrs {
        manufacturer: Some("HP".to_string()),
        model_name: Some("LaserJet Pro".to_string()),
        device_type: Some("printer".to_string()),
        ..IdentityAttrs::default()
    };
    let ident = ApIdentity::try_new(Some(IdSource::WscBeacon), &attrs).expect("identity");
    assert_eq!(ident.summary(), "HP LaserJet Pro (printer)");
    let mut camera = ApIdentity::new();
    camera.set(IdSource::WscBeacon, IdKey::Manufacturer, Some("Nest"));
    camera.set(IdSource::WscBeacon, IdKey::ModelName, Some("Cam"));
    camera.set(IdSource::WscBeacon, IdKey::DeviceType, Some("camera"));
    assert_eq!(camera.summary(), "Nest Cam (camera)");
}

#[test]
fn init_with_attributes_requires_explicit_source() {
    let attrs = IdentityAttrs {
        manufacturer: Some("TP-Link".to_string()),
        ..IdentityAttrs::default()
    };
    let err = ApIdentity::try_new(None, &attrs).expect_err("source required");
    assert!(err.to_string().contains("IdSource must be specified"));
    let attrs = IdentityAttrs {
        model_name: Some("Archer AX10".to_string()),
        ..IdentityAttrs::default()
    };
    let err = ApIdentity::try_new(None, &attrs).expect_err("source required");
    assert!(err.to_string().contains("IdSource must be specified"));

    let attrs = IdentityAttrs {
        manufacturer: Some("Netgear".to_string()),
        model_name: Some("RAX10".to_string()),
        ..IdentityAttrs::default()
    };
    let ident = ApIdentity::try_new(Some(IdSource::WscM1), &attrs).expect("identity");
    assert_eq!(ident.manufacturer(), Some("Netgear"));
    assert_eq!(ident.manufacturer_source(), Some(IdSource::WscM1));
    assert_eq!(ident.model(), Some("RAX10"));
    assert_eq!(ident.model_source(), Some(IdSource::WscM1));
}

#[test]
fn update_batches_multiple_attributes_for_source() {
    let mut ident = ApIdentity::new();
    let attrs = IdentityAttrs {
        manufacturer: Some("ASUSTeK Computer Inc.".to_string()),
        model_name: Some("RT-AC68U".to_string()),
        model_number: Some("AC1900".to_string()),
        device_name: Some("ASUS Router".to_string()),
        device_type: None,
        ..IdentityAttrs::default()
    };
    ident.update(IdSource::WscBeacon, &attrs);
    assert_eq!(ident.manufacturer(), Some("ASUS"));
    assert_eq!(ident.manufacturer_source(), Some(IdSource::WscBeacon));
    assert_eq!(ident.model_name(), Some("RT-AC68U"));
    assert_eq!(ident.model_number(), Some("AC1900"));
    assert_eq!(ident.device_name(), Some("ASUS Router"));
    assert_eq!(ident.device_type(), None);
    assert_eq!(ident.summary(), "ASUS RT-AC68U");
}

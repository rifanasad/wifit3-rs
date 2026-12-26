use wifit3_drivers::SUPPORTED_IDS;
use wifit3_fingerprint::{OUI_VENDOR_PATTERNS, oui_vendor_pattern};
use wifit3_types::NAME_MAX;

#[test]
fn every_name_fits_the_name_limit() {
    for entry in SUPPORTED_IDS {
        assert!(
            entry.chipset.chars().count() <= NAME_MAX,
            "chipset {:?} on {:04x}:{:04x}",
            entry.chipset,
            entry.vid,
            entry.pid
        );
        for product in entry.products {
            assert!(
                product.model.chars().count() <= NAME_MAX,
                "model {:?} on {:04x}:{:04x}",
                product.model,
                entry.vid,
                entry.pid
            );
            assert!(!product.brand.is_empty());
            assert!(!product.class.is_empty());
            assert!(!product.member.is_empty());
        }
    }
}

#[test]
fn every_shared_vidpid_product_has_an_oui_vendor() {
    for entry in SUPPORTED_IDS {
        if entry.products.len() > 1 {
            for product in entry.products {
                assert!(
                    product.oui_vendor.is_some(),
                    "{:?} on {:04x}:{:04x} lacks an OUI vendor",
                    product.model,
                    entry.vid,
                    entry.pid
                );
            }
        }
    }
}

#[test]
fn generated_oui_patterns_match_the_fingerprint_catalog() {
    assert_eq!(OUI_VENDOR_PATTERNS.len(), 16);
    for entry in SUPPORTED_IDS {
        for product in entry.products {
            assert_eq!(
                product.oui_vendor,
                oui_vendor_pattern(product.brand),
                "brand {:?} on {:04x}:{:04x}",
                product.brand,
                entry.vid,
                entry.pid
            );
        }
    }
}

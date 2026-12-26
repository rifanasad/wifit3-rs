mod common;

use common::*;
use wifit3_protocol::chan::{channel_operating_class, is_dfs_channel, same_band};
use wifit3_protocol::error::ProtocolError;

#[test]
fn channel_operating_class_2ghz_and_5ghz() {
    assert_eq!(channel_operating_class(1), Ok(81));
    assert_eq!(channel_operating_class(13), Ok(81));
    assert_eq!(channel_operating_class(14), Ok(82));
    assert_eq!(channel_operating_class(36), Ok(115));
    assert_eq!(channel_operating_class(64), Ok(118));
    assert_eq!(channel_operating_class(100), Ok(121));
    assert_eq!(channel_operating_class(157), Ok(125));
}

#[test]
fn channel_operating_class_rejects_unmapped() {
    assert_eq!(channel_operating_class(200), Err(ProtocolError::OperatingClassUnmapped(200)));
}

#[test]
fn same_band_checks() {
    assert!(same_band(1, 11));
    assert!(same_band(36, 157));
    assert!(!same_band(6, 36));
    assert!(!same_band(149, 11));
    assert!(!same_band(14, 36));
}

#[test]
fn is_dfs_channel_checks() {
    let dfs: Vec<i32> =
        [48, 52, 64, 68, 96, 100, 144, 149].into_iter().filter(|ch| is_dfs_channel(*ch)).collect();
    assert_eq!(dfs, [52, 64, 100, 144]);
    assert!(!is_dfs_channel(6));
}

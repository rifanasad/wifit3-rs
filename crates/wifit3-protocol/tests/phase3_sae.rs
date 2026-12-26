mod common;

use common::*;
use wifit3_protocol::error::ProtocolError;
use wifit3_protocol::packet::{Packet, PacketBody};
use wifit3_protocol::sae::{
    anti_clogging_token, build_sae_commit, parse_sae_commit, sae_commit_group,
};
use wifit3_types::dot11::{SaeCommit, SaeCommitStatus, SaeGroup};

const STATION: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
const BSSID: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

fn be(value: &[u8], width: usize) -> Vec<u8> {
    let mut out = vec![0u8; width];
    out[width - value.len()..].copy_from_slice(value);
    out
}

fn commit_hunt_and_peck() -> SaeCommit {
    SaeCommit {
        sender: STATION,
        receiver: BSSID,
        method: SaeCommitStatus::HuntAndPeck,
        group: SaeGroup::P256,
        scalar: be(&unhex("1122334455667788"), 32),
        element_x: be(&[3], 32),
        element_y: be(&[4], 32),
        password_identifier: Vec::new(),
    }
}

fn commit_hash_to_element() -> SaeCommit {
    SaeCommit {
        sender: STATION,
        receiver: BSSID,
        method: SaeCommitStatus::HashToElement,
        group: SaeGroup::P256,
        scalar: be(&[5], 32),
        element_x: be(&[6], 32),
        element_y: be(&[7], 32),
        password_identifier: Vec::new(),
    }
}

fn auth_packet(frame: &[u8]) -> Packet {
    let packet = parse(frame);
    assert!(matches!(packet.body, PacketBody::Auth { .. }), "not an auth frame");
    packet
}

fn commit_frame(body: &[u8]) -> Vec<u8> {
    let mut out = vec![0xb0, 0x00];
    out.extend_from_slice(&[0u8; 22]);
    out.extend_from_slice(body);
    out
}

fn token_request() -> Vec<u8> {
    let mut frame = vec![0xb0, 0x00];
    frame.extend_from_slice(&[0u8; 22]);
    for value in [3u16, 1, 76, SaeGroup::P256.as_u16()] {
        frame.extend_from_slice(&value.to_le_bytes());
    }
    frame
}

#[test]
fn commit_round_trip_hunting_and_pecking() {
    let commit = commit_hunt_and_peck();
    let frame = build_sae_commit(&commit, b"").expect("build");
    assert_eq!(parse_sae_commit(&auth_packet(&frame)), Some(commit));
}

#[test]
fn commit_round_trip_hash_to_element() {
    let commit = commit_hash_to_element();
    let frame = build_sae_commit(&commit, b"").expect("build");
    assert_eq!(parse_sae_commit(&auth_packet(&frame)), Some(commit));
}

#[test]
fn commit_is_addressed_to_the_access_point() {
    let frame = build_sae_commit(&commit_hunt_and_peck(), b"").expect("build");
    assert_eq!(&frame[4..10], &BSSID);
    assert_eq!(&frame[10..16], &STATION);
    assert_eq!(&frame[16..22], &BSSID);
}

#[test]
fn hunting_and_pecking_token_precedes_the_scalar() {
    let commit = commit_hunt_and_peck();
    let frame = build_sae_commit(&commit, b"TOKEN").expect("build");
    assert_eq!(&frame[32..37], &b"TOKEN"[..]);
    let bare = build_sae_commit(&commit, b"").expect("build");
    assert_eq!(frame.len(), bare.len() + 5);
}

#[test]
fn hash_to_element_token_is_a_trailing_container() {
    let frame = build_sae_commit(&commit_hash_to_element(), b"TOKEN").expect("build");
    let mut expected = vec![255, 6, 93];
    expected.extend_from_slice(b"TOKEN");
    assert!(frame.ends_with(&expected));
}

#[test]
fn parse_reads_every_status_and_group() {
    let statuses = [
        SaeCommitStatus::HuntAndPeck,
        SaeCommitStatus::HashToElement,
        SaeCommitStatus::HashToElementPublicKey,
    ];
    let groups = [
        SaeGroup::P256,
        SaeGroup::P384,
        SaeGroup::P521,
        SaeGroup::P192,
        SaeGroup::P224,
        SaeGroup::BrainpoolP256r1,
        SaeGroup::BrainpoolP384r1,
        SaeGroup::BrainpoolP512r1,
    ];
    for status in statuses {
        for group in groups {
            let mut body = Vec::new();
            for value in [3u16, 1, status.as_u16(), group.as_u16()] {
                body.extend_from_slice(&value.to_le_bytes());
            }
            body.extend(std::iter::repeat_n(0x02u8, 3 * group.prime_length()));
            let frame = commit_frame(&body);
            let parsed = parse_sae_commit(&auth_packet(&frame)).expect("commit");
            assert_eq!(parsed.method, status);
            assert_eq!(parsed.group, group);
            let truncated = commit_frame(&body[..body.len() - 1]);
            assert!(parse_sae_commit(&auth_packet(&truncated)).is_none());
        }
    }
}

#[test]
fn parse_rejects_other_authentication() {
    let cases = [
        (0u16, 1u16, 0u16, 19u16),
        (2, 1, 126, 19),
        (3, 2, 0, 19),
        (3, 1, 76, 19),
        (3, 1, 77, 19),
        (3, 1, 1, 19),
        (3, 1, 126, 0),
        (3, 1, 127, 0xffff),
        (3, 1, 0, 0x1300),
    ];
    for (algorithm, transaction, status, group) in cases {
        let mut body = Vec::new();
        for value in [algorithm, transaction, status, group] {
            body.extend_from_slice(&value.to_le_bytes());
        }
        body.extend_from_slice(&[0x02; 198]);
        let frame = commit_frame(&body);
        assert!(parse_sae_commit(&auth_packet(&frame)).is_none());
    }
}

#[test]
fn parse_rejects_fragments_and_protected_frames() {
    let frame = build_sae_commit(&commit_hunt_and_peck(), b"").expect("build");
    for (offset, value) in [(1usize, 0x04u8), (1, 0x40), (22, 1)] {
        let mut damaged = frame.clone();
        damaged[offset] = value;
        assert!(parse_sae_commit(&auth_packet(&damaged)).is_none());
    }
}

#[test]
fn commit_without_elements_has_no_password_identifier() {
    let frame = build_sae_commit(&commit_hunt_and_peck(), b"").expect("build");
    assert!(parse_sae_commit(&auth_packet(&frame)).expect("commit").password_identifier.is_empty());
}

#[test]
fn parse_reads_the_password_identifier() {
    let mut frame = build_sae_commit(&commit_hunt_and_peck(), b"").expect("build");
    frame.extend_from_slice(&[255, 1 + 5, 33]);
    frame.extend_from_slice(b"alice");
    let parsed = parse_sae_commit(&auth_packet(&frame)).expect("commit");
    assert_eq!(parsed.password_identifier.as_slice(), &b"alice"[..]);
}

#[test]
fn parse_skips_rejected_groups_before_the_password_identifier() {
    let mut frame = build_sae_commit(&commit_hunt_and_peck(), b"").expect("build");
    frame.extend_from_slice(&[255, 1 + 2, 92]);
    frame.extend_from_slice(&20u16.to_le_bytes());
    frame.extend_from_slice(&[255, 1 + 3, 33]);
    frame.extend_from_slice(b"bob");
    let parsed = parse_sae_commit(&auth_packet(&frame)).expect("commit");
    assert_eq!(parsed.password_identifier.as_slice(), &b"bob"[..]);
}

#[test]
fn parse_ignores_an_element_that_runs_past_the_frame() {
    let mut frame = build_sae_commit(&commit_hunt_and_peck(), b"").expect("build");
    frame.extend_from_slice(&[255, 40, 33]);
    frame.extend_from_slice(b"short");
    let parsed = parse_sae_commit(&auth_packet(&frame)).expect("commit");
    assert!(parsed.password_identifier.is_empty());
}

#[test]
fn sae_commit_group_names_another_group() {
    let mut frame = build_sae_commit(&commit_hunt_and_peck(), b"").expect("build");
    frame[30..32].copy_from_slice(&20u16.to_le_bytes());
    assert_eq!(sae_commit_group(&auth_packet(&frame)), Some(20));
}

#[test]
fn parse_rejects_a_confirm() {
    let mut frame = build_sae_commit(&commit_hunt_and_peck(), b"").expect("build");
    frame[26..28].copy_from_slice(&2u16.to_le_bytes());
    assert!(parse_sae_commit(&auth_packet(&frame)).is_none());
}

#[test]
fn parse_rejects_another_status() {
    let mut frame = build_sae_commit(&commit_hunt_and_peck(), b"").expect("build");
    frame[28..30].copy_from_slice(&1u16.to_le_bytes());
    assert!(parse_sae_commit(&auth_packet(&frame)).is_none());
}

#[test]
fn parse_rejects_a_truncated_commit() {
    let frame = build_sae_commit(&commit_hunt_and_peck(), b"").expect("build");
    assert!(parse_sae_commit(&auth_packet(&frame[..frame.len() - 1])).is_none());
}

#[test]
fn anti_clogging_token_bare_and_in_its_container() {
    let request = token_request();
    let mut bare = request.clone();
    bare.extend_from_slice(b"RAWTOKEN");
    assert_eq!(anti_clogging_token(&auth_packet(&bare)).as_slice(), &b"RAWTOKEN"[..]);

    let mut container = request.clone();
    container.extend_from_slice(&[255, 6, 93]);
    container.extend_from_slice(b"TOKEN");
    assert_eq!(anti_clogging_token(&auth_packet(&container)).as_slice(), &b"TOKEN"[..]);

    assert!(anti_clogging_token(&auth_packet(&request)).is_empty());
}

#[test]
fn anti_clogging_token_edge_cases_are_panic_free() {
    let request = token_request();
    let mut wrong_extension = request.clone();
    wrong_extension.extend_from_slice(&[255, 1, 93, b'x']);
    assert!(anti_clogging_token(&auth_packet(&wrong_extension)).is_empty());

    let mut bad_extension = request.clone();
    bad_extension.extend_from_slice(&[255, 1, 99, b'x']);
    assert!(anti_clogging_token(&auth_packet(&bad_extension)).is_empty());

    let mut short_container = request.clone();
    short_container.extend_from_slice(&[255, 6, 93]);
    short_container.extend_from_slice(b"TOK");
    assert_eq!(anti_clogging_token(&auth_packet(&short_container)).as_slice(), &b"TOK"[..]);
}

#[test]
fn a_commit_carries_no_anti_clogging_token() {
    let frame = build_sae_commit(&commit_hunt_and_peck(), b"").expect("build");
    assert!(anti_clogging_token(&auth_packet(&frame)).is_empty());
}

#[test]
fn build_rejects_oversized_values_and_tokens() {
    let mut commit = commit_hunt_and_peck();
    commit.scalar = vec![0u8; 33];
    assert_eq!(
        build_sae_commit(&commit, b""),
        Err(ProtocolError::SaeElementTooWide { width: 32, got: 33 })
    );
    let long_token = vec![b'x'; 255];
    assert_eq!(
        build_sae_commit(&commit_hash_to_element(), &long_token),
        Err(ProtocolError::SaeTokenTooLong(255))
    );
}

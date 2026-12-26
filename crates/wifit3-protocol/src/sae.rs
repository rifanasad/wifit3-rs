//! SAE Authentication frames (802.11-2020 9.4.1.x / 12.4.7.4): the group-19 Commit.
//!
//! Mirrors `wifit3.dot11.sae`. Parsing accepts both hunting-and-pecking
//! and hash-to-element commits, preserves fixed-width big-endian integers and
//! extracts an optional password identifier extension element.

use wifit3_types::dot11::{SaeCommit, SaeCommitStatus, SaeGroup};

use crate::error::{ProtocolError, Result};
use crate::mac::mac_header;
use crate::packet::{Packet, PacketBody};

pub const AUTH_SAE: u16 = 3;
pub const AUTH_TR_SEQ_SAE_COMMIT: u16 = 1;
pub const STATUS_ANTI_CLOGGING_TOKEN_REQUIRED: u16 = 76;
pub const STATUS_FINITE_CYCLIC_GROUP_UNSUPPORTED: u16 = 77;

const FRAME_CONTROL_FLAGS_OFFSET: usize = 1;
const MORE_FRAGMENTS: u8 = 0x04;
const PROTECTED_FRAME: u8 = 0x40;
const SEQUENCE_CONTROL_OFFSET: usize = 22;
const FRAGMENT_NUMBER_MASK: u8 = 0x0f;
/// 24-byte MAC header + algorithm, transaction sequence and status.
const FIELDS_OFFSET: usize = 30;
const GROUP_LENGTH: usize = 2;
const ELEMENT_ID_EXTENSION: u8 = 255;
const EXTENSION_ID_PASSWORD_IDENTIFIER: u8 = 33;
const EXTENSION_ID_ANTI_CLOGGING_TOKEN: u8 = 93;

fn auth_fields(packet: &Packet) -> Option<(u16, u16, u16)> {
    match &packet.body {
        PacketBody::Auth { algorithm, transaction_sequence, status } => {
            Some(((*algorithm)?, (*transaction_sequence)?, (*status)?))
        }
        _ => None,
    }
}

/// The group of an unprotected, unfragmented SAE Commit with a known status, else `None`.
pub fn sae_commit_group(packet: &Packet) -> Option<u16> {
    let raw = &packet.base.raw;
    if raw.len() < FIELDS_OFFSET + GROUP_LENGTH {
        return None;
    }
    if raw[FRAME_CONTROL_FLAGS_OFFSET] & (MORE_FRAGMENTS | PROTECTED_FRAME) != 0 {
        return None;
    }
    if raw[SEQUENCE_CONTROL_OFFSET] & FRAGMENT_NUMBER_MASK != 0 {
        return None;
    }
    let (algorithm, transaction_sequence, status) = auth_fields(packet)?;
    if algorithm != AUTH_SAE || transaction_sequence != AUTH_TR_SEQ_SAE_COMMIT {
        return None;
    }
    SaeCommitStatus::from_u16(status)?;
    Some(u16::from_le_bytes([raw[FIELDS_OFFSET], raw[FIELDS_OFFSET + 1]]))
}

fn password_identifier(raw: &[u8], start: usize) -> Vec<u8> {
    let mut position = start;
    while position + 3 <= raw.len() {
        let element_id = raw[position];
        let length = usize::from(raw[position + 1]);
        if raw.len() - position < 2 + length {
            break;
        }
        if element_id == ELEMENT_ID_EXTENSION
            && length >= 1
            && raw[position + 2] == EXTENSION_ID_PASSWORD_IDENTIFIER
        {
            return raw[position + 3..position + 2 + length].to_vec();
        }
        position += 2 + length;
    }
    Vec::new()
}

/// The Commit in a known group in an Authentication frame without an anti-clogging
/// token, else `None`. The AP's Commit never carries a token.
pub fn parse_sae_commit(packet: &Packet) -> Option<SaeCommit> {
    let group = SaeGroup::from_u16(sae_commit_group(packet)?)?;
    let length = group.prime_length();
    let raw = &packet.base.raw;
    if raw.len() < FIELDS_OFFSET + GROUP_LENGTH + 3 * length {
        return None;
    }
    let start = FIELDS_OFFSET + GROUP_LENGTH;
    let scalar = raw[start..start + length].to_vec();
    let element_x = raw[start + length..start + 2 * length].to_vec();
    let element_y = raw[start + 2 * length..start + 3 * length].to_vec();
    let (_, _, status) = auth_fields(packet)?;
    let method = SaeCommitStatus::from_u16(status)?;
    let mut sender = [0u8; 6];
    sender.copy_from_slice(&raw[10..16]);
    let mut receiver = [0u8; 6];
    receiver.copy_from_slice(&raw[4..10]);
    Some(SaeCommit {
        sender,
        receiver,
        method,
        group,
        scalar,
        element_x,
        element_y,
        password_identifier: password_identifier(raw, start + 3 * length),
    })
}

fn push_fixed_be(out: &mut Vec<u8>, value: &[u8], width: usize) -> Result<()> {
    if value.len() > width {
        return Err(ProtocolError::SaeElementTooWide { width, got: value.len() });
    }
    out.resize(out.len() + width - value.len(), 0);
    out.extend_from_slice(value);
    Ok(())
}

/// Encode `commit` as an Authentication frame addressed to the AP, so addr3 is the
/// receiver. A hunting-and-pecking token sits before the scalar, an H2E one in a
/// trailing container element.
pub fn build_sae_commit(commit: &SaeCommit, token: &[u8]) -> Result<Vec<u8>> {
    let mut frame = mac_header(
        [0xb0, 0x00],
        &commit.receiver,
        &commit.sender,
        &commit.receiver,
        [0, 0],
    );
    for value in [
        AUTH_SAE,
        AUTH_TR_SEQ_SAE_COMMIT,
        commit.method.as_u16(),
        commit.group.as_u16(),
    ] {
        frame.extend_from_slice(&value.to_le_bytes());
    }
    let width = commit.group.prime_length();
    let mut scalar_and_element = Vec::with_capacity(3 * width);
    push_fixed_be(&mut scalar_and_element, &commit.scalar, width)?;
    push_fixed_be(&mut scalar_and_element, &commit.element_x, width)?;
    push_fixed_be(&mut scalar_and_element, &commit.element_y, width)?;
    if token.is_empty() {
        frame.extend_from_slice(&scalar_and_element);
        return Ok(frame);
    }
    if commit.method != SaeCommitStatus::HuntAndPeck {
        let length = token
            .len()
            .checked_add(1)
            .and_then(|value| u8::try_from(value).ok())
            .ok_or(ProtocolError::SaeTokenTooLong(token.len()))?;
        frame.extend_from_slice(&scalar_and_element);
        frame.extend_from_slice(&[ELEMENT_ID_EXTENSION, length, EXTENSION_ID_ANTI_CLOGGING_TOKEN]);
        frame.extend_from_slice(token);
        return Ok(frame);
    }
    frame.extend_from_slice(token);
    frame.extend_from_slice(&scalar_and_element);
    Ok(frame)
}

/// The token an AP asks for with status 76, bare or in its container element;
/// empty if absent.
pub fn anti_clogging_token(packet: &Packet) -> Vec<u8> {
    let (_, _, status) = match auth_fields(packet) {
        Some(fields) => fields,
        None => return Vec::new(),
    };
    if status != STATUS_ANTI_CLOGGING_TOKEN_REQUIRED {
        return Vec::new();
    }
    let token = packet.base.raw.get(FIELDS_OFFSET + GROUP_LENGTH..).unwrap_or(&[]);
    if token.len() > 3 && token[0] == ELEMENT_ID_EXTENSION {
        if token[2] != EXTENSION_ID_ANTI_CLOGGING_TOKEN {
            return Vec::new();
        }
        let end = (2 + usize::from(token[1])).min(token.len());
        if end <= 3 {
            return Vec::new();
        }
        return token[3..end].to_vec();
    }
    token.to_vec()
}

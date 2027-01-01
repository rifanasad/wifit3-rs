//! Capability-word decoders: single bits named by a flag class, wider subfields
//! as ints, the unnamed remainder kept raw in `rest`.
//!
//! Mirrors `scripts/id/frame.py` `_bitfield` / `_capfields` and the per-IE
//! capability decoders.

use super::caps_he::{HeColorCaps, HeMacCaps, HeOpCaps, HePhyCaps};
use super::caps_wrap::{ExtCaps, HtCaps, VhtCaps};
use super::decode::{clamp, field_value, mask_bytes};
use super::types::{Dict, Value};

type Field = (&'static str, u32, u32);

fn bitfield<F>(head: &[u8], mask: &[u8], fields: &[Field], ctor: F) -> Dict
where
    F: Fn(&[u8], &[u8]) -> Value,
{
    let mut out = Dict::new();
    out.insert("cap", ctor(head, mask));
    let bits = head.len() * 8;
    for (name, s, w) in fields {
        if s + w <= bits as u32 {
            out.insert(*name, Value::Int(field_value(head, *s, *w)));
        }
    }
    out
}

const HT_FIELDS: &[Field] = &[("sm_power_save", 2, 2), ("rx_stbc", 8, 2)];
const VHT_FIELDS: &[Field] = &[
    ("max_mpdu", 0, 2),
    ("chan_width", 2, 2),
    ("rx_stbc", 8, 3),
    ("bf_sts", 13, 3),
    ("sounding_dims", 16, 3),
    ("max_ampdu_exp", 23, 3),
    ("link_adapt", 26, 2),
    ("ext_nss_bw", 30, 2),
];
const EXT_FIELDS: &[Field] =
    &[("service_interval_granularity", 41, 3), ("max_msdus_in_amsdu", 63, 2)];
const HE_MAC_FIELDS: &[Field] = &[
    ("dynamic_frag", 3, 2),
    ("max_num_frag_msdu", 5, 3),
    ("min_frag_size", 8, 2),
    ("trigger_frame_mac_padding_dur", 10, 2),
    ("multi_tid_agg_rx", 12, 3),
    ("he_link_adaptation", 15, 2),
    ("max_ampdu_len_exp", 27, 2),
    ("multi_tid_agg_tx", 39, 3),
];
const HE_PHY_FIELDS: &[Field] = &[
    ("channel_width_set", 1, 7),
    ("preamble_punc_rx", 8, 4),
    ("midamble_rx_tx_max_nsts", 15, 2),
    ("dcm_max_constellation_tx", 24, 2),
    ("dcm_max_nss_tx", 26, 1),
    ("dcm_max_constellation_rx", 27, 2),
    ("dcm_max_nss_rx", 29, 1),
    ("beamformee_max_sts_under_80mhz", 34, 3),
    ("beamformee_max_sts_above_80mhz", 37, 3),
    ("beamformee_num_snd_dim_under_80mhz", 40, 3),
    ("beamformee_num_snd_dim_above_80mhz", 43, 3),
    ("max_nc", 59, 3),
    ("dcm_max_ru", 70, 2),
    ("nominal_packet_padding", 78, 2),
];
const HE_OP_FIELDS: &[Field] = &[("default_pe_duration", 0, 3), ("txop_dur_rts_threshold", 4, 10)];
const BSS_COLOR_FIELDS: &[Field] = &[("bss_color", 0, 6)];

fn capfields(
    v: &[u8],
    width: usize,
    fields: &[Field],
    ctor: impl Fn(&[u8], &[u8]) -> Value,
) -> Dict {
    let head = clamp(v, 0, width);
    let mask = mask_bytes(fields, head.len());
    let mut out = bitfield(head, &mask, fields, ctor);
    out.insert("rest", Value::Bytes(clamp(v, width, usize::MAX).to_vec()));
    out
}

pub fn htcaps(v: &[u8]) -> Dict {
    capfields(v, 2, HT_FIELDS, |w, m| Value::FlagHt(HtCaps::decode(w, m)))
}

pub fn vhtcaps(v: &[u8]) -> Dict {
    capfields(v, 4, VHT_FIELDS, |w, m| Value::FlagVht(VhtCaps::decode(w, m)))
}

pub fn extcaps(v: &[u8]) -> Dict {
    let mask = mask_bytes(EXT_FIELDS, v.len());
    bitfield(v, &mask, EXT_FIELDS, |w, m| Value::FlagExt(ExtCaps::decode(w, m)))
}

pub fn hecaps(v: &[u8]) -> Dict {
    let mac_head = clamp(v, 0, 6);
    let mac_mask = mask_bytes(HE_MAC_FIELDS, mac_head.len());
    let mac = bitfield(mac_head, &mac_mask, HE_MAC_FIELDS, |w, m| {
        Value::FlagHeMac(HeMacCaps::decode(w, m))
    });
    let phy_head = clamp(v, 6, 17);
    let phy_mask = mask_bytes(HE_PHY_FIELDS, phy_head.len());
    let phy = bitfield(phy_head, &phy_mask, HE_PHY_FIELDS, |w, m| {
        Value::FlagHePhy(HePhyCaps::decode(w, m))
    });
    let mut out = Dict::new();
    out.insert("mac", Value::Dict(mac));
    out.insert("phy", Value::Dict(phy));
    out.insert("rest", Value::Bytes(clamp(v, 17, usize::MAX).to_vec()));
    out
}

pub fn heop(v: &[u8]) -> Dict {
    let params_head = clamp(v, 0, 3);
    let params_mask = mask_bytes(HE_OP_FIELDS, params_head.len());
    let params = bitfield(params_head, &params_mask, HE_OP_FIELDS, |w, m| {
        Value::FlagHeOp(HeOpCaps::decode(w, m))
    });
    let mut out = Dict::new();
    out.insert("params", Value::Dict(params));
    if v.len() > 3 {
        let color_head = clamp(v, 3, 4);
        let color_mask = mask_bytes(BSS_COLOR_FIELDS, color_head.len());
        let color = bitfield(color_head, &color_mask, BSS_COLOR_FIELDS, |w, m| {
            Value::FlagHeColor(HeColorCaps::decode(w, m))
        });
        out.insert("color", Value::Dict(color));
    }
    out.insert("rest", Value::Bytes(clamp(v, 4, usize::MAX).to_vec()));
    out
}

//! Vendor-Specific IE decoders: OUI+type dispatch into WSC, WPA, WMM, P2P,
//! HS20 and MBO, everything else kept raw.
//!
//! Mirrors `scripts/id/frame.py` `_vendor` and its helpers.

use super::capsdec::{extcaps, hecaps, heop, htcaps, vhtcaps};
use super::decode::{be_u16, clamp, le_u16, rates, rsn, wpa, wsc};
use super::types::{Dict, IeKey, Value};

const WPA_OUI_TYPE: [u8; 4] = [0x00, 0x50, 0xf2, 0x01];
const WMM_OUI_TYPE: [u8; 4] = [0x00, 0x50, 0xf2, 0x02];
const WPS_OUI_TYPE: [u8; 4] = [0x00, 0x50, 0xf2, 0x04];
const P2P_OUI_TYPE: [u8; 4] = [0x50, 0x6f, 0x9a, 0x09];
const HS20_OUI_TYPE: [u8; 4] = [0x50, 0x6f, 0x9a, 0x10];
const MBO_OUI_TYPE: [u8; 4] = [0x50, 0x6f, 0x9a, 0x16];

fn vendor_type_name(oui_type: &[u8; 4]) -> Option<&'static str> {
    match oui_type {
        b if *b == WPA_OUI_TYPE => Some("WPA"),
        b if *b == WMM_OUI_TYPE => Some("WMM"),
        b if *b == WPS_OUI_TYPE => Some("WPS"),
        b if *b == P2P_OUI_TYPE => Some("P2P"),
        b if *b == HS20_OUI_TYPE => Some("HS20"),
        b if *b == MBO_OUI_TYPE => Some("MBO"),
        _ => None,
    }
}

pub fn wmm(t: &[u8]) -> Option<Dict> {
    if t.first() != Some(&0x01) || t.len() != 20 {
        return None;
    }
    let mut edca = Vec::new();
    for k in 0..4 {
        let b0 = t[4 + 4 * k];
        let b1 = t[5 + 4 * k];
        let mut rec = Dict::new();
        rec.insert("aifsn", Value::Int((b0 & 0x0f) as u64));
        rec.insert("acm", Value::Bool(b0 & 0x10 != 0));
        rec.insert("aci", Value::Int(((b0 >> 5) & 0x07) as u64));
        rec.insert("ecwmin", Value::Int((b1 & 0x0f) as u64));
        rec.insert("ecwmax", Value::Int(((b1 >> 4) & 0x0f) as u64));
        rec.insert("txop", Value::Int(le_u16(clamp(t, 6 + 4 * k, 8 + 4 * k)) as u64));
        edca.push(Value::Dict(rec));
    }
    let mut out = Dict::new();
    out.insert("subtype", Value::Int(t[0] as u64));
    out.insert("version", Value::Int(t[1] as u64));
    out.insert("qos", Value::Bytes(clamp(t, 2, 3).to_vec()));
    out.insert("reserved", Value::Bytes(clamp(t, 3, 4).to_vec()));
    out.insert("edca", Value::List(edca));
    Some(out)
}

fn tlvs(t: &[u8], lensize: usize) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 1 + lensize <= t.len() {
        let ln = le_u16(clamp(t, i + 1, i + 1 + lensize)) as usize;
        let val = clamp(t, i + 1 + lensize, i + 1 + lensize + ln).to_vec();
        if val.len() != ln {
            break;
        }
        out.push((t[i], val));
        i += 1 + lensize + ln;
    }
    out
}

fn mac_str(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect::<Vec<_>>().join(":")
}

pub fn p2p_device_info(v: &[u8]) -> Dict {
    let mut out = Dict::new();
    if v.len() < 17 {
        return out;
    }
    out.insert("addr", Value::Str(mac_str(clamp(v, 0, 6))));
    out.insert("config_methods", Value::Int(be_u16(clamp(v, 6, 8)) as u64));
    let mut pdt = Dict::new();
    pdt.insert("category", Value::Int(be_u16(clamp(v, 8, 10)) as u64));
    pdt.insert("sub_category", Value::Int(be_u16(clamp(v, 14, 16)) as u64));
    out.insert("primary_dev_type", Value::Dict(pdt));
    let i = 17 + 8 * v[16] as usize;
    if v.len() >= i + 4 && be_u16(clamp(v, i, i + 2)) == 0x1011 {
        let nlen = be_u16(clamp(v, i + 2, i + 4)) as usize;
        let name = clamp(v, i + 4, i + 4 + nlen).to_vec();
        if name.len() == nlen {
            out.insert("name", Value::Bytes(name));
        }
    }
    out
}

pub fn p2p(t: &[u8]) -> Dict {
    let mut out = Dict::new();
    for (aid, val) in tlvs(t, 2) {
        if aid == 2 && val.len() >= 2 {
            let mut cap = Dict::new();
            cap.insert("device", Value::Int(val[0] as u64));
            cap.insert("group", Value::Int(val[1] as u64));
            out.insert("capability", Value::Dict(cap));
        } else if aid == 13 {
            let info = p2p_device_info(&val);
            if !info.is_empty() {
                out.insert("device_info", Value::Dict(info));
            }
        }
    }
    out
}

pub fn hs20(t: &[u8]) -> Dict {
    let mut out = Dict::new();
    if t.is_empty() {
        return out;
    }
    let cfg = t[0];
    out.insert("release", Value::Int(((cfg >> 4) & 0x0f) as u64));
    out.insert("dgaf_disabled", Value::Bool(cfg & 0x01 != 0));
    let mut i = 1usize;
    if cfg & 0x02 != 0 && t.len() >= i + 2 {
        out.insert("pps_mo_id", Value::Int(le_u16(clamp(t, i, i + 2)) as u64));
        i += 2;
    }
    if cfg & 0x04 != 0 && t.len() >= i + 2 {
        out.insert("anqp_domain_id", Value::Int(le_u16(clamp(t, i, i + 2)) as u64));
    }
    out
}

pub fn mbo(t: &[u8]) -> Dict {
    let mut out = Dict::new();
    for (aid, val) in tlvs(t, 1) {
        if aid == 1 && !val.is_empty() {
            out.insert("ap_cell_aware", Value::Bool(val[0] & 0x40 != 0));
        } else if aid == 3 && !val.is_empty() {
            out.insert("cell_data_capa", Value::Int(val[0] as u64));
        } else if aid == 4 && !val.is_empty() {
            out.insert("assoc_disallowed", Value::Int(val[0] as u64));
        } else if aid == 5 && !val.is_empty() {
            out.insert("cell_pref", Value::Int(val[0] as u64));
        }
    }
    out
}

pub fn vendor(v: &[u8]) -> Dict {
    let mut out = Dict::new();
    if v.len() < 4 {
        out.insert("data", Value::Bytes(v.to_vec()));
        return out;
    }
    let oui_hex: String = v[..3].iter().map(|b| format!("{:02X}", b)).collect();
    out.insert("oui", Value::Str(format!("{:02x}:{:02x}:{:02x}", v[0], v[1], v[2])));
    if let Some(name) = crate::oui_index().get(&oui_hex) {
        out.insert("name", Value::Str(name.to_string()));
    }
    out.insert("type", Value::Int(v[3] as u64));
    let oui_type = [v[0], v[1], v[2], v[3]];
    if let Some(tn) = vendor_type_name(&oui_type) {
        out.insert("type_name", Value::Str(tn.to_string()));
    }
    let tail = clamp(v, 4, usize::MAX);
    let wmm_d = if oui_type == WMM_OUI_TYPE { wmm(tail) } else { None };
    let p2p_d = if oui_type == P2P_OUI_TYPE { p2p(tail) } else { Dict::new() };
    let hs20_d = if oui_type == HS20_OUI_TYPE { hs20(tail) } else { Dict::new() };
    let mbo_d = if oui_type == MBO_OUI_TYPE { mbo(tail) } else { Dict::new() };
    if oui_type == WPS_OUI_TYPE {
        out.insert("wsc", Value::Dict(wsc(tail)));
    } else if oui_type == WPA_OUI_TYPE {
        out.insert("wpa", Value::Dict(wpa(tail)));
    } else if let Some(d) = wmm_d {
        out.insert("wmm", Value::Dict(d));
    } else if !p2p_d.is_empty() {
        out.insert("p2p", Value::Dict(p2p_d));
    } else if !hs20_d.is_empty() {
        out.insert("hs20", Value::Dict(hs20_d));
    } else if !mbo_d.is_empty() {
        out.insert("mbo", Value::Dict(mbo_d));
    } else if !tail.is_empty() {
        out.insert("data", Value::Bytes(tail.to_vec()));
    }
    out
}

pub fn decode_key(key: IeKey, value: &[u8]) -> Value {
    use super::vocab::ExtIE as ExtEnum;
    use super::vocab::IE as IeEnum;
    match key {
        IeKey::Ie(IeEnum::Ssid) => Value::Bytes(value.to_vec()),
        IeKey::Ie(IeEnum::SuppRates) | IeKey::Ie(IeEnum::ExtSuppRates) => Value::List(rates(value)),
        IeKey::Ie(IeEnum::Rsn) => Value::Dict(rsn(value)),
        IeKey::Ie(IeEnum::HtCaps) => Value::Dict(htcaps(value)),
        IeKey::Ie(IeEnum::VhtCaps) => Value::Dict(vhtcaps(value)),
        IeKey::Ie(IeEnum::ExtCaps) => Value::Dict(extcaps(value)),
        IeKey::Ie(IeEnum::Vendor) => Value::Dict(vendor(value)),
        IeKey::Ext(ExtEnum::HeCaps) => Value::Dict(hecaps(value)),
        IeKey::Ext(ExtEnum::HeOp) => Value::Dict(heop(value)),
    }
}

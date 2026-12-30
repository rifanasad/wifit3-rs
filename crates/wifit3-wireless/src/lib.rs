//! 802.11 channel helpers and cross-adapter RX deduplication.
//!
//! Mirrors `wifit3.wlan.channels` and the keying half of `wifit3.wlan.dedupe`.
//! The async packet pipeline and AP/client registries arrive in Phase 6; the pure
//! functions here are frozen with unit tests now.

pub mod radio;
pub mod station;

use std::collections::{HashMap, HashSet, VecDeque};

pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// 2.4 GHz channels 1-14.
pub const CHANNELS_2G: &[u8] = &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];

/// 5 GHz non-DFS channels (UNII-1 + UNII-3).
pub const CHANNELS_5G: &[u8] = &[36, 40, 44, 48, 149, 153, 157, 161, 165];

/// 5 GHz DFS channels (UNII-2 52-64, UNII-2e 100-144).
pub const CHANNELS_DFS: &[u8] =
    &[52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144];

/// The non-overlapping 2.4 GHz trio visited first by scan hopping.
pub const PRIORITY_2G: [u8; 3] = [1, 6, 11];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelBand {
    TwoGhz,
    FiveGhz,
}

/// Center frequency in MHz. `None` for a channel the band does not have.
///
/// Mirrors the rtw89 `ieee80211_channel_to_frequency` helper and the 2.4 GHz
/// formula in `chips/rtl8192cu/core.py`.
pub fn channel_to_frequency(channel: u8, band: ChannelBand) -> Option<u32> {
    if channel == 0 {
        return None;
    }
    match band {
        ChannelBand::TwoGhz => {
            if channel == 14 {
                Some(2484)
            } else if channel < 14 {
                Some(2407 + u32::from(channel) * 5)
            } else {
                None
            }
        }
        ChannelBand::FiveGhz => {
            let chan = u32::from(channel);
            if (182..=196).contains(&channel) {
                Some(4000 + chan * 5)
            } else {
                Some(5000 + chan * 5)
            }
        }
    }
}

/// Reorder a channel set into scan-priority order: 1/6/11 first, then the rest of
/// 2.4 GHz, then 5 GHz. Non-priority channels keep the caller's original order.
pub fn scan_hop_order(channels: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(channels.len());
    for priority in PRIORITY_2G {
        if channels.contains(&priority) {
            out.push(priority);
        }
    }
    for &channel in channels {
        if channel <= 14 && !PRIORITY_2G.contains(&channel) {
            out.push(channel);
        }
    }
    for &channel in channels {
        if channel > 14 {
            out.push(channel);
        }
    }
    out
}

fn split_bands(channels: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut sorted: Vec<u8> = channels.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    sorted.iter().partition(|&&c| c <= 14)
}

fn compress_runs(channels: &[u8], step: u8) -> String {
    let mut sorted: Vec<u8> = channels.to_vec();
    sorted.sort_unstable();
    if sorted.is_empty() {
        return String::new();
    }
    let mut runs: Vec<(u8, u8)> = Vec::new();
    let mut start = sorted[0];
    let mut prev = sorted[0];
    for &channel in &sorted[1..] {
        if channel == prev + step {
            prev = channel;
        } else {
            runs.push((start, prev));
            start = channel;
            prev = channel;
        }
    }
    runs.push((start, prev));
    let parts: Vec<String> = runs
        .iter()
        .map(|&(a, b)| if a != b { format!("{a}-{b}") } else { a.to_string() })
        .collect();
    parts.join(", ")
}

/// Bands present in a channel set: `2.4 GHz`, `5 GHz`, `2.4 GHz + 5 GHz`, or empty.
pub fn band_label(channels: &[u8]) -> String {
    let (ch_24, ch_5) = split_bands(channels);
    let mut parts = Vec::new();
    if !ch_24.is_empty() {
        parts.push("2.4 GHz");
    }
    if !ch_5.is_empty() {
        parts.push("5 GHz");
    }
    parts.join(" + ")
}

/// Per-band `(name, compressed_ranges)` for each band present, e.g.
/// `[("2.4 GHz", "1-13"), ("5 GHz", "36-48, 149-165")]`.
pub fn band_ranges(channels: &[u8]) -> Vec<(&'static str, String)> {
    let (ch_24, ch_5) = split_bands(channels);
    let mut out = Vec::new();
    if !ch_24.is_empty() {
        out.push(("2.4 GHz", compress_runs(&ch_24, 1)));
    }
    if !ch_5.is_empty() {
        out.push(("5 GHz", compress_runs(&ch_5, 4)));
    }
    out
}

/// Deduplication key for one on-air transmission of a whole 802.11 frame.
///
/// Frame-control + addr1/2/3 + seq_ctrl (bytes `[0:2] + [4:24]`), plus the QoS
/// Control byte for QoS data frames. Control frames (under 24 bytes) key on the
/// whole frame. Retransmissions differ in the Retry bit and fresh frames advance
/// seq_ctrl, so neither collapses.
pub fn dedupe_key(frame: &[u8]) -> Vec<u8> {
    if frame.len() < 24 {
        return frame.to_vec();
    }
    let mut key = Vec::with_capacity(23);
    key.extend_from_slice(&frame[0..2]);
    key.extend_from_slice(&frame[4..24]);
    if frame[0] & 0x8C == 0x88 {
        let qos_offset = if frame[1] & 0x03 == 0x03 { 30 } else { 24 };
        if let Some(byte) = frame.get(qos_offset) {
            key.push(*byte);
        }
    }
    key
}

/// Merge N per-card 802.11 RX streams into one deduplicated stream.
///
/// Port of `wifit3.wlan.dedupe.StreamMerger`: keys live only for `window`
/// seconds, so a much-later frame that reuses a sequence number is never
/// suppressed.
#[derive(Debug)]
pub struct StreamMerger {
    window: f64,
    seen: HashMap<Vec<u8>, (f64, HashSet<String>)>,
    expiry: VecDeque<(f64, Vec<u8>)>,
    pub novel: usize,
    pub dup: usize,
    pub both: usize,
    pub rx: HashMap<String, usize>,
    pub first: HashMap<String, usize>,
    pub only: HashMap<String, usize>,
}

fn bump(map: &mut HashMap<String, usize>, key: &str) {
    *map.entry(key.to_string()).or_insert(0) += 1;
}

impl StreamMerger {
    pub fn new(sources: &[&str], window: f64) -> Self {
        let mut merger = Self {
            window,
            seen: HashMap::new(),
            expiry: VecDeque::new(),
            novel: 0,
            dup: 0,
            both: 0,
            rx: HashMap::new(),
            first: HashMap::new(),
            only: HashMap::new(),
        };
        for source in sources {
            merger.add_source(source);
        }
        merger
    }

    /// Register a source so its tallies read zero from the start (idempotent).
    pub fn add_source(&mut self, src: &str) {
        let key = src.to_string();
        self.rx.entry(key.clone()).or_insert(0);
        self.first.entry(key.clone()).or_insert(0);
        self.only.entry(key).or_insert(0);
    }

    /// Drop a source (unplug): forget its counters and remove it from every
    /// in-window key.
    pub fn remove_source(&mut self, src: &str) {
        self.rx.remove(src);
        self.first.remove(src);
        self.only.remove(src);
        for (_, sources) in self.seen.values_mut() {
            sources.remove(src);
        }
    }

    pub fn submit(&mut self, src: &str, raw: &[u8], now: f64) -> bool {
        self.submit_detailed(src, raw, now).0
    }

    /// Submit a frame. Returns `(novel_globally, is_first_for_src)`.
    pub fn submit_detailed(&mut self, src: &str, raw: &[u8], now: f64) -> (bool, bool) {
        self.evict(now);
        bump(&mut self.rx, src);
        let key = dedupe_key(raw);
        if let Some((timestamp, sources)) = self.seen.get_mut(&key) {
            if now - *timestamp <= self.window {
                self.dup += 1;
                let first_for_src = sources.insert(src.to_string());
                if first_for_src && sources.len() == 2 {
                    self.both += 1;
                }
                return (false, first_for_src);
            }
        }
        let mut sources = HashSet::new();
        sources.insert(src.to_string());
        self.seen.insert(key.clone(), (now, sources));
        self.expiry.push_back((now, key));
        self.novel += 1;
        bump(&mut self.first, src);
        (true, true)
    }

    /// Retire expired keys in insertion order, tallying single-source frames.
    fn evict(&mut self, now: f64) {
        while let Some((timestamp, key)) = self.expiry.front().cloned() {
            if now - timestamp <= self.window {
                break;
            }
            self.expiry.pop_front();
            let matches = match self.seen.get(&key) {
                Some((seen_at, _)) => *seen_at == timestamp,
                None => false,
            };
            if !matches {
                continue;
            }
            if let Some((_, sources)) = self.seen.remove(&key) {
                if sources.len() == 1 {
                    if let Some(only_src) = sources.into_iter().next() {
                        bump(&mut self.only, &only_src);
                    }
                }
            }
        }
    }

    /// Evict everything so `only` is final for a summary.
    pub fn flush(&mut self) {
        for (_, sources) in self.seen.values() {
            if sources.len() == 1 {
                if let Some(only_src) = sources.iter().next() {
                    bump(&mut self.only, only_src);
                }
            }
        }
        self.seen.clear();
        self.expiry.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_tables_match_driver_base() {
        assert_eq!(CHANNELS_2G.len(), 14);
        assert_eq!(CHANNELS_2G[0], 1);
        assert_eq!(CHANNELS_2G[13], 14);
        assert_eq!(CHANNELS_5G, &[36, 40, 44, 48, 149, 153, 157, 161, 165]);
        assert_eq!(CHANNELS_DFS.len(), 16);
        assert_eq!(CHANNELS_DFS[0], 52);
        assert_eq!(CHANNELS_DFS[15], 144);
    }

    #[test]
    fn channel_to_frequency_matches_cfg80211() {
        assert_eq!(channel_to_frequency(1, ChannelBand::TwoGhz), Some(2412));
        assert_eq!(channel_to_frequency(6, ChannelBand::TwoGhz), Some(2437));
        assert_eq!(channel_to_frequency(11, ChannelBand::TwoGhz), Some(2462));
        assert_eq!(channel_to_frequency(13, ChannelBand::TwoGhz), Some(2472));
        assert_eq!(channel_to_frequency(14, ChannelBand::TwoGhz), Some(2484));
        assert_eq!(channel_to_frequency(15, ChannelBand::TwoGhz), None);
        assert_eq!(channel_to_frequency(0, ChannelBand::TwoGhz), None);
        assert_eq!(channel_to_frequency(36, ChannelBand::FiveGhz), Some(5180));
        assert_eq!(channel_to_frequency(165, ChannelBand::FiveGhz), Some(5825));
        assert_eq!(channel_to_frequency(192, ChannelBand::FiveGhz), Some(4960));
        assert_eq!(channel_to_frequency(0, ChannelBand::FiveGhz), None);
    }

    #[test]
    fn scan_hop_order_front_loads_the_priority_trio() {
        let channels = [36, 3, 11, 1, 6, 44, 13];
        assert_eq!(scan_hop_order(&channels), vec![1, 6, 11, 3, 13, 36, 44]);
        let without_trio = [40, 2, 100];
        assert_eq!(scan_hop_order(&without_trio), vec![2, 40, 100]);
        assert!(scan_hop_order(&[]).is_empty());
    }

    #[test]
    fn band_labels_and_ranges_match_baseline() {
        assert_eq!(band_label(&[]), "");
        assert_eq!(band_label(&[1, 6, 11]), "2.4 GHz");
        assert_eq!(band_label(&[36, 40]), "5 GHz");
        assert_eq!(band_label(&[1, 36, 149, 6, 6]), "2.4 GHz + 5 GHz");
        let mixed = band_ranges(&[1, 2, 3, 5, 6, 11, 12, 13, 36, 40, 44, 48, 149, 153, 165]);
        assert_eq!(mixed.len(), 2);
        assert_eq!(mixed[0], ("2.4 GHz", "1-3, 5-6, 11-13".to_string()));
        assert_eq!(mixed[1], ("5 GHz", "36-48, 149-153, 165".to_string()));
        let gap = band_ranges(&[36, 40, 48, 52]);
        assert_eq!(gap.len(), 1);
        assert_eq!(gap[0], ("5 GHz", "36-40, 48-52".to_string()));
        assert!(band_ranges(&[]).is_empty());
    }

    #[test]
    fn dedupe_key_covers_data_qos_and_control_frames() {
        assert_eq!(dedupe_key(&[1, 2, 3]), vec![1, 2, 3]);
        let mut data = vec![0u8; 24];
        data[0] = 0x08;
        data[4] = 0xaa;
        data[23] = 0xbb;
        let key = dedupe_key(&data);
        assert_eq!(key.len(), 22);
        assert_eq!(&key[0..2], &[0x08, 0x00]);
        assert_eq!(key[1], 0);
        assert_ne!(key[1], 4);
        assert_eq!(key[21], 0xbb);
        let mut retry = data.clone();
        retry[1] = 0x08;
        assert_eq!(dedupe_key(&retry)[0..2], [0x08, 0x08]);
        let mut qos = vec![0u8; 26];
        qos[0] = 0x88;
        qos[1] = 0x01;
        qos[24] = 0x05;
        let qos_key = dedupe_key(&qos);
        assert_eq!(qos_key.len(), 23);
        assert_eq!(qos_key[22], 0x05);
        assert_eq!(qos_key[1], 0x01);
        let mut qos4 = vec![0u8; 32];
        qos4[0] = 0x88;
        qos4[1] = 0x03;
        qos4[30] = 0x07;
        let qos4_key = dedupe_key(&qos4);
        assert_eq!(qos4_key.len(), 23);
        assert_eq!(qos4_key[22], 0x07);
        assert_eq!(qos4_key[1], 0x03);
    }

    fn frame(seq: u16) -> Vec<u8> {
        let mut out = vec![0u8; 24];
        out[0] = 0x08;
        out[22] = (seq & 0xff) as u8;
        out[23] = (seq >> 8) as u8;
        out
    }

    #[test]
    fn stream_merger_dedupes_cross_card_copies() {
        let mut merger = StreamMerger::new(&["cardA", "cardB"], 0.3);
        let f1 = frame(1);
        let f2 = frame(2);
        assert_eq!(merger.submit_detailed("cardA", &f1, 10.0), (true, true));
        assert_eq!(merger.submit_detailed("cardB", &f1, 10.1), (false, true));
        assert_eq!(merger.submit_detailed("cardA", &f1, 10.2), (false, false));
        assert_eq!(merger.submit_detailed("cardB", &f2, 10.25), (true, true));
        assert_eq!(merger.novel, 2);
        assert_eq!(merger.dup, 2);
        assert_eq!(merger.both, 1);
        assert_eq!(merger.rx["cardA"], 2);
        assert_eq!(merger.rx["cardB"], 2);
        assert_eq!(merger.first["cardA"], 1);
        assert_eq!(merger.first["cardB"], 1);
        assert_eq!(merger.only["cardA"], 0);
        assert_eq!(merger.only["cardB"], 0);
    }

    #[test]
    fn stream_merger_expires_keys_and_tallies_only() {
        let mut merger = StreamMerger::new(&["a", "b"], 0.3);
        let f1 = frame(1);
        let f2 = frame(2);
        let f3 = frame(3);
        assert!(merger.submit("a", &f1, 0.0));
        assert!(merger.submit("b", &f2, 0.1));
        assert!(!merger.submit("a", &f2, 0.2));
        assert!(!merger.submit("a", &f2, 0.25));
        assert!(merger.submit("a", &f1, 0.31));
        assert!(!merger.submit("a", &f1, 0.32));
        assert!(merger.submit("b", &f3, 0.4));
        assert_eq!(merger.only["a"], 1);
        assert_eq!(merger.only["b"], 0);
        merger.flush();
        assert_eq!(merger.only["a"], 2);
        assert_eq!(merger.only["b"], 1);
        merger.remove_source("b");
        assert!(!merger.rx.contains_key("b"));
        assert!(!merger.only.contains_key("b"));
        merger.add_source("c");
        merger.add_source("c");
        assert_eq!(merger.rx["c"], 0);
    }
}

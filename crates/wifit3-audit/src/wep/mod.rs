//! The WEP attack suite (`campaigns/wep/`): the fake-auth gate first, then
//! the IV-generating sub-attacks (ARP replay, ChopChop) and the
//! "Generate IVs" campaign orchestrator that owns them.
//!
//! Batched port (plan §41.9): the fake-auth gate lands here; `arp_replay`,
//! `chopchop` and the `WepCampaign` orchestrator follow in later batches.

pub mod fake_auth;

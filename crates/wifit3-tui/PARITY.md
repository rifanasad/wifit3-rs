# wifit3-tui screen & widget parity checklist

Evidence for plan §28.3 (Phase 11 parity gates) and §42.2 rows 11.3/11.4/11.6.
Each of the 18 registered `SCREENS` entries (`src/lib.rs`) is listed with its
Rust component, the baseline component(s) it mirrors, the parity status, any
typed differences, and the tests that prove it.

Status legend:

- **ported** — headless model mirrors baseline behaviour and is covered by tests.
- **partial** — core behaviour ported; some affordances or modals deferred.
- **blocked** — waiting on the render backend (11.2) or an owner decision.

Typed differences are deviations introduced deliberately by the port (plain-text
snapshots instead of Rich/ANSI markup, injected clocks/filesystem seams, UTC
civil time, deterministic generators). They are documented per screen and are
not parity regressions.

Test counts below are from `cargo test -p wifit3-tui --offline` (192 tests at
the time of writing). Component unit tests live next to each module; the four
top-level screens additionally have runtime integration tests under
`src/screens/tests/`.

## Summary

| # | Screen id | Rust component | Baseline | Status |
|---|-----------|----------------|----------|--------|
| 1 | splash | SplashScreen | SplashView | ported |
| 2 | scanner | ScannerScreen | ScannerView | ported |
| 3 | focus | FocusScreen | FocusViewV2, screen.py | ported |
| 4 | campaign-controls | CampaignControlPanel | campaign_controls.py | ported |
| 5 | clients | ClientList | clients_list.py | ported |
| 6 | packet-dashboard | PacketDashboard | packet_dashboard.py | ported |
| 7 | endpoint-cards | EndpointCards | card_endpoint.py, router_endpoint.py | ported |
| 8 | target-dialogs | TargetDialogs | decloak_modal.py, eviltwin_modal.py | ported |
| 9 | action-dialogs | ActionDialogs | tx_picker.py, verify_menu.py | ported |
| 10 | vault | VaultScreen | VaultDrawer | ported |
| 11 | table-components | TableComponents | table.py, rows.py, item.py, key_row.py | ported |
| 12 | capture-detail | CaptureDetailView | handshakes.py, hashlines.py, sae_commits.py | ported |
| 13 | job-monitor | JobMonitor | job_pane.py, global_tracker.py | ported |
| 14 | credential-modals | CredentialModals | add_credential.py, import_results.py, confirm.py | ported |
| 15 | settings-modals | SettingsModals | pref.py, nickname.py, path_picker.py | ported |
| 16 | device-dialogs | DeviceDialogs | bringup_progress.py, setup_error.py, replug.py, confirm_install.py, confirm_uninstall.py, new_device.py | ported |
| 17 | theme-widgets | ThemeWidgets | themes.py, colors.py, ansi_art.py, signal_bar.py, wiffy.py, toasts.py | ported |
| 18 | log-widgets | LogWidgets | clipboard.py, selectable_rich_log.py, capture_log.py, pmkid_log.py, eapol_aggregate.py | ported |

## 1. splash — SplashScreen

- **Baseline:** `SplashView` (device list, selection, setup actions).
- **Parity:** device rows with `Ready`/`NeedsSetup`/`Busy`/`Error` states, single
  and multi selection, busy guard, start→scanner transition gated on `Ready`,
  uninstall/replug state transitions.
- **Typed differences:** plain-text `DeviceRow::status()` instead of Rich badges.
- **Evidence:** `screens::tests::splash::splash_selection_multi_select_and_busy_guard`,
  `screens::tests::splash::splash_enter_starts_scanner_only_for_ready_device`.

## 2. scanner — ScannerScreen

- **Baseline:** `ScannerView` (live AP table, sort, filters, selection, Focus/Vault
  transitions, AP eviction).
- **Parity:** 9-column sort with the baseline's direction-baked comparator keys
  (`scanner_sort.rs`: blanks sink in both directions, the stronger signal wins
  ties, WPS version rank, raw-string ENCRYPT ordering, bssid final tie-break),
  the headless `APRow` row model + `APTable` diff engine (`scanner/rows.rs`,
  `scanner/diff.rs`: drop/arrive/change reporting with per-column cell
  invalidation from the COLUMNS field lists, established-order reindex, cursor
  clamp + fallback), sort direction, encryption/power/hide-silenced
  filters, channel filter, nickname text search, selection clamp, Focus entry on
  a selected AP, AP eviction with baseline timings (`STALE_DURATION_S=10`,
  `EVICT_DURATION_S=30`, focused BSSID protected), bounded nickname map, and the
  ENCRYPT-cell model (`encryption_format.rs`: summary facts, `psk_capture_supported`
  evidence rules, compact AKM tokens + IV counts, SAE commit/PWE labels, plain-text
  cells with a semantic `Actionability` signal replacing the Rich colour palette).
- **Typed differences:** eviction clock is injected (`refresh(now)` /
  `evict_expired(now, …)`) instead of a wall-clock timer; stale dimming is a
  predicate (`is_stale`) consumed by the render lane, not painted here; the
  ENCRYPT cell's colour palette is a semantic `Actionability` enum the render
  lane maps to theme roles, and the baseline's `muted` parameter is dropped;
  `APRow` fields the AccessPoint does not carry (clients count, capture
  badges, nickname/guessid, silenced, beacon_flash) arrive via `RowExtras`
  from the screen lane, and the table's row map is a `BTreeMap` so lookups
  are deterministic.
- **Evidence:** `screens::tests::scanner::*` (3), `screens::scanner::tests::*`
  (5: ap_age/is_stale, evict keep/drop, refresh protection, nickname cap),
  `screens::scanner_sort::tests::*` (10: 7 comparators + seeded order-axiom /
  sink / tie-break properties over random AP sets),
  `screens::scanner::rows::tests::*` (4), `screens::scanner::diff::tests::*`
  (9: + a 600-step seeded update-sequence oracle),
  `screens::encryption_format::tests::*` (11: + bucket/actionability matrix).

## 3. focus — FocusScreen

- **Baseline:** `FocusViewV2` + `screen.py` (target model, endpoint info, campaign
  eligibility, logs, back-to-Scanner).
- **Parity:** target/bssid/silence/channel state, campaign eligibility blocking
  with reasons — now including the baseline's ordered guard chain
  (`blocked_reason`: target → silenced → DFS-channel-silent >60s → other
  campaign active → no device on channel → ineligible) — the headless
  `focus_model` helpers (`is_wep`, `other_long_running_tx` with exclude
  semantics, `count_handshakes` complete/partial/per-message-number counts
  over the Rust handshake API, `deauth_blocked` = channel + TX-busy + PMF
  required/invalid), the windowed `beacon_rate` sampler (5s window, span ≥1.0
  gate, cumulative count), the status composers (`focus_status.rs`: fake-auth
  value with re-auth countdown, WEP footer with the 10k crack-threshold tag,
  EAP-method line with framing-type exclusion, SAE PWE/seen-commit line, PMF
  posture value, dashboard footer), the router identity detail rows
  (`focus_identity.rs`: summary + model/manuf/device/serial/type with
  evidence-source labels, WSC chipset and IEEE OUI rows) and
  `device_on_channel` over the `HostIface` pool, and the passive-capture headline state
  machine (`focus_headlines.rs`: enterprise/OWE → recovered WEP/PSK badges →
  silenced → WEP IVs → MediaTek SAE → WPA3-SAE → unsupported AKM →
  captured/partial/listening), campaign confirm→run→stop lifecycle, workspace
  wiring of router/card/clients/dashboard/picker, hidden-SSID and nickname
  ESSID rendering.
- **Typed differences:** dashboard samples are deterministic (no RNG); logs are a
  bounded plain-text band; every clock is injected (`FocusScreen::set_now`,
  `now` params — models never read the wall clock) and the `beacon_rate`
  sample deque is caller-owned; the baseline's campaign globals
  (`Campaign.active`, `Config.is_silenced/captures_dir`) and vault state
  arrive as injected views (`HeadlineInputs`, `ApStateView`), and the EAP
  method label is injected (the baseline's `method_name` lives in
  `wifit3-protocol`, which this crate does not depend on); identity rows are
  built over `wifit3-types` `ApIdentity` evidence (priority + silicon-ODM
  rules live there) and `device_on_channel` consumes the `HostIface` pool
  view instead of the runtime-side `WlanArray`; `blocked_reason` carries one
  extra Rust-side guard the baseline `campaign_blocked` lacks —
  `!campaign.visible(ap)` → "Not available for this target" (the Rust
  `Campaign` enum spans more campaign kinds than the baseline list, so a
  campaign can be structurally inapplicable to a target).
- **Evidence:** `screens::tests::focus::*` (2), `screens::focus_workspace::tests::*`
  (2), `screens::focus_view::tests::*` (9: guard order/boundaries + an
  exhaustive 32-combination first-match-wins matrix),
  `screens::focus_model::tests::*` (8), `screens::beacon_rate::tests::*` (3),
  `screens::focus_status::tests::*` (7), `screens::focus_headlines::tests::*`
  (8), `screens::focus_identity::tests::*` (6).

## 4. campaign-controls — CampaignControlPanel

- **Baseline:** `campaign_controls.py` (start/stop/maintain the active campaign).
- **Parity:** single-campaign ownership, constructor input-shape enforcement,
  global-active guard, `request_stop` keeps the handle until reaped, `stop`
  forgets immediately.
- **Evidence:** `screens::campaign_controls::tests::*` (5).

## 5. clients — ClientList

- **Baseline:** `clients_list.py` (associated-client rows, deauth toggle,
  fingerprint popup).
- **Parity:** snapshot reconcile (skip identical / remove missing / add new /
  update in place), `CLIENTS (n)` title, idempotent deauth toggle, fingerprint
  popup line clamp + cancel.
- **Typed differences:** rows are bounded by the live client set (sync removes
  stale rows); no artificial cap.
- **Evidence:** `screens::clients::tests::*` (3).

## 6. packet-dashboard — PacketDashboard

- **Baseline:** `packet_dashboard.py` (per-family packet counters, ring history).
- **Parity:** encryption-family rows, one/two-row render + footer padding, live
  sampling diffs vs snapshot and drops negatives, deterministic fake samples.
- **Typed differences:** history is a fixed 256-entry ring (`HISTORY`); fake
  samples are deterministic instead of random.
- **Evidence:** `screens::packet_dashboard::tests::*` (4), including the ring-cap
  assertion `history(...).len() == HISTORY`.

## 7. endpoint-cards — EndpointCards

- **Baseline:** `card_endpoint.py`, `router_endpoint.py` (card + router endpoint
  panels, signal bar).
- **Parity:** card change guards + art, router identity probe + ESSID markup,
  router power line + update flags, signal bar warming/dead/live/fraction states.
- **Evidence:** `screens::endpoint_cards::tests::*` (4).

## 8. target-dialogs — TargetDialogs

- **Baseline:** `decloak_modal.py`, `eviltwin_modal.py` (plus the Enterprise,
  Portal and WPS-PIN launch modals that share the host/channel/BSSID form).
- **Parity:** Decloak defaults/guesses/estimate, candidate drop + base edit,
  method/candidate errors, truncate rounding, wordlist IO errors; EvilTwin CSA
  decoy default, single-card cycles, BSSID collision errors, PMF blocking;
  Enterprise/Portal/WPS modal validation; shared host form (DFS filter, CSA
  preference, non-spoofable BSSID, punter defaults); decloak candidate/timing/
  wordlist helpers; the PBC window-ignore reasons (`wps_modal::pbc_ignore_reasons`:
  silenced → hidden → PSK-current → PBC-disabled, app.py:339-351).
- **Typed differences:** wordlist IO is behind the `WordlistIo` seam (default
  `RealFs`), filesystem checks injected for headless tests.
- **Evidence:** `screens::decloak_modal::tests::*` (5),
  `screens::eviltwin_modal::tests::*` (4), `screens::enterprise_modal::tests::*`
  (4), `screens::portal_modal::tests::*` (5), `screens::wps_modal::tests::*` (6),
  `screens::decloak::tests::*` (5), `screens::host_form::tests::*` (5).

## 9. action-dialogs — ActionDialogs

- **Baseline:** `tx_picker.py`, `verify_menu.py` (TX device picker, verify menu).
- **Parity:** picker row build with disabled/warn/current, sync/open/highlight/
  select/close, single-card + lock prevent open, name trim; verify menu date
  text (today/this-year/other/none), key text (WEP ASCII / empty PIN), offset
  clamp, prompt padding + right-aligned date.
- **Typed differences:** verify-menu dates use UTC civil time (baseline
  `time.localtime` is local; documented typed difference), `now` injected.
- **Evidence:** `screens::tx_picker::tests::*` (4), `screens::verify_menu::tests::*`
  (4).

## 10. vault — VaultScreen

- **Baseline:** `VaultDrawer` (capture grouping, tabs, text filter, selection).
- **Parity:** AP grouping, tab cycling + invalid tab ignored, text filter,
  selection, close→scanner, full workspace mount→input→state→unmount round-trip.
- **Evidence:** `screens::tests::vault::*` (2), including
  `vault_workspace_table_model_mount_input_state_unmount`.

## 11. table-components — TableComponents

- **Baseline:** `table.py`, `rows.py`, `item.py`, `key_row.py`.
- **Parity:** SSID-order grouping + title, tab/filter, nickname + stale badge,
  selection next/top/bottom, no-match filter state; row predicates (capture
  name, PSK/WEP/PIN, tab match, vault badges).
- **Evidence:** `screens::table_components::tests::*` (5),
  `screens::table_rows::tests::*` (4).

## 12. capture-detail — CaptureDetailView

- **Baseline:** `handshakes.py`, `hashlines.py`, `sae_commits.py`.
- **Parity:** load state, key rows, toggle/copy/delete; hashline grouping by
  pair + epoch bucket, key badge/text/summary/details, verdict column + tooltip,
  last-five tail, ljust padding.
- **Evidence:** `screens::capture_detail::tests::*` (1),
  `screens::detail_format::tests::*` (6).

## 13. job-monitor — JobMonitor

- **Baseline:** `job_pane.py`, `global_tracker.py`.
- **Parity:** job rows + press commands, status labels, action buttons, percent
  text + name truncation, detail text for success-with-key, global tracker
  follows jobs + vault open.
- **Evidence:** `screens::job_monitor::tests::*` (6).

## 14. credential-modals — CredentialModals

- **Baseline:** `add_credential.py`, `import_results.py`, `confirm.py`.
- **Parity:** add-credential locked SSID + submit/cancel, BSSID format validation,
  confirm modal markup strip + choices, import-results summary + ok, PSK/WEP/PIN
  rules.
- **Evidence:** `screens::credential_modals::tests::*` (7).

## 15. settings-modals — SettingsModals

- **Baseline:** `pref.py`, `nickname.py`, `path_picker.py`.
- **Parity:** preferences save persists, nickname save/cancel, auto-crack options
  + tool checks, sorted themes (wifit3 first); config default/missing-file/
  store+toml roundtrip; path picker browse/glob/checked/open/expand-user.
- **Typed differences:** glob is non-recursive (documented typed difference).
- **Evidence:** `screens::settings_modals::tests::*` (4),
  `screens::settings_config::tests::*` (4), `screens::path_picker::tests::*` (6).

## 16. device-dialogs — DeviceDialogs

- **Baseline:** `bringup_progress.py`, `setup_error.py`, `replug.py`,
  `confirm_install.py`, `confirm_uninstall.py`, `new_device.py`, plus the
  `bringup_prompter.py` orchestration.
- **Parity:** headless plain-data models for all six device setup dialogs —
  `BringupProgress` (title/status with 58-char truncation, clamped 0..1 bar),
  `SetupError` (title/message/action/details lines), `Replug` (unplug→replug
  state machine with Replugged/Skip/Timeout outcomes), `ConfirmInstall` (WinUSB
  confirm, ≤18-char short name, question text), `ConfirmUninstall` (per-OS body,
  sibling narrow/wide radii) and `NewDevice` (prompt + decline) — plus a
  `BringupFlow` aggregator mirroring `bringup_prompter.py`'s
  open/status/status_progress/error/close.
- **Typed differences:** rendering and the live presence waiter are deferred to
  the render lane (11.2); these models carry state and decisions, not visuals.
  The SplashScreen device lifecycle (`DeviceState`, replug/uninstall actions) is
  unchanged and still covered by the splash tests.
- **Evidence:** `screens::device_dialogs::tests::*` (10) and
  `screens::device_dialogs::progress::tests::*` (3); the registry tie is
  `parity_document_covers_every_registered_screen`.

## 17. theme-widgets — ThemeWidgets

- **Baseline:** `themes.py`, `colors.py`, `ansi_art.py`, `signal_bar.py`,
  `wiffy.py`, `toasts.py`.
- **Parity:** default app palette, plain colorless theme, RGB→ANSI16/256
  quantisation, colorless + 16-color terminal usability with status conveyed by
  text not color alone, theme switch + unknown-theme error; scan/encryption
  filters, single-char text matching, bounded toast queue (priority + expiry).
- **WiFFy playback (increment 10, 2027-01-03):** `widgets/wiffy.rs` ports
  `wiffy.py` + `ansi_art.py` presentation — `WiffyPlayer` cycles the four
  embedded `.ans` frames (idle / chat one / chat two / no chat) driven by
  runtime ticks; `render_plain` strips every CSI sequence so the
  block-element shape (U+2500..=U+259F) survives on colorless and 16-color
  terminals (ADR-0003). Wired as the `theme-widgets` body content; `TuiApp`
  advances the player on `Event::Tick`.
- **Typed differences:** the baseline's timing/state machine is unavailable
  at the pin, so playback is a deterministic four-frame cycle (one frame per
  tick); the truecolor shading is dropped in favour of the plain shape — the
  semantic `Role` palette stays the color source for chrome.
- **Evidence:** `theme::tests::*` (9), `widgets::tests::*` (5),
  `widgets::wiffy::tests::*` (6), `app::content::tests::*` (tick advance +
  theme-widgets frame render).

## 18. log-widgets — LogWidgets

- **Baseline:** `clipboard.py`, `selectable_rich_log.py`, `capture_log.py`,
  `pmkid_log.py`, `eapol_aggregate.py`.
- **Parity (present):** the bounded focus log band (500-line cap, seed/write/
  clear), the detail/log formatting helpers (civil date, dated hashline, key
  id, password status, SAE method label), and the deferred EAPOL aggregation
  model (`eapol_aggregate.rs`: per-client burst buffering, most-complete
  representative merge, first-crackable-pair flush, captured-client suppression
  with `×N` re-announce, settle-time partial flush, tree/re-announce rendering
  in plain text with the treelog glyphs) plus the `capture_log.py` display
  helpers (`_tick`, `short_sta`, `_eapol_fields`, saved-PSK note/badge) as
  pure clock-injected models, and the PMKID harvest tree (`pmkid_log.rs`:
  header/auth/assoc/M1 fragment builders, success/failure verdicts and the
  atomic-dump renderers, `PmkidFail` mirroring the audit enum 1:1) as a pure
  UI-free model.
- **Gap closed (increment 8, 2027-01-02):** the selectable log widget
  (`screens/selectable_log.rs`: anchor/head selection with normalized range,
  clamped head movement, `selected_text()` clipboard payload, `▸`/plain
  render markers) and the clipboard integration (`clipboard.rs`: `Clipboard`
  seam + headless `MemoryClipboard`; `wifit3-platform::clipboard`
  `termux-clipboard-set` stdin bridge; root adapter wired by
  `run_default_tui(clipboard)`). Keys bind on the focus screen
  (`v` select-start, `j`/`k` head, `y` copy) and are handled at the app level
  (`app/log_actions.rs`) before screen dispatch, with toast feedback.
- **Typed differences:** selection markers are plain text instead of Rich
  reverse-video (colorless per ADR-0003); writing a line clears the selection
  (the bounded band shifts row indices); the clipboard target is an injected
  seam rather than the baseline's direct library call. `LogWidgets` remains
  the registry component umbrella; the selectable surface is `TuiApp`'s
  `SelectableLog` (routed as `log-widgets` in the content mapping).
- **Live wiring (increment 9):** the focus body renders the seeded log
  (`log (v/k/j select · y copy):` header + marker rows) and the latest toast,
  and campaign requests + screen errors mirror into the log surface — the
  `v`/`k`/`j`/`y` keys have a visible effect and copy feedback shows on a
  real terminal. Typed scope: campaign actions and errors are the mirrored
  signals (the ones available without hardware).
- **Evidence:** `screens::log_band::tests::*` (2),
  `screens::vault_models::tests::*` (5),
  `screens::eapol_aggregate::tests::*` (16: + a 1500-step seeded frame-stream
  flush-policy oracle), `screens::pmkid_log::tests::*` (5),
  `screens::selectable_log::tests::*` (8), `clipboard::tests::*` (3),
  `app::log_actions::tests::*` (6, incl. a runtime-path interception test),
  `app::content::tests::log_widgets_content_renders_selection_markers`,
  `wifit3_platform::clipboard::tests::*` (3), root `clipboard::tests` (1).

## Binding coverage (plan §28.3)

Every screen-scoped keybinding is covered by `src/screens/tests/bindings.rs`:
each action is non-empty, namespaced under its screen id, key-unique, and
resolves through the keymap back to its action (splash/scanner/focus/vault).
The transient focus confirm/cancel modal bindings are exercised functionally by
the runtime modal tests. Handler-side coverage per binding is this document plus
the per-screen tests above.

## Deferred to the render backend (11.2)

Status after increments 1–8 (2027-01-02):

- ~~Resize/reflow sizes~~ — done: the backend re-queries size per frame;
  the reflow fixture verifies 6→10 rows mid-test with stable chrome.
- ~~Terminal-restore failure injection~~ — done: `TerminalGuard` rollback +
  restore-on-panic tests and the session runtime-failure restore test.
- ~~ANSI/screenshot fixture rendering~~ — done: the ANSI fixture carries
  chrome + modal box + content in one stream.
- ~~Clipboard and selectable Rich-log widget~~ — done (increment 8, §18).
- ~~Visual rendering of the six device setup modals~~ — done: the modal
  overlay renders any registered modal id; the device-dialog models are
  ported (PARITY #16).
- ~~The WiFFy assistant animation~~ — done (increment 10, §17): the four
  embedded `.ans` frames play back as a tick-driven cycle with a colorless
  plain-text render. **The 11.2 deferred list is fully closed.**
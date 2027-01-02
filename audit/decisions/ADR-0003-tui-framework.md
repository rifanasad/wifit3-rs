# ADR-0003 — TUI framework and app runtime

- Status: **Accepted** (2026-12-31, Phase 9 merged; implementation starts Phase 11)
- Date: 2026-12-26 (accepted 2026-12-31)
- Related: plan §§10, 28

## Acceptance record (2026-12-31)

Accepted to unblock Phase 11. Rationale: the baseline TUI is a Textual app/screen stack
(reactive attributes, message bus, timers, workers, focus, modals, CSS, themes); a
print-statement translation cannot reproduce the 18 screen groups (plan §10.1/§28.1).
ratatui (widgets/layout) + crossterm (terminal I/O, events, state restore) is the
maintained Rust pairing that maps onto those needs, with a thin in-repo runtime layer
re-creating the Textual-specific behaviour explicitly and per-screen parity tests. The
terminal-state guard (raw mode / alt screen / cursor restored on exit, error and panic)
relies on the `panic = "unwind"` kept by ADR-0005. `ratatui`/`crossterm` enter the
workspace dependency set in Phase 11 with a locked version and licence review; until
then Phase 1's headless screen registry (`wifit3-tui`: `SCREENS`, `UI_ASSETS`,
`mount_all_headless`) remains the only TUI surface and carries no rendering dependency.

## Context

The baseline TUI is built on Textual (Python). Textual provides an app/screen stack,
reactive attributes, a message bus, timers, workers, focus, key bindings, modal
screens, CSS layout and themes. Reproducing the 18 screen groups from plan §28.2 is
not a print-statement translation; the Rust side needs an app framework first.

## Decision

- Use **ratatui** for widgets/layout and **crossterm** for terminal I/O, event reading
  and terminal state restore, starting in Phase 11.
- Build a thin in-repo runtime layer on top (plan §28.1): `AppRuntime`, `ScreenRouter`,
  store + typed actions + derived view state, bounded typed event channel, a modal
  stack, focus/keybinding map, theme registry and a headless test backend.
- Terminal state (raw mode, alternate screen, cursor) is restored by a guard that runs
  on normal exit, error and panic (`panic = "unwind"` is kept for this reason, ADR-0005).
- Screens are migrated in the order of plan §10.3. No screen is claimed implemented
  until it renders and responds against the headless test backend and the real terminal.

## Phase 1 implementation

- `crates/wifit3-tui` contains `SCREENS` (18 entries: id, Rust component, baseline
  components, title, target phase), the 46 embedded ANSI/art assets (`UI_ASSETS`,
  170,030 bytes) and `mount_all_headless()`, which validates the registry without a
  terminal or hardware. No rendering, input handling or ratatui dependency exists yet.

## Consequences

- `ratatui`/`crossterm` are not Phase 1 dependencies; they enter in Phase 11 with a
  locked version and licence review.
- Textual-specific behaviour (CSS, reactive watchers, message bubbling) is re-created
  explicitly in the runtime layer, with parity tests per screen.

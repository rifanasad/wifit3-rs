# ADR-0003 — TUI framework and app runtime

- Status: **Proposed** (implement in Phase 11; Phase 1 ships a headless screen registry)
- Date: 2026-12-26
- Related: plan §§10, 28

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

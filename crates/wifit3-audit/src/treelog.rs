//! Tree-connector prefixes for the attack / scanner event logs
//! (`campaigns/treelog.py`).
//!
//! Shared anywhere a bounded phase renders a small tree: a HEADER line, then
//! `├─` steps, then a terminal `└─` leaf. Every group ends with a terminal line
//! the control flow reaches, so the `└` is always correct without buffering or
//! look-ahead, which matters since the log widget is append-only. These return
//! the same markup the baseline emits (the TUI layer, Phase 11, renders it);
//! the glyph carries status (green ✓ / red ╳). The on_* badges use hex colors:
//! every theme shows the same.

/// A group header ( ● ): root line above the ├─/└─ children (the leading space
/// aligns the bullet).
pub fn header(msg: &str, color: &str) -> String {
    format!(" [{color}]●[/{color}] {msg}")
}

/// A non-terminal step under the current header (├─►).
pub fn branch(msg: &str) -> String {
    format!(" [dim]├─►[/dim] {msg}")
}

/// A non-terminal step that succeeded (├─✓); the group continues below it.
pub fn branch_ok(msg: &str) -> String {
    format!(" [dim]├─[/dim][green]✓[/green] {msg}")
}

/// The terminal success line that closes the current group (└─✓).
pub fn leaf_ok(msg: &str) -> String {
    format!(" [dim]└─[/dim][green]✓[/green] {msg}")
}

/// The terminal failure / give-up line that closes the group (└─╳).
pub fn leaf_fail(msg: &str) -> String {
    format!(" [dim]└─[/dim][red]╳[/red] {msg}")
}

/// A terminal warning line closing the group (└─⚠) for inconclusive outcomes:
/// neither success nor clean failure (e.g. SAE probe rate-limited / PMF /
/// off-channel).
pub fn leaf_warn(msg: &str) -> String {
    format!(" [dim]└─[/dim][yellow]⚠ [/yellow] {msg}")
}

/// A neutral informational terminal line closing the group (└─►), e.g.
/// copy/save hints under a recovered key.
pub fn leaf(msg: &str) -> String {
    format!(" [dim]└─►[/dim] {msg}")
}

pub fn on_green(msg: &str) -> String {
    format!("[black bold on #00ff00] {msg} [/black bold on #00ff00]")
}

pub fn on_cyan(msg: &str) -> String {
    format!("[black bold on #00ffff] {msg} [/black bold on #00ffff]")
}

pub fn on_orange(msg: &str) -> String {
    format!("[black bold on #ffaf00] {msg} [/black bold on #ffaf00]")
}

pub fn on_yellow(msg: &str) -> String {
    format!("[black bold on #ffff00] {msg} [/black bold on #ffff00]")
}

pub fn on_red(msg: &str) -> String {
    format!("[bold #ffffff on #d70000] {msg} [/bold #ffffff on #d70000]")
}

/// `rich.markup.escape`: square brackets in interpolated text are escaped so
/// they render literally instead of starting markup.
pub fn escape(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len());
    for character in msg.chars() {
        if character == '[' || character == ']' {
            out.push('\\');
        }
        out.push(character);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connectors_and_badges_match_the_baseline_markup() {
        assert_eq!(branch("step"), " [dim]├─►[/dim] step");
        assert_eq!(branch_ok("done"), " [dim]├─[/dim][green]✓[/green] done");
        assert_eq!(leaf_ok("yes"), " [dim]└─[/dim][green]✓[/green] yes");
        assert_eq!(leaf_fail("no"), " [dim]└─[/dim][red]╳[/red] no");
        assert_eq!(leaf_warn("hmm"), " [dim]└─[/dim][yellow]⚠ [/yellow] hmm");
        assert_eq!(leaf("hint"), " [dim]└─►[/dim] hint");
        assert_eq!(header("group", "green"), " [green]●[/green] group");
        assert_eq!(
            on_red("Deauth failed"),
            "[bold #ffffff on #d70000] Deauth failed [/bold #ffffff on #d70000]"
        );
    }

    #[test]
    fn escape_neutralizes_square_brackets() {
        assert_eq!(escape("a[b]c"), "a\\[b\\]c");
        assert_eq!(escape("aa:bb:cc:dd:ee:ff"), "aa:bb:cc:dd:ee:ff");
    }
}

//! `wifit3` single-binary entry point.
//!
//! Implements the product CLI contract from plan section 27: version, help, logging
//! flags, the headless `--smoke` self-test (including the same-binary Termux FD
//! handshake) and the Termux-only `--list-usb` helper. Phase 2 adds the hidden
//! `--termux-usb-callback` mode used by `termux-usb -E`. The TUI and driver bring-up
//! arrive in later phases, so launching without a flag exits with a clear message.

use std::collections::HashSet;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;
use sha2::{Digest, Sha256};
use tracing_subscriber::EnvFilter;

use wifit3_types::EmbeddedAsset;

mod clipboard;

const EXIT_USAGE: u8 = 2;
const EXIT_FAILURE: u8 = 1;

const EXAMPLES: &str = "\
Examples:
  wifit3 --version       Print the version and exit
  wifit3 --smoke         Run the headless packaging self-test and exit
  wifit3 --list-usb      List USB device paths exposed by Termux:API (Termux only)
  wifit3 --debug --smoke Run the self-test with debug logs on stderr

Phase 2 note: the Termux USB FD bridge and pure-Rust usbfs context are implemented;
the TUI and driver bring-up are not yet implemented.
";

#[derive(Parser, Debug)]
#[command(
    name = "wifit3",
    version,
    about = "Native single-binary USB wireless auditor (Rust port of wifit3-termux)",
    long_about = None,
    after_help = EXAMPLES,
    disable_help_subcommand = true
)]
struct Cli {
    /// Suppress application logs (fatal user-facing errors still print)
    #[arg(long, conflicts_with_all = ["debug", "trace"])]
    quiet: bool,

    /// Verbose diagnostic logs on stderr
    #[arg(long, conflicts_with_all = ["quiet", "trace"])]
    debug: bool,

    /// Highly verbose trace logs on stderr
    #[arg(long, conflicts_with_all = ["quiet", "debug"])]
    trace: bool,

    /// Run the headless packaging self-test, then exit
    #[arg(long)]
    smoke: bool,

    /// List USB device paths exposed by Termux:API, then exit (Termux only)
    #[arg(long = "list-usb", conflicts_with = "smoke")]
    list_usb: bool,

    /// Launch the interactive terminal UI (ratatui session over the app shell)
    #[arg(long, conflicts_with_all = ["smoke", "list_usb"])]
    tui: bool,

    /// Internal callback mode: forward TERMUX_USB_FD to this Unix socket
    #[arg(long = "termux-usb-callback", hide = true, value_name = "SOCKET")]
    termux_usb_callback: Option<PathBuf>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    init_logging(&cli);
    tracing::debug!(target: "wifit3", "argument parsing complete");

    if let Some(socket) = cli.termux_usb_callback.as_deref() {
        return run_termux_usb_callback(socket);
    }

    if cli.smoke {
        return match run_smoke() {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("wifit3: smoke self-test failed: {err}");
                ExitCode::from(EXIT_FAILURE)
            }
        };
    }

    if cli.list_usb {
        return run_list_usb();
    }

    if cli.tui {
        return match wifit3_tui::run_default_tui(clipboard::tui_clipboard()) {
            Ok(report) => {
                tracing::info!(target: "wifit3", steps = report.run.steps, "tui session finished");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("wifit3: tui session failed: {err}");
                ExitCode::from(EXIT_FAILURE)
            }
        };
    }

    eprintln!("wifit3: nothing to do — pass --tui, --smoke, --list-usb or --help");
    eprintln!("hint: the TUI needs a real terminal; --smoke runs headless");
    ExitCode::from(EXIT_USAGE)
}

fn init_logging(cli: &Cli) {
    if cli.quiet {
        return;
    }
    let level = if cli.trace {
        "trace"
    } else if cli.debug {
        "debug"
    } else {
        "info"
    };
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));
    let ansi = std::io::stderr().is_terminal();
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .with_level(true)
        .with_writer(std::io::stderr)
        .with_ansi(ansi)
        .init();
    tracing::debug!(target: "wifit3", level, "logging initialised");
}

fn run_termux_usb_callback(socket: &Path) -> ExitCode {
    match wifit3_platform::send_fd(socket) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("wifit3: {err}");
            ExitCode::from(EXIT_FAILURE)
        }
    }
}

fn run_list_usb() -> ExitCode {
    if !wifit3_platform::is_termux() {
        eprintln!("wifit3: --list-usb is only available in Termux on Android");
        eprintln!("hint: Termux:API USB enumeration is available on Android only");
        return ExitCode::from(EXIT_FAILURE);
    }
    match wifit3_platform::termux_usb_list() {
        Ok(paths) if paths.is_empty() => {
            eprintln!("wifit3: termux-usb -l returned no USB device paths");
            eprintln!("hint: install the Termux:API app and the termux-api package, then retry");
            ExitCode::from(EXIT_FAILURE)
        }
        Ok(paths) => {
            for path in paths {
                println!("{path}");
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("wifit3: {err}");
            eprintln!("hint: install the Termux:API app and the termux-api package, then retry");
            ExitCode::from(EXIT_FAILURE)
        }
    }
}

struct AssetTally {
    count: usize,
    bytes: usize,
    ids: HashSet<&'static str>,
}

impl AssetTally {
    fn new() -> Self {
        Self { count: 0, bytes: 0, ids: HashSet::new() }
    }

    fn verify(&mut self, asset: &EmbeddedAsset) -> Result<(), String> {
        if !self.ids.insert(asset.id) {
            return Err(format!("duplicate embedded asset id: {}", asset.id));
        }
        if asset.bytes.len() != asset.size {
            return Err(format!(
                "asset {}: embedded length {} != declared size {}",
                asset.id,
                asset.bytes.len(),
                asset.size
            ));
        }
        let digest = Sha256::digest(asset.bytes);
        let actual = hex_lower(&digest);
        if actual != asset.sha256 {
            return Err(format!(
                "asset {}: SHA-256 mismatch (embedded {actual}, manifest {})",
                asset.id, asset.sha256
            ));
        }
        self.count += 1;
        self.bytes += asset.size;
        Ok(())
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn run_smoke() -> Result<(), String> {
    let version = env!("CARGO_PKG_VERSION");
    let target = option_env!("WIFIT3_BUILD_TARGET")
        .map(str::to_string)
        .unwrap_or_else(wifit3_devtools::target_summary);
    let profile = if cfg!(debug_assertions) { "debug" } else { "release" };
    println!("wifit3 smoke self-test");
    println!("version: {}", wifit3_devtools::version_banner("wifit3", version));
    println!("target: {target}");
    println!("profile: {profile}");

    let mut tally = AssetTally::new();
    for asset in wifit3_firmware::ASSETS {
        tally.verify(asset)?;
    }
    tally.verify(&wifit3_fingerprint::OUI_ASSET)?;
    tally.verify(&wifit3_crypto::WPS_PINDB_ASSET)?;
    tally.verify(&wifit3_crypto::DEFAULT_PASSWORDS_ASSET)?;
    for asset in wifit3_tui::UI_ASSETS {
        tally.verify(asset)?;
    }
    for asset in wifit3_platform::WINDOWS_HELPERS {
        tally.verify(asset)?;
    }
    let expected_assets = if cfg!(target_os = "windows") { 88 } else { 86 };
    if tally.count != expected_assets {
        return Err(format!(
            "verified {} embedded assets, expected {expected_assets}",
            tally.count
        ));
    }
    println!(
        "[ok] embedded assets: {} verified (SHA-256 + length), {} bytes",
        tally.count, tally.bytes
    );

    wifit3_firmware::self_check()?;
    let firmware = wifit3_firmware::manifest_summary();
    println!(
        "[ok] firmware: {} firmware + {} chip-data + {} licence texts = {} embedded, {} bytes",
        firmware.firmware,
        firmware.chip_data,
        firmware.licenses,
        firmware.embedded,
        firmware.total_bytes
    );

    wifit3_drivers::self_check()?;
    println!(
        "[ok] registry: {} drivers, {} shared bases, {} ID rows ({} unique, {} duplicate claims), \
         {} zero-CD, {} family resolvers, {} setup keys",
        wifit3_drivers::DRIVER_COUNT,
        wifit3_drivers::SHARED_BASE_COUNT,
        wifit3_drivers::TOTAL_ID_ROWS,
        wifit3_drivers::UNIQUE_CLAIM_COUNT,
        wifit3_drivers::DUPLICATE_CLAIM_COUNT,
        wifit3_drivers::ZEROCD_COUNT,
        wifit3_drivers::FAMILY_RESOLVER_COUNT,
        wifit3_drivers::SETUP_KEY_COUNT
    );
    println!("[ok] drivers: Phase 1 static registry only; no driver bring-up code is claimed");

    wifit3_fingerprint::self_check()?;
    println!(
        "[ok] fingerprint: OUI dataset loaded with {} entries",
        wifit3_fingerprint::OUI_ENTRY_COUNT
    );

    wifit3_crypto::self_check()?;
    println!(
        "[ok] crypto data: WPS PIN DB {} model / {} OUI algos / {} OUI pins; {} default passwords",
        wifit3_crypto::MODEL_PIN_COUNT,
        wifit3_crypto::OUI_ALGO_COUNT,
        wifit3_crypto::OUI_PIN_COUNT,
        wifit3_crypto::DEFAULT_PASSWORD_LINE_COUNT
    );

    wifit3_protocol::self_check()?;
    println!("[ok] protocol: linktype, AVS and radiotap constant tables verified");

    wifit3_tui::self_check()?;
    let mounts = wifit3_tui::mount_all_headless()?;
    if mounts.len() != wifit3_tui::SCREEN_COUNT || mounts.len() != 18 {
        return Err(format!("mounted {} TUI screens, expected 18", mounts.len()));
    }
    println!(
        "[ok] tui: {} screens mounted headlessly; {} UI assets embedded",
        mounts.len(),
        wifit3_tui::UI_ASSET_COUNT
    );

    wifit3_platform::self_check()?;
    let platform = if wifit3_platform::is_termux() { "termux" } else { "non-termux" };
    println!("[ok] platform: host detection active ({platform})");

    let probe = wifit3_usb::probe_backend();
    if probe.name.is_empty() || probe.detail.is_empty() {
        return Err("USB backend probe returned empty metadata".to_string());
    }
    println!(
        "[ok] usb backend probe: name={} available={} ({})",
        probe.name, probe.available, probe.detail
    );

    // The same-binary descriptor handoff is the Linux/Android usbfs bridge;
    // macOS and Windows compile the typed gap seam instead (plan §13.2 matrix).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        wifit3_platform::bridge_self_test()?;
        println!("[ok] termux usb bridge: same-binary callback descriptor handoff verified");
    }

    tracing::info!(target: "wifit3", assets = tally.count, "smoke self-test checks passed");
    println!("smoke: PASS");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn tui_flag_parses_and_conflicts() {
        let cli = Cli::try_parse_from(["wifit3", "--tui"]).expect("--tui parses");
        assert!(cli.tui);
        assert!(Cli::try_parse_from(["wifit3", "--tui", "--smoke"]).is_err());
        assert!(Cli::try_parse_from(["wifit3", "--tui", "--list-usb"]).is_err());
    }
}

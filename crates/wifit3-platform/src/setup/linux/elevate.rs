//! Privileged execution: the pkexec/sudo boundary behind an injectable seam.
//!
//! Mirrors the baseline escalation ladder: passwordless `sudo -n` first, then
//! graphical pkexec, then terminal sudo/pkexec; a terminal prompt hands the
//! terminal to the user through the injected `RunWithTerminal`.

use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Duration;

pub type RunTerm<'a> = dyn FnMut(Box<dyn FnOnce() -> i32 + 'a>) -> Option<i32> + 'a;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Escalation {
    pub argv: Vec<String>,
    pub needs_terminal: bool,
}

fn sudo_without_password_free(sudo: &str) -> bool {
    let Ok(output) = crate::run_with_timeout(sudo, &["-n", "true"], Duration::from_secs(5)) else {
        return false;
    };
    output.status_code == Some(0)
}

pub fn choose_escalation_free() -> Option<Escalation> {
    let sudo = crate::setup::linux::discover::find_in_path("sudo")
        .map(|p| p.to_string_lossy().to_string());
    let pkexec = crate::setup::linux::discover::find_in_path("pkexec")
        .map(|p| p.to_string_lossy().to_string());
    if let Some(sudo) = &sudo {
        if sudo_without_password_free(sudo) {
            return Some(Escalation {
                argv: vec![sudo.clone(), "-n".to_string()],
                needs_terminal: false,
            });
        }
    }
    let graphical = std::env::var("DISPLAY").is_ok() || std::env::var("WAYLAND_DISPLAY").is_ok();
    if graphical {
        if let Some(pkexec) = &pkexec {
            return Some(Escalation { argv: vec![pkexec.clone()], needs_terminal: false });
        }
    }
    if let Some(sudo) = &sudo {
        return Some(Escalation { argv: vec![sudo.clone()], needs_terminal: true });
    }
    if let Some(pkexec) = &pkexec {
        return Some(Escalation { argv: vec![pkexec.clone()], needs_terminal: true });
    }
    None
}

/// The shell that runs the composed command under the elevator.
fn shell_path() -> String {
    crate::setup::linux::discover::find_in_path("sh")
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| "/bin/sh".to_string())
}

pub fn run_privileged_free(shell_cmd: &str, escalation: &Escalation) -> i32 {
    let sh = shell_path();
    let mut argv = escalation.argv.clone();
    argv.push(sh);
    argv.push("-c".to_string());
    argv.push(shell_cmd.to_string());
    let program = argv[0].clone();
    let args: Vec<String> = argv[1..].to_vec();
    let stderr = if escalation.needs_terminal {
        std::process::Stdio::inherit()
    } else {
        std::process::Stdio::piped()
    };
    let child = match std::process::Command::new(&program).args(&args).stderr(stderr).spawn() {
        Ok(child) => child,
        Err(_) => return 127,
    };
    let output = match child.wait_with_output() {
        Ok(output) => output,
        Err(_) => return 127,
    };
    if output.status.code() == Some(0) { 0 } else { output.status.code().unwrap_or(1) }
}

/// Elevate with a terminal password prompt when the elevator needs one.
pub fn elevate<'a>(
    shell_cmd: &str,
    escalation: &Escalation,
    action: &str,
    seam: &'a dyn ExecSeam,
    run_with_terminal: &mut RunTerm<'a>,
) -> Option<i32> {
    if !escalation.needs_terminal {
        return Some(seam.run_privileged(shell_cmd, escalation));
    }
    let elevator = Path::new(&escalation.argv[0])
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let shell_cmd = shell_cmd.to_string();
    let escalation = escalation.clone();
    let action = action.to_string();
    let prompt = Box::new(move || {
        println!("wifit3: {action}. {elevator} is asking for your password (Ctrl-C cancels).");
        let _ = std::io::Write::flush(&mut std::io::stdout());
        seam.run_privileged(&shell_cmd, &escalation)
    });
    run_with_terminal(prompt)
}

pub fn run_as_root_free(shell_cmd: &str) -> i32 {
    let sh = shell_path();
    match std::process::Command::new(&sh).arg("-c").arg(shell_cmd).status() {
        Ok(status) => status.code().unwrap_or(1),
        Err(_) => 127,
    }
}

/// Manual-install hint when no elevator exists at all.
pub fn manual_hint(key: &str) -> String {
    format!(
        "No pkexec/sudo found. Either run `sudo wifit3`, or install manually: copy the rule to \
         {} + the blacklist to {}, then `sudo udevadm control --reload-rules` and replug.",
        crate::setup::linux::rules::rule_path(key),
        crate::setup::linux::rules::blacklist_path(key)
    )
}

/// Stage `text` in a unique temp file (a fixed temp name trips
/// fs.protected_regular under sudo).
pub fn stage(name: &str, text: Option<&str>) -> Option<String> {
    let text = text?;
    static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let sequence = SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut path = std::env::temp_dir();
    path.push(format!("wifit3-{}-{sequence}-{nanos}-{name}", std::process::id()));
    let mut file =
        match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path) {
            Ok(file) => file,
            Err(_) => return None,
        };
    use std::io::Write;
    if file.write_all(text.as_bytes()).is_err() {
        return None;
    }
    Some(path.to_string_lossy().to_string())
}

/// Injectable privileged-execution seam; tests dry-run with a fake.
pub trait ExecSeam: Send {
    fn run_privileged(&self, shell_cmd: &str, escalation: &Escalation) -> i32 {
        run_privileged_free(shell_cmd, escalation)
    }
    fn run_as_root(&self, shell_cmd: &str) -> i32 {
        run_as_root_free(shell_cmd)
    }
    fn choose(&self) -> Option<Escalation> {
        choose_escalation_free()
    }
    fn sudo_passwordless(&self, sudo: &str) -> bool {
        sudo_without_password_free(sudo)
    }
}

/// Production seam: real pkexec/sudo escalation.
pub struct RealExec;

impl ExecSeam for RealExec {}

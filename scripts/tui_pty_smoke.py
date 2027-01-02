#!/usr/bin/env python3
"""Real-terminal end-to-end smoke for `wifit3 --tui` (stdlib only).

Spawns the binary on a pseudo-terminal (a real controlling tty, 80x24,
its own session via forkpty), waits for the first rendered frame, sends
`q` (the bound quit key), and asserts the session exits cleanly with the
terminal restored. This is the one verification the injected-doubles test
suite cannot provide: the real crossterm path (raw mode via termios, event
pump over /dev/tty, size queries via ioctl) against a live terminal.

Usage:
    python3 scripts/tui_pty_smoke.py <path-to-wifit3-binary>

Exit code 0 + "tui-pty: PASS" on success; non-zero + diagnostics on failure.
Runs on Termux (on-device verification) and on CI Linux runners.
"""
from __future__ import annotations

import argparse
import errno
import fcntl
import os
import select
import signal
import struct
import sys
import termios
import time

FIRST_FRAME_TIMEOUT = 10.0  # seconds to wait for the first output
EXIT_TIMEOUT = 10.0         # seconds to wait for a clean exit after 'q'
WINSIZE = (24, 80)          # rows, cols — a normal terminal frame
IDLE_WINDOW = 0.75          # seconds of idle output observed after the first frame
IDLE_BYTE_BUDGET = 65536    # idle redraw budget; a busy-spin emits ~1.5 MB/s


def die(msg: str, output: bytes = b"") -> int:
    print(f"tui-pty: FAIL — {msg}", file=sys.stderr)
    if output:
        print(f"--- last output ({len(output)} bytes total) ---", file=sys.stderr)
        print(output[-2048:].decode("utf-8", "replace"), file=sys.stderr)
    return 1


def cleanup_process_group(pid: int) -> None:
    """Never leave the session behind: SIGKILL the whole process group
    (forkpty made the child a session leader, so its group covers any
    grandchildren a wrapper script may spawn), then reap."""
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    try:
        os.waitpid(pid, 0)
    except ChildProcessError:
        pass


def reap(pid: int) -> tuple[bool, int | None]:
    """Non-blocking waitpid: returns (exited, exit_code_or_None)."""
    try:
        waited, status = os.waitpid(pid, os.WNOHANG)
    except ChildProcessError:
        return True, None
    if waited == 0:
        return False, None
    if os.WIFEXITED(status):
        return True, os.WEXITSTATUS(status)
    if os.WIFSIGNALED(status):
        return True, -os.WTERMSIG(status)
    return True, None


def finish(code: int | None, output: bytes, idle_bytes: int) -> int:
    if code != 0:
        return die(f"--tui exited with code {code}, expected 0", output)
    text = output.decode("utf-8", "replace")
    checks = {
        "alternate-screen enter": "\x1b[?1049h" in text,
        "alternate-screen leave": "\x1b[?1049l" in text,
        "CSI draw sequences": "\x1b[" in text,
        "chrome/banner text": "wifit3" in text.lower(),
    }
    failed = [name for name, ok in checks.items() if not ok]
    if failed:
        return die("session exited 0 but output lacks: " + "; ".join(failed), output)
    print(f"tui-pty: PASS — clean exit 0, terminal restored, "
          f"{len(output)} bytes rendered on a {WINSIZE[0]}x{WINSIZE[1]} pty "
          f"(idle {idle_bytes} B in {IDLE_WINDOW:.2f}s)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", help="path to the wifit3 binary")
    args = parser.parse_args()
    binary = os.path.abspath(args.binary)
    if not os.access(binary, os.X_OK):
        return die(f"binary not executable: {binary}")

    pid, master = os.forkpty()
    if pid == 0:  # child: new session, pty as controlling tty
        os.execv(binary, [os.path.basename(binary), "--tui"])
        os._exit(127)  # only reached if execv fails

    result: int | None = None
    try:
        # Give the pty a sane window size so ratatui renders a real frame.
        fcntl.ioctl(master, termios.TIOCSWINSZ,
                    struct.pack("HHHH", WINSIZE[0], WINSIZE[1], 0, 0))

        deadline = time.monotonic() + FIRST_FRAME_TIMEOUT
        output = b""
        idle_bytes = 0
        idle_started: float | None = None
        sent_quit = False
        while True:
            now = time.monotonic()
            if (idle_started is not None and not sent_quit
                    and now - idle_started >= IDLE_WINDOW):
                # Idle quiet gate: a live TUI redraws on ticks (a few KB per
                # tick at 24x80); a spinning render loop floods the pty.
                if idle_bytes > IDLE_BYTE_BUDGET:
                    result = die(
                        f"idle output {idle_bytes} bytes within {IDLE_WINDOW:.2f}s "
                        f"exceeds the {IDLE_BYTE_BUDGET} byte budget "
                        f"(render loop spinning?)", output)
                    break
                # Quit via the bound key. The input is buffered in the pty,
                # so it is picked up whenever the event pump polls.
                os.write(master, b"q")
                sent_quit = True
                deadline = now + EXIT_TIMEOUT
            remaining = deadline - now
            if remaining <= 0:
                phase = (f"exit within {EXIT_TIMEOUT:.0f}s after 'q'"
                         if sent_quit else
                         f"render a first frame within {FIRST_FRAME_TIMEOUT:.0f}s")
                result = die(f"--tui did not {phase}", output)
                break
            timeout = (0.05 if (idle_started is not None and not sent_quit)
                       else min(remaining, 0.5))
            ready, _, _ = select.select([master], [], [], timeout)
            if master in ready:
                try:
                    chunk = os.read(master, 65536)
                except OSError as exc:
                    if exc.errno != errno.EIO:  # EIO = child exited
                        raise
                    chunk = b""
                if chunk:
                    output += chunk
                    if idle_started is None:
                        idle_started = time.monotonic()
                    elif not sent_quit:
                        idle_bytes += len(chunk)
                elif idle_started is None:
                    exited, code = reap(pid)
                    result = die(
                        f"child closed the pty without rendering "
                        f"(exit code {code})", output)
                    break
            if sent_quit:
                exited, code = reap(pid)
                if exited:
                    result = finish(code, output, idle_bytes)
                    break
    finally:
        cleanup_process_group(pid)
        try:
            os.close(master)
        except OSError:
            pass
    return 1 if result is None else result


if __name__ == "__main__":
    raise SystemExit(main())

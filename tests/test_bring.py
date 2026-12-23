#!/usr/bin/env python3
"""Integration tests for bring: secure prompt, keychain CRUD, fd, and clipboard paths."""

import os
import pty
import select
import shutil
import signal
import subprocess
import tempfile
import time

BIN = os.environ.get("BRING", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bring"))


def pty_run(args, keys, delay=0.03, timeout=3.0, capture_fd3=False, wait_for=b"Secret:"):
    pipe_r = pipe_w = None
    if capture_fd3:
        pipe_r, pipe_w = os.pipe()
    pid, master = pty.fork()
    if pid == 0:
        if capture_fd3:
            os.dup2(pipe_w, 3)
            if pipe_r != 3:
                os.close(pipe_r)
            if pipe_w != 3:
                os.close(pipe_w)
        os.execv(BIN, [BIN] + args)
    if capture_fd3:
        os.close(pipe_w)
        os.set_blocking(pipe_r, False)
    os.set_blocking(master, False)
    tty_out = b""
    fd3_out = b""

    def drain(seconds):
        nonlocal tty_out, fd3_out
        end = time.time() + seconds
        while time.time() < end:
            try:
                data = os.read(master, 4096)
                if data:
                    tty_out += data
            except (OSError, BlockingIOError):
                pass
            if capture_fd3:
                try:
                    data = os.read(pipe_r, 4096)
                    if data:
                        fd3_out += data
                except (OSError, BlockingIOError):
                    pass
            time.sleep(0.005)

    deadline = time.time() + 3.0
    while wait_for not in tty_out and time.time() < deadline:
        drain(0.02)
    for key in keys:
        try:
            os.write(master, key)
        except OSError:
            break
        drain(delay)
    status = None
    deadline = time.time() + timeout
    while time.time() < deadline:
        drain(0.02)
        p, st = os.waitpid(pid, os.WNOHANG)
        if p != 0:
            status = os.waitstatus_to_exitcode(st)
            break
    if status is None:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
        status = "TIMEOUT"
    drain(0.05)
    try:
        os.close(master)
    except OSError:
        pass
    if capture_fd3:
        try:
            os.close(pipe_r)
        except OSError:
            pass
    return status, tty_out, fd3_out


def test_prompt():
    # Default: newest character visible, previous characters become '*'.
    st, tty, got = pty_run(["prompt", "--fd", "3"], [b"a", b"b", b"c", b"\r"], capture_fd3=True)
    assert st == 0 and got == b"abc", (st, tty, got)
    assert tty.rsplit(b"\r\n", 1)[0].split(b"\r\x1b[K")[-1] == b"Secret: ***", tty

    # --silent / -s masks every character immediately.
    for flag in ("--silent", "-s"):
        st, tty, got = pty_run(["prompt", flag, "--fd", "3"], [b"a", b"b", b"c", b"\r"], capture_fd3=True)
        assert st == 0 and got == b"abc", (flag, st, tty, got)
        assert tty.rsplit(b"\r\n", 1)[0].split(b"\r\x1b[K")[-1] == b"Secret: ***", (flag, tty)
        assert b"abc" not in tty

    # Backspace removes the last scalar; the new last scalar is visible again in default mode.
    st, tty, got = pty_run(["prompt", "--fd", "3"], [b"a", b"b", b"\x7f", b"c", b"\r"], delay=0.08, capture_fd3=True)
    assert st == 0 and got == b"ac", (st, tty, got)
    assert tty.rsplit(b"\r\n", 1)[0].split(b"\r\x1b[K")[-1] == b"Secret: **", tty

    # UTF-8 scalar handling and masked display.
    st, tty, got = pty_run(["prompt", "-s", "--fd", "3"], ["pässwörd\r".encode()], capture_fd3=True)
    assert st == 0 and got == "pässwörd".encode(), (st, tty, got)
    assert "pässwörd".encode() not in tty
    assert tty.rsplit(b"\r\n", 1)[0].split(b"\r\x1b[K")[-1] == b"Secret: ********", tty

    st, tty, got = pty_run(["prompt", "-s", "--fd", "3"], [b"abc\x03"], capture_fd3=True)
    assert st == 1 and got == b"" and b"abc" not in tty, (st, tty, got)

    st, tty, got = pty_run(["prompt", "-s", "--fd", "3"], [b"\r"], capture_fd3=True)
    assert st == 1, (st, tty, got)

    st, tty, got = pty_run(["prompt", "-s", "--allow-empty", "--fd", "3"], [b"\r"], capture_fd3=True)
    assert st == 0 and got == b"", (st, tty, got)

    # --fd 1 and --fd 2 are refused.
    for n in ("1", "2"):
        st, tty, _ = pty_run(["prompt", "-s", "--fd", n], [b"abc\r"])
        assert st == 2 and b"abc" not in tty, (n, st, tty)

def run_with_fd3(args, input_bytes=None):
    with tempfile.TemporaryFile() as f:
        def preexec():
            os.dup2(f.fileno(), 3)
        r = subprocess.run(
            [BIN] + args,
            input=input_bytes,
            capture_output=True,
            pass_fds=(f.fileno(),),
            preexec_fn=preexec,
        )
        f.seek(0)
        return r, f.read()


def test_keychain():
    service = f"com.bloodring.test.{os.getpid()}"
    account = "test-account"
    secret = b"s3cr3t!<>&"
    has_clipboard = bool(shutil.which("pbcopy") and shutil.which("pbpaste"))
    try:
        r = subprocess.run([BIN, "set", "--stdin", service, account], input=secret, capture_output=True)
        assert r.returncode == 0, r.stderr
        assert subprocess.run([BIN, "has", service, account]).returncode == 0

        # Default: clipboard + status line, never the secret on stdout.
        r = subprocess.run([BIN, "get", service, account], capture_output=True)
        assert r.returncode == 0 and r.stdout == b"Secret copied to clipboard\n", r
        assert secret not in r.stdout
        if has_clipboard:
            assert subprocess.run(["pbpaste"], capture_output=True).stdout == secret

        # --quiet suppresses the status line; stdout stays empty.
        r = subprocess.run([BIN, "get", "--quiet", service, account], capture_output=True)
        assert r.returncode == 0 and r.stdout == b"", r

        # Explicit --fd 3 writes only to fd 3; stdout stays empty.
        r, out = run_with_fd3(["get", "--fd", "3", service, account])
        assert r.returncode == 0 and r.stdout == b"" and out == secret, (r, out)
        r, out = run_with_fd3(["get", "--fd", "3", "--newline", service, account])
        assert r.returncode == 0 and out == secret + b"\n", (r, out)

        # stdout/stderr fds are refused for secrets.
        r = subprocess.run([BIN, "get", "--fd", "1", service, account], capture_output=True)
        assert r.returncode == 2 and r.stdout == b"", r
        r = subprocess.run([BIN, "get", "--fd", "2", service, account], capture_output=True)
        assert r.returncode == 2, r

        r = subprocess.run([BIN, "set", "--stdin", "--confirm", service, account], input=secret, capture_output=True)
        assert r.returncode == 2
        r = subprocess.run([BIN, "set", "--stdin", "-c", service, account], input=secret, capture_output=True)
        assert r.returncode == 2

        if has_clipboard:
            for label, flag in (("long", "--clipboard"), ("short", "-c")):
                acct = f"clip-{label}"
                payload = f"clip-secret-{label}".encode()
                subprocess.run(["pbcopy"], input=payload, check=True)
                r = subprocess.run([BIN, "set", flag, service, acct], capture_output=True)
                assert r.returncode == 0 and r.stdout == b"", (label, r)
                assert subprocess.run(["pbpaste"], capture_output=True).stdout == b"", (label, "clipboard not cleared")
                r, out = run_with_fd3(["get", "--fd", "3", service, acct])
                assert r.returncode == 0 and r.stdout == b"" and out == payload, (label, r, out)
                subprocess.run([BIN, "delete", service, acct], check=True)

        r = subprocess.run([BIN, "delete", service, account], capture_output=True)
        assert r.returncode == 0, r.stderr
        assert subprocess.run([BIN, "has", service, account]).returncode == 1
        r = subprocess.run([BIN, "get", service, account], capture_output=True)
        assert r.returncode == 1 and r.stdout == b""
    finally:
        subprocess.run([BIN, "delete", service, account], capture_output=True)


def test_interactive_set():
    service = f"com.bloodring.set.{os.getpid()}"
    account = "interactive-account"
    secret = b"interactive-secret"
    try:
        st, tty, _ = pty_run(
            ["set", "-s"],
            [service.encode() + b"\r", account.encode() + b"\r", secret + b"\r"],
            delay=0.12,
            wait_for=b"Service:",
        )
        assert st == 0, (st, tty)
        assert b"interactive-secret" not in tty
        r, out = run_with_fd3(["get", "--fd", "3", service, account])
        assert r.returncode == 0 and out == secret, (r, out)
        assert subprocess.run([BIN, "has", service, account]).returncode == 0
    finally:
        subprocess.run([BIN, "delete", service, account], capture_output=True)


if __name__ == "__main__":
    test_prompt()
    test_keychain()
    test_interactive_set()
    print("bloodring integration tests: OK")

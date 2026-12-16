"""Exercise the actual Pi terminal editor, not just the RPC user_bash hook."""

import fcntl
import os
import pty
import re
import select
import struct
import subprocess
import tempfile
import termios
import time
from pathlib import Path


with tempfile.TemporaryDirectory(prefix="bs-tui-") as folder:
    root = Path(folder)
    secret = root / ".env"
    secret.write_text("FAKE_TUI_SECRET")
    disposable = root / "notes.txt"
    disposable.write_text("disposable")
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 42, 120, 0, 0))
    child = subprocess.Popen(
        ["pi", "--offline", "--agent-dir", str(root / "pi"), "--no-extensions",
         "--no-skills", "--no-session", "-e", str(Path(__file__).with_name("index.ts").resolve())],
        cwd=root, stdin=slave, stdout=slave, stderr=slave,
        env={**os.environ, "TERM": "xterm-256color"},
    )
    os.close(slave)

    def until(needle):
        data = b""
        end = time.monotonic() + 8
        while time.monotonic() < end:
            if select.select([master], [], [], 0.1)[0]:
                data += os.read(master, 16384)
                if needle in re.sub(rb"\x1b\[[0-?]*[ -/]*[@-~]", b"", data):
                    return data
        raise AssertionError((needle, data[-2000:]))

    try:
        until("○ 🛡️ Bash Secure: ON".encode())
        os.write(master, b"!git --version\r")
        until(b"git version ")
        os.write(master, b"!git status\r")
        until(b"not a git repository")
        os.write(master, b"!mkdir manual-work\r")
        until(b"$ mkdir manual-work")
        os.write(master, b"!!cd manual-work\r")
        until(os.fsencode((root / "manual-work").resolve()))
        os.write(master, b"!cd ..\r")
        until(os.fsencode(root.resolve()))
        os.write(master, b"!cat .env\r")
        assert b"FAKE_TUI_SECRET" not in until(b"Protected or unsupported command")
        assert secret.read_text() == "FAKE_TUI_SECRET"
        os.write(master, b"!rm notes.txt\r")
        until(b"Allow once")
        os.write(master, b"\r")  # The default selection is Deny.
        until(b"Cancelled or not approved")
        assert disposable.exists()
        os.write(master, b"!!rm notes.txt\r")
        until(b"Allow once")
        os.write(master, b"\x1b[B")
        until("→ Allow once".encode())
        os.write(master, b"\r")
        end = time.monotonic() + 3
        output = b""
        while disposable.exists() and time.monotonic() < end:
            if select.select([master], [], [], 0.1)[0]:
                output += os.read(master, 16384)
        assert not disposable.exists(), re.sub(rb"\x1b\[[0-?]*[ -/]*[@-~]", b"", output)[-3000:]
        print("Live Pi terminal !/!! smoke passed")
    finally:
        os.close(master)
        if child.poll() is None:
            child.kill()
        child.wait(timeout=5)

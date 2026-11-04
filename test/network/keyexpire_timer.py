#!/usr/bin/env python3
"""Check periodic key expiry in standalone daemon builds, including nolegacy."""
import argparse
from pathlib import Path
import subprocess
import tempfile
import time


def check_timer(tinc, tincd):
    """A short KeyExpire must fire repeatedly, and zero must be rejected."""
    with tempfile.TemporaryDirectory(prefix="tinc-expiry-", dir="/tmp") as work:
        root = Path(work)
        subprocess.run(
            [tinc, "-b", "-c", work, "init", "expiry"],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=15,
        )
        config = root / "tinc.conf"
        text = (
            "Name = expiry\nDeviceType = dummy\nPort = 0\nAutoConnect = no\n"
            "LocalDiscovery = no\nSandbox = off\nKeyExpire = 1\n"
        )
        config.write_text(text)
        (root / "tinc-up").unlink(missing_ok=True)
        log_path = root / "daemon.log"
        with log_path.open("w") as log:
            proc = subprocess.Popen(
                [tincd, "-c", work, "-D", "-d2", "--pidfile=" + str(root / "pid")],
                stdout=log,
                stderr=log,
            )
            try:
                deadline = time.monotonic() + 8
                while time.monotonic() < deadline:
                    if log_path.read_text().count("Expiring symmetric keys") >= 2:
                        break
                    if proc.poll() is not None:
                        raise AssertionError("daemon exited: " + log_path.read_text())
                    time.sleep(0.02)
                else:
                    raise AssertionError(
                        "periodic key timer did not fire twice: " + log_path.read_text()
                    )
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
        for invalid, message in (
            (
                text.replace("KeyExpire = 1", "KeyExpire = 0"),
                "KeyExpire must be positive",
            ),
            (text + "ReplayWindow = 268435456\n", "ReplayWindow exceeds"),
        ):
            config.write_text(invalid)
            result = subprocess.run(
                [tincd, "-c", work, "-D"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=5,
                check=False,
            )
            assert result.returncode and message in result.stderr, result
        print("PASS: periodic key expiry and invalid lifetime/window rejection")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tinc", required=True)
    parser.add_argument("--tincd", required=True)
    options = parser.parse_args()
    check_timer(options.tinc, options.tincd)

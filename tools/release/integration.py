"""Slow offline smoke test: use real Cargo, Lean, sustc and SBF, never a cluster."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from release import snapshot

HERE = Path(__file__).resolve().parent
GENESIS = "11111111111111111111111111111112"


def test_cli(v2):
    check = unittest.TestCase()
    with tempfile.TemporaryDirectory() as tmp:
        bundle = Path(tmp) / "public"
        inputs = snapshot(HERE.parents[1] / "examples/allowance.sust")
        # Independent source-only trees, without producer outputs or caches.
        for tree in ("create", "verify"):
            for name, data in inputs.items():
                path = Path(tmp) / tree / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)

        def invoke(action, mode=v2, *, ok=True):
            tree = Path(tmp) / action
            cmd = [sys.executable, tree / "tools/release/release.py", action,
                   tree / "main.sust", bundle]
            if mode:
                cmd.extend(["--genesis-hash", GENESIS])
            result = subprocess.run(cmd, check=False)
            check.assertEqual(result.returncode, 0 if ok else 1)

        invoke("create")
        cert = json.loads((bundle / "certificate.json").read_bytes())
        check.assertEqual(cert["domain"]["version"], 2 if v2 else 1)
        check.assertIn("runtime/src/v2.rs", cert["inputs_sha256"])
        check.assertIn("crates/sust-slh/src/lib.rs", cert["inputs_sha256"])
        check.assertEqual((bundle / "genesis.rs").exists(), v2)
        check.assertFalse(any("keypair" in file.name for file in bundle.iterdir()))
        invoke("verify")
        invoke("verify", not v2, ok=False)
        with (bundle / "program.so").open("ab") as stream:
            stream.write(b"\0")
        invoke("verify", ok=False)
    print(f"INTEGRATION-OK: V{2 if v2 else 1}")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--v2", action="store_true")
    test_cli(cli.parse_args().v2)

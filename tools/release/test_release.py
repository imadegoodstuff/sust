"""Offline controls; no validator, credentials or deployment commands."""
import argparse
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import deployment
import locked_cargo
import release

GENESIS = "1" * 31 + "2"
PROGRAM = "1" * 31 + "3"
AUTHORITY = "1" * 31 + "4"


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.bundle = self.root / "bundle"
        self.source = self.root / "main.sust"
        self.source.write_bytes(b"example")

    def simulate(self):
        self.enterContext(contextlib.redirect_stderr(io.StringIO()))
        self.inputs = {"main.sust": b"example", "runtime/src/other.rs": b"module"}
        self.tools = {"rustc": "version A"}
        self.outputs = {key: key.encode() for key in release.ARTIFACTS}
        self.outputs["domain.json"] = release.canonical(release.domain(None))
        self.enterContext(patch.object(release, "snapshot", return_value=self.inputs))
        self.build = self.enterContext(patch.object(
            release, "build", side_effect=lambda *_: (self.outputs.copy(), self.tools.copy())))
        files = release.reproduce(self.source, None)
        self.assertEqual(self.build.call_count, 2)
        release.publish(self.bundle, files, None)

    def test_repeat_and_rebuild(self):
        self.simulate()
        actual = release.reproduce(self.source, None, self.bundle)
        self.assertEqual(self.build.call_count, 4)
        self.assertEqual(actual, release.read_bundle(self.bundle, None))
        with self.assertRaises(FileExistsError):
            release.publish(self.bundle, actual, None)

    def test_proof_report_is_local_and_both_builds_must_agree(self):
        self.simulate()
        self.build.side_effect = lambda *a, include_audit: (
            {**self.outputs, "audit.json": b"local"}, self.tools.copy())
        files = release.reproduce(self.source, None, self.bundle, include_audit=True)
        self.assertEqual(files.pop("audit.json"), b"local")
        self.assertEqual(files, release.read_bundle(self.bundle, None))
        self.build.side_effect = [({**self.outputs, "audit.json": value}, self.tools)
                                  for value in (b"first", b"second")]
        with self.assertRaisesRegex(ValueError, "clean build mismatch: audit.json"):
            release.reproduce(self.source, None, include_audit=True)

    def test_every_artifact_is_checked_even_with_forged_hash(self):
        self.simulate()
        cert_path = self.bundle / release.CERT
        cert = json.loads(cert_path.read_bytes())
        for name in sorted(self.outputs):
            with self.subTest(name=name):
                changed = self.outputs[name] + b" "
                (self.bundle / name).write_bytes(changed)
                cert["artifacts_sha256"] = release.hashes({**self.outputs, name: changed})
                cert_path.write_bytes(release.canonical(cert))
                with self.assertRaisesRegex(ValueError, "release mismatch"):
                    release.reproduce(self.source, None, self.bundle)
                (self.bundle / name).write_bytes(self.outputs[name])

    def test_reject_drift(self):
        self.simulate()
        self.inputs["runtime/src/other.rs"] = b"different"
        with self.assertRaisesRegex(ValueError, "inputs mismatch"):
            release.reproduce(self.source, None, self.bundle)
        self.inputs["runtime/src/other.rs"] = b"module"
        self.tools["rustc"] = "version B"
        with self.assertRaisesRegex(ValueError, "certificate.json"):
            release.reproduce(self.source, None, self.bundle)
        self.build.side_effect = [(self.outputs, self.tools),
                                  ({**self.outputs, "program.so": b"drift"}, self.tools)]
        with self.assertRaisesRegex(ValueError, "clean build mismatch: program.so"):
            release.reproduce(self.source, None)

    def test_reject_checkout_change_and_toolchain_change(self):
        self.simulate()
        with patch.object(release, "snapshot", side_effect=[
                self.inputs, {**self.inputs, "runtime/src/new.rs": b"new"}]):
            with self.assertRaisesRegex(ValueError, "checkout changed"):
                release.reproduce(self.source, None)
        self.build.side_effect = [(self.outputs.copy(), self.tools),
                                  (self.outputs.copy(), {"rustc": "different"})]
        with self.assertRaisesRegex(ValueError, "toolchain mismatch"):
            release.reproduce(self.source, None)

    def test_reject_forged_certificate_fields_and_wrong_genesis(self):
        self.simulate()
        path = self.bundle / release.CERT
        data = json.loads(path.read_bytes())
        data["clean_builds"] = 1
        path.write_bytes(release.canonical(data))
        with self.assertRaisesRegex(ValueError, "certificate.json"):
            release.reproduce(self.source, None, self.bundle)
        self.outputs.update({"domain.json": release.canonical(release.domain(GENESIS)),
                             "genesis.rs": b"pin"})
        v2 = self.root / "v2"
        release.publish(v2, release.reproduce(self.source, GENESIS), GENESIS)
        with self.assertRaisesRegex(ValueError, "domain mismatch"):
            release.reproduce(self.source, PROGRAM, v2)

    def test_reject_extra_files_and_symlinks(self):
        self.simulate()
        extra = self.bundle / "unexpected-keypair.json"
        extra.write_bytes(b"dummy")
        with self.assertRaises(ValueError):
            release.read_bundle(self.bundle, None)
        with self.assertRaises(ValueError):
            release.publish(self.root / "other", {extra.name: b"dummy"}, None)
        extra.unlink()
        path = self.bundle / "Pair.lean"
        path.unlink()
        path.symlink_to(self.source)
        with self.assertRaises(ValueError):
            release.read_bundle(self.bundle, None)

    def test_domain_pin_and_feature(self):
        for bad in ("", "1" * 32, "1" * 31, "1" * 32 + "2", "0" * 32, "z" * 44):
            with self.assertRaises(argparse.ArgumentTypeError):
                release.base58(bad)
        self.assertEqual(release.decode(GENESIS), b"\0" * 31 + b"\1")
        (self.root / "src").mkdir()
        pin = self.root / "src/genesis.rs"
        pin.write_text(f"{[0] * 31 + [1]}\n")
        manifest = b'[features]\ndefault = ["sust-v2"]\nsust-v2 = []\n'
        sidecar = release.canonical(release.domain(GENESIS))
        result = release.domain_artifacts(self.root, sidecar, manifest, GENESIS)
        self.assertEqual(result["genesis.rs"], pin.read_bytes())
        with self.assertRaisesRegex(ValueError, "feature"):
            release.domain_artifacts(self.root, sidecar, b"", GENESIS)
        with self.assertRaisesRegex(ValueError, "domain mismatch"):
            release.domain_artifacts(self.root, sidecar, manifest, PROGRAM)
        pin.write_bytes(b"[0; 32]")
        with self.assertRaisesRegex(ValueError, "pin mismatch"):
            release.domain_artifacts(self.root, sidecar, manifest, GENESIS)
        with self.assertRaisesRegex(ValueError, "unexpected V2"):
            release.domain_artifacts(self.root, release.canonical(release.domain(None)), b"", None)

    def test_resolver_refuses_unpinned_dependency(self):
        generated = self.root / "gen"
        generated.mkdir()
        lock = '[[package]]\nname="dep"\nversion="1"\nsource="registry"\nchecksum="abc"\n'
        (self.root / "Cargo.lock").write_text(lock)
        cmd = ["build-sbf", "--arch", "v3", "--manifest-path", str(generated / "Cargo.toml")]
        with patch.dict(os.environ, REAL_CARGO="cargo", RELEASE_ROOT=str(self.root)), \
                patch("subprocess.run") as run, patch("os.execv") as execute:
            run.side_effect = lambda *_a, **_kw: (generated / "Cargo.lock").write_text(
                lock.replace("abc", "xyz"))
            with self.assertRaisesRegex(SystemExit, "not pinned"):
                locked_cargo.main(cmd.copy())
            execute.assert_not_called()
            run.side_effect = None
            locked_cargo.main(cmd.copy())
            args = execute.call_args.args[1]
            self.assertIn("--offline", args)
            self.assertIn("--skip-tools-install", args)
            self.assertEqual(args[-2:], ["--", "--locked"])


class DeploymentTests(unittest.TestCase):
    def check(self, *, authority=None, data=b"ELF\0\0", genesis=GENESIS, metadata=None,
              change=False, expected=None):
        info = {"programId": PROGRAM, "owner": deployment.LOADER, "authority": authority,
                "lastDeploySlot": 42, "dataLen": len(data)}
        if metadata is not None:
            info.update(metadata)
        seen = []

        def fake(cmd, **kwargs):
            self.assertEqual(cmd[:5], ["solana", "--url", "mock", "--commitment", "finalized"])
            args = cmd[5:]
            if args == ["genesis-hash"]:
                output = genesis.encode()
            elif args == ["program", "show", PROGRAM, "--output", "json"]:
                output = json.dumps(info).encode()
                if change:
                    info["lastDeploySlot"] += 1
            elif len(args) == 4 and args[:3] == ["program", "dump", PROGRAM]:
                Path(args[3]).write_bytes(data)
                output = b""
            else:
                self.fail(f"unexpected CLI call: {cmd}")
            seen.append(args[0:2])
            return subprocess.CompletedProcess(cmd, 0, output)

        with patch("deployment.subprocess.run", side_effect=fake):
            slot = deployment.inspect(b"ELF\0", "mock", PROGRAM, GENESIS, expected)
        self.assertEqual(slot, 42)
        self.assertEqual(seen, [["genesis-hash"], ["program", "show"], ["program", "dump"],
                                ["program", "show"]])

    def test_immutable_or_expected_authority(self):
        self.check()
        self.check(authority="none", data=b"ELF\0")
        self.check(authority=AUTHORITY, expected=AUTHORITY)

    def test_mismatches(self):
        for kwargs in [{"data": b"ELF"}, {"data": b"ELF\0\1"}, {"data": b"ELX\0"},
                       {"genesis": PROGRAM}, {"authority": AUTHORITY}, {"expected": AUTHORITY},
                       {"authority": PROGRAM, "expected": AUTHORITY}, {"change": True},
                       {"metadata": {"programId": AUTHORITY}}, {"metadata": {"owner": "other"}},
                       {"metadata": {"dataLen": 999}}, {"metadata": {"lastDeploySlot": None}}]:
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.check(**kwargs)

    def test_missing_authority_is_not_immutable(self):
        info = {"programId": PROGRAM, "owner": deployment.LOADER,
                "lastDeploySlot": 42, "dataLen": 4}
        replies = [subprocess.CompletedProcess([], 0, GENESIS.encode()),
                   subprocess.CompletedProcess([], 0, json.dumps(info).encode())]
        with patch("deployment.subprocess.run", side_effect=replies):
            with self.assertRaisesRegex(ValueError, "missing upgrade authority"):
                deployment.inspect(b"ELF\0", "mock", PROGRAM, GENESIS, None)


if __name__ == "__main__":
    unittest.main()

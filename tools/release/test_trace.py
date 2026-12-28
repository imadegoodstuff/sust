"""Offline evidence tests; set SUST_TRACE_FIXTURE for a real validator smoke test."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import release
import trace


class TraceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.bundle = Path(tmp.name) / "bundle"
        self.path = Path(tmp.name) / "trace.json"
        self.files = {name: name.encode() for name in release.ARTIFACTS}
        self.files["domain.json"] = release.canonical(release.domain(None))
        self.program_hash = release.hashes(self.files)["program.so"]
        self.cert = {"inputs_sha256": {"main.sust": trace.SOURCE_SHA256},
                     "domain": release.domain(None), "artifacts_sha256": release.hashes(self.files)}
        self.files[release.CERT] = release.canonical(self.cert)
        self.rebuild = self.enterContext(patch.object(release, "reproduce", return_value=self.files))
        self.worker = self.enterContext(patch("trace.subprocess.check_output", side_effect=self.observe))

    def observe(self, cmd, *, input):
        self.rebuild.assert_called_with(trace.SOURCE, None, self.bundle)
        self.assertEqual(json.loads(input), trace.CALLS)
        self.assertEqual(cmd[:2], ["node", trace.WORKER])
        self.assertNotEqual(cmd[2].parent, self.bundle)
        self.assertEqual(cmd[2].read_bytes(), self.files["program.so"])
        self.assertEqual(cmd[3].read_bytes(), self.files["idl.json"])
        self.assertEqual(cmd[4], self.program_hash)
        return release.canonical(trace.reference(self.program_hash))

    def test_replay_rebuilds_and_executes_again(self):
        trace.run("record", self.bundle, self.path)
        data = json.loads(self.path.read_bytes())
        self.assertEqual(data["artifacts_sha256"], self.cert["artifacts_sha256"])
        self.assertEqual(data["certificate_sha256"], release.hashes(self.files)[release.CERT])
        self.assertEqual(data["source_sha256"], release.hashes({"source": trace.SOURCE.read_bytes()})["source"])
        self.assertEqual(trace.run("replay", self.bundle, self.path), self.program_hash)
        self.assertEqual(self.rebuild.call_count, 2)
        self.assertEqual(self.worker.call_count, 2)
        with self.assertRaises(ValueError):
            trace.run("record", self.bundle, self.path)

    def test_reject_drift_before_execution(self):
        for key, value in [("domain", release.domain("another")),
                           ("inputs_sha256", {"main.sust": "other"}),
                           ("artifacts_sha256", {"program.so": "other"})]:
            self.files[release.CERT] = release.canonical({**self.cert, key: value})
            with self.assertRaises(ValueError):
                trace.run("record", self.bundle, self.path)
        self.rebuild.side_effect = ValueError("release inputs mismatch")
        with self.assertRaisesRegex(ValueError, "release inputs mismatch"):
            trace.run("record", self.bundle, self.path)
        self.worker.assert_not_called()
        self.assertFalse(self.path.exists())

    def test_reject_wrong_observation(self):
        for field, value in [("nonce", 2), ("configured", 1), ("recipient", "other"),
                             ("balances", {}), ("random", "id")]:
            observed = json.loads(release.canonical(trace.reference(self.program_hash)))
            observed["steps"][2]["after"][field] = value
            self.worker.side_effect = None
            self.worker.return_value = release.canonical(observed)
            with self.assertRaisesRegex(ValueError, r"steps\[2\].after"):
                trace.run("record", self.bundle, self.path)
            self.assertFalse(self.path.exists())

    def test_reject_modified_evidence(self):
        trace.run("record", self.bundle, self.path)
        raw = self.path.read_bytes()
        for name in ("source_sha256", "certificate_sha256", "artifacts_sha256", "extra"):
            self.path.write_bytes(release.canonical({**json.loads(raw), name: "changed"}))
            with self.assertRaises(ValueError):
                trace.run("replay", self.bundle, self.path)
        data = json.loads(raw)
        data["execution"]["steps"][0]["error"] = None
        self.path.write_bytes(release.canonical(data))
        with self.assertRaisesRegex(ValueError, r"steps\[0\].error"):
            trace.run("replay", self.bundle, self.path)


class ValidatorTest(unittest.TestCase):
    @unittest.skipUnless(os.getenv("SUST_TRACE_FIXTURE"), "no local fixture requested")
    def test_fixture(self):
        fixture = Path(os.environ["SUST_TRACE_FIXTURE"])
        so = fixture / "restricted.so"
        digest = release.hashes({"so": so.read_bytes()})["so"]
        result = trace.execute(so, fixture / "restricted.json", digest)
        self.assertEqual([s["error"] for s in result["steps"]],
                         [21505, None, 21504, None, 21507, 21506, 21507, None])
        self.assertEqual(result["steps"][-1]["after"]["balances"],
                         {"treasury": 8_999_999, "recipient": 2_000_001, "other": 1_000_000})


if __name__ == "__main__":
    unittest.main()

import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import backend as be


EXAMPLE = be.HERE / "consume.sust"


class BackendTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory(dir=be.HERE)
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.out = self.tmp / "out"

    def source(self, text):
        path = self.tmp / "ticket.sust"
        path.write_text(text, encoding="utf-8")
        return path

    def test_real_compile_and_check(self):
        be.build(EXAMPLE, self.out, False)
        be.build(EXAMPLE, self.out, True)
        binary = self.out / "consume.bin"
        self.assertEqual(binary.read_bytes(), bytes.fromhex(
            "b700000000540000 7112010000000000 5502020000000000 "
            "7201010001000000 b700000000000000 9500000000000000"))
        binary.write_bytes(binary.read_bytes()[:-1])
        with self.assertRaisesRegex(ValueError, "consume.bin"):
            be.build(EXAMPLE, self.out, True)

    def test_declared_single_use_reaches_same_checked_body(self):
        annotated = self.source(EXAMPLE.read_text().replace(
            "guarded fn consume", "invariant once: single_use(consume, self.used)\n    guarded fn consume"))
        raw = subprocess.check_output([be.SUSTC, "compile", annotated, "--strict"])
        claim, = json.loads(raw)["report"]["invariants"]
        self.assertEqual((claim["id"], claim["kind"], claim["status"]), ("once", "single_use", "checked"))
        be.build(annotated, self.out, False)
        self.assertEqual((self.out / "consume.bin").read_bytes(), be.assemble(be.compile_source(EXAMPLE)))

    def test_layout_extremes(self):
        for offset in (0, 15):
            fields = "".join(f"x{i}: bool, " for i in range(offset)) + "used: bool"
            path = self.source(f"vault Ticket {{ state {{ {fields} }} "
                               "guarded fn consume() { require !self.used self.used = true } }")
            with self.subTest(offset=offset):
                out = self.tmp / str(offset)
                be.build(path, out, False)
                data = (out / "consume.bin").read_bytes()
                self.assertEqual((data[10], data[26]), (offset, offset))
                adapter = (out / "SustConsume.lean").read_text()
                self.assertIn(f"def used : UInt64 := {offset}\n", adapter)
                self.assertIn(f"def stateLen : UInt64 := {offset + 1}\n", adapter)

    def test_unsupported_programs(self):
        text = EXAMPLE.read_text()
        for before, after in [
            ("!self.used", "self.used"),
            ("!self.used", "!self.reserved"),
            ("= true", "= false"),
            ("= true", "= true self.reserved = true"),
            ("consume()", "consume(arg: bool)"),
            ("reserved: bool", "reserved: u64"),
            ("reserved: bool", ", ".join(f"x{i}: bool" for i in range(16))),
            ("guarded fn consume", "guarded fn reset() { self.used = false } guarded fn consume"),
        ]:
            path = self.source(text.replace(before, after))
            with self.subTest(after=after), self.assertRaises(ValueError):
                be.build(path, self.out, False)
            self.assertFalse(self.out.exists())

    def test_tampered_artifacts(self):
        raw = subprocess.check_output([be.SUSTC, "compile", EXAMPLE, "--strict"])
        self.assertEqual(be.recognize(raw, str(EXAMPLE)), be.Body(2, 1))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            be.recognize(b'{"rust":"", ' + raw[1:], str(EXAMPLE))
        for keys, value in [
            (["rust"], json.loads(raw)["rust"] + "// extra\n"),
            (["idl", "state", 1, "offset"], True),
            (["idl", "functions", 0, "selector"], 0.0),
            (["idl", "requires", 0, "code"], 0),
            (["report", "functions", 0, "effects", "transfers"], [{}]),
            (["solanaIdl", "types"], []),
        ]:
            artifact = json.loads(raw)
            target = artifact
            for key in keys[:-1]:
                target = target[key]
            target[keys[-1]] = value
            with self.subTest(keys=keys), self.assertRaises(ValueError):
                be.recognize(json.dumps(artifact), str(EXAMPLE))

    def test_kernel_rejects_wrong_store_value(self):
        # Force an assembler defect *before* the byte literal is generated.
        wrong = bytearray(be.assemble(be.Body(2, 1)))
        wrong[28] = 0
        with patch.object(be, "assemble", return_value=wrong):
            be.generate(be.Body(2, 1), self.tmp)
        result = subprocess.run([*be.LEAN, "Model.lean"], cwd=self.tmp,
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("error:", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()

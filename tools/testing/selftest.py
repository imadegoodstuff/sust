"""End-to-end CLI checks; run with python3 tools/testing/selftest.py."""
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "tools/testing/sust-test"


class LocalCLI(unittest.TestCase):
    def cli(self, *args, code=0, stdin=""):
        run = subprocess.run([sys.executable, CLI, *args], cwd=ROOT, input=stdin,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(run.returncode, code, run.stdout)
        return run.stdout

    def test_step_and_resume_after_rollback(self):
        output = self.cli("debug", "examples/allowance.sust", "--step", "--now", "86400",
                          "--balance", "50", "--wallet", "sam=1",
                          "--call", "spend", "to=sam", "amount=60",
                          "--call", "spend", "to=sam", "amount=10",
                          code=1, stdin="\np\nc\nc\n")
        self.assertEqual(output.count("01 call spend"), 3)
        self.assertIn("rollback InsufficientFunds", output)
        self.assertIn('"spent": 0', output.split("rollback InsufficientFunds")[1].splitlines()[1])
        self.assertIn('"sam": 11', output)

    def test_bad_input(self):
        output = self.cli("debug", "examples/vault.sust", "--call", "pay", "to=sam", code=2)
        self.assertIn("expected parameters", output)

    def test_property_failure_replays(self):
        with tempfile.TemporaryDirectory() as tmp:
            suite = Path(tmp) / "replay.py"
            suite.write_text("""from unittest import TestCase
from susttest import Vault, property_test

class Replay(TestCase):
    @property_test
    def test_payment(self, rng):
        amount = rng.randint(1, 1000)
        vault = Vault(balance=1000, wallets={"sam": 0})
        vault.call("pay", dict(to="sam", amount=amount))
        self.assertEqual(vault.wallets["sam"], 0)
""")
            command = ("test", "examples/vault.sust", suite, "--seed", "42")
            first = self.cli(*command, "--cases", "5", code=1)
            self.assertIn("--seed 42 --case 0", first)
            replay = self.cli(*command, "--case", "0", code=1)
            signature = r"AssertionError: \d+ != 0"
            self.assertRegex(first, signature)
            self.assertEqual(re.findall(signature, first), re.findall(signature, replay))


if __name__ == "__main__":
    unittest.main(verbosity=2)

"""Run against tests/checks.sust."""
from unittest import TestCase

from susttest import U64_MAX, Vault, property_test


class Checks(TestCase):
    def test_checked_arithmetic(self):
        vault = Vault()
        vault.call("math", dict(a=20, b=3))
        before = vault.snapshot()
        for a, b, error in [(1, 0, "DivideByZero"), (1, 2, "Overflow"),
                            (U64_MAX, 1, "Overflow"), (2**63, 2, "Overflow")]:
            vault.call("math", dict(a=a, b=b), expect=error)
            self.assertEqual(vault.snapshot(), before)

    def test_short_circuit(self):
        vault = Vault()
        vault.call("short", dict(a=2, b=0))
        self.assertEqual(vault.state["branch"], 20)
        self.assertFalse(any(event.startswith("div ") for event in vault.trace))

    def test_typed_arguments(self):
        vault = Vault()
        for args in [dict(a=-1, b=1), dict(a=True, b=1), dict(a=U64_MAX + 1, b=0),
                     dict(a=1), dict(a=1, b=1, extra=0)]:
            with self.assertRaises(ValueError):
                vault.call("math", args)

    @property_test
    def test_math(self, rng):
        a = rng.randint(1, 2**32 - 1)
        b = rng.randint(1, a)
        vault = Vault()
        vault.call("math", dict(a=a, b=b))
        expected = dict(sum=a + b, diff=a - b, prod=a * b, quot=a // b, rem=a % b)
        self.assertEqual({key: vault.state[key] for key in expected}, expected)

    @property_test
    def test_logic(self, rng):
        a, b = rng.randrange(5), rng.randrange(5)
        c, who = rng.choice([True, False]), rng.choice(["alice", "bob", "x" * 32])
        vault = Vault()
        vault.call("logic", dict(a=a, b=b, c=c, who=who))
        branch = 2 if not c or a == b else (1 if a < b else 3)
        self.assertEqual(vault.state["branch"], branch)
        self.assertEqual(vault.state["hit"], (a >= b) != c)
        self.assertEqual(vault.state["last"], who)

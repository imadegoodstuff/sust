"""Run against examples/split.sust."""
from unittest import TestCase

from susttest import Vault, property_test


class Split(TestCase):
    def test_rejected_amount(self):
        vault = Vault(balance=200, wallets={"a": 0, "b": 0})
        before = vault.snapshot()
        vault.call("payout", dict(first="a", second="b", amount=99), expect="require:12")
        self.assertEqual(vault.snapshot(), before)
        self.assertIn("require:12:9", "\n".join(vault.trace))

    def test_second_transfer_rolls_back_first(self):
        vault = Vault(balance=200, wallets={"a": 1})
        before = vault.snapshot()
        vault.call("payout", dict(first="a", second="b", amount=100), expect="MissingAccount")
        self.assertIn("transfer a 70", vault.trace)
        self.assertEqual(vault.snapshot(), before)

    @property_test
    def test_shares_and_conservation(self, rng):
        amount = rng.randint(100, 10**9)
        vault = Vault(balance=amount + 10, wallets={"a": 5, "b": 3})
        vault.call("payout", dict(second="b", first="a", amount=amount))
        first = amount * 70 // 100
        self.assertEqual(vault.wallets, {"a": 5 + first, "b": 3 + amount - first})
        self.assertEqual(vault.balance + sum(vault.wallets.values()), amount + 18)
        self.assertEqual(vault.state, {"paid_out": amount, "payouts": 1})

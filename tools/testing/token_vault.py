"""Run against examples/token_vault.sust."""
from unittest import TestCase

from susttest import Vault


class TokenVault(TestCase):
    def setUp(self):
        self.vault = Vault(wallets={"wallet": 0})
        self.vault.token("reserve", 300, mint="usd")
        self.vault.token("bob", 5, mint="usd", owned=False)
        self.vault.call("configure", dict(reserve="reserve", limit=100))

    def test_window_and_sweep(self):
        vault = self.vault
        vault.call("pay", dict(to="bob", amount=100))
        self.assertEqual(vault.tokens, {"reserve": 200, "bob": 105})
        before = vault.snapshot()
        vault.now = 86399
        vault.call("pay", dict(to="bob", amount=1), expect="require:32")
        self.assertEqual(vault.snapshot(), before)
        vault.now = 86400
        vault.call("pay", dict(to="bob", amount=1))
        self.assertEqual(vault.state["window_start"], 86400)
        self.assertEqual(vault.state["spent"], 1)
        vault.call("sweep", dict(to="bob"))
        self.assertEqual(vault.tokens, {"reserve": 0, "bob": 305})

    def test_failed_payment_rolls_back_state(self):
        vault = self.vault
        vault.token("other", 0, mint="eur")
        vault.now = 86400
        before = vault.snapshot()
        for to, reason in [("other", "MintMismatch"), ("wallet", "NotTokenAccount")]:
            vault.call("pay", dict(to=to, amount=25), expect=reason)
            self.assertIn("set self.spent = 25", vault.trace)
            self.assertEqual(vault.snapshot(), before)

    def test_owner(self):
        vault = self.vault
        vault.call("configure", dict(reserve="bob", limit=10))
        before = vault.snapshot()
        vault.call("sweep", dict(to="reserve"), expect="WrongOwner")
        self.assertEqual(vault.snapshot(), before)

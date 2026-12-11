import contextlib
import dataclasses
import io
import json
import os
import tempfile
import unittest
from ap2_mandate_vault_verifier import (
    CartLineItem,
    MandateChainError,
    MandateConstraintError,
    MandateVaultVerifier,
)
from ap2_mandate_vault_verifier.cli import main


class _Now:
    def __init__(self, t: float = 1000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


class TestAp2MandateVaultVerifier(unittest.TestCase):
    def _build_chain(self, now_fn=None):
        vault = MandateVaultVerifier("secret-key", now_fn=now_fn or (lambda: 1000.0))
        intent = vault.issue_intent(
            principal_id="u-1",
            agent_id="agent-1",
            max_amount_minor=10000,
            currency="USD",
            allowed_merchants=("m-books",),
            allowed_categories=("books",),
            expires_at=2000.0,
        )
        cart = vault.issue_cart(
            intent,
            merchant_id="m-books",
            items=[CartLineItem("SKU-1", "books", 3500, 2)],
            expires_at=1500.0,
        )
        payment = vault.issue_payment(cart, "tok_123", human_confirmed=True)
        return vault, intent, cart, payment

    def test_verifies_valid_three_link_mandate_chain(self):
        vault, intent, cart, payment = self._build_chain()
        res = vault.verify_chain(intent, cart, payment)
        self.assertTrue(res.valid)
        self.assertEqual(res.authorized_amount_minor, 7000)
        self.assertEqual(res.currency, "USD")

    def test_detects_tampered_cart_total_or_signature(self):
        vault, intent, cart, payment = self._build_chain()
        tampered_cart = dataclasses.replace(cart, total_minor=100)
        with self.assertRaises(MandateChainError):
            vault.verify_chain(intent, tampered_cart, payment)

    def test_blocks_spend_cap_merchant_and_category_drift(self):
        vault, intent, _, _ = self._build_chain()
        over_cart = vault.issue_cart(intent, "m-books", [CartLineItem("SKU-2", "books", 6000, 2)])
        over_pay = vault.issue_payment(over_cart, "tok", human_confirmed=True)
        with self.assertRaises(MandateConstraintError):
            vault.verify_chain(intent, over_cart, over_pay)

        bad_merch_cart = vault.issue_cart(intent, "m-evil", [CartLineItem("SKU-1", "books", 1000, 1)])
        bad_merch_pay = vault.issue_payment(bad_merch_cart, "tok", human_confirmed=True)
        with self.assertRaises(MandateConstraintError):
            vault.verify_chain(intent, bad_merch_cart, bad_merch_pay)

        bad_cat_cart = vault.issue_cart(intent, "m-books", [CartLineItem("SKU-3", "electronics", 1000, 1)])
        bad_cat_pay = vault.issue_payment(bad_cat_cart, "tok", human_confirmed=True)
        with self.assertRaises(MandateConstraintError):
            vault.verify_chain(intent, bad_cat_cart, bad_cat_pay)

    def test_blocks_missing_human_confirmation_and_nonce_replay(self):
        vault, intent, cart, payment = self._build_chain()
        unconfirmed = vault.issue_payment(cart, "tok", human_confirmed=False)
        with self.assertRaises(MandateConstraintError):
            vault.verify_chain(intent, cart, unconfirmed)

        vault.verify_chain(intent, cart, payment)
        with self.assertRaises(MandateChainError):
            vault.verify_chain(intent, cart, payment)

    def test_blocks_expired_mandate(self):
        clk = _Now(1000.0)
        vault, intent, cart, payment = self._build_chain(now_fn=clk)
        clk.t = 1600.0
        with self.assertRaises(MandateConstraintError):
            vault.verify_chain(intent, cart, payment)

    def test_cli_demo_and_cart_file(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main([])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["authorizedAmountMinor"], 10200)

        with tempfile.TemporaryDirectory() as tmp:
            cp = os.path.join(tmp, "cart.json")
            with open(cp, "w", encoding="utf-8") as fh:
                json.dump({
                    "merchantId": "merch-gear",
                    "currency": "EUR",
                    "items": [{"sku": "K1", "category": "hardware", "unitPriceMinor": 2500, "quantity": 3}],
                }, fh)
            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc2 = main(["--cart", cp, "--cap", "10000"])
            self.assertEqual(rc2, 0)
            out2 = json.loads(buf2.getvalue())
            self.assertEqual(out2["authorizedAmountMinor"], 7500)
            self.assertEqual(out2["currency"], "EUR")

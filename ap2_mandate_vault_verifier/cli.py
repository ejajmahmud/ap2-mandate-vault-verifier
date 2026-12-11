"""CLI for AP2 Mandate Vault Verifier."""
import argparse
import json
from typing import List, Optional
from .core import CartLineItem, MandateVaultVerifier


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Issue and verify an AP2 Intent -> Cart -> Payment mandate chain")
    parser.add_argument("--cart", help="Path to JSON cart spec with merchantId, currency, items")
    parser.add_argument("--cap", type=int, default=20000, help="Intent spend cap in minor units")
    parser.add_argument("--secret", default="ap2-demo-secret", help="HMAC signing secret")
    args = parser.parse_args(argv)

    merchant_id = "merch-cloud"
    currency = "USD"
    items = [
        CartLineItem(sku="GPU-1HR", category="compute", unit_price_minor=4500, quantity=2),
        CartLineItem(sku="STOR-100G", category="storage", unit_price_minor=1200, quantity=1),
    ]
    if args.cart:
        with open(args.cart, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
        merchant_id = raw["merchantId"]
        currency = raw.get("currency", "USD")
        items = [
            CartLineItem(
                sku=it["sku"],
                category=it["category"],
                unit_price_minor=int(it["unitPriceMinor"]),
                quantity=int(it["quantity"]),
            )
            for it in raw["items"]
        ]

    vault = MandateVaultVerifier(signing_secret=args.secret, now_fn=lambda: 1000.0)
    intent = vault.issue_intent(
        principal_id="user-alice",
        agent_id="procurement-agent",
        max_amount_minor=args.cap,
        currency=currency,
        allowed_merchants=(merchant_id,),
        allowed_categories=tuple({it.category for it in items}),
        expires_at=2000.0,
    )
    cart = vault.issue_cart(intent, merchant_id=merchant_id, items=items, expires_at=1500.0)
    payment = vault.issue_payment(cart, payment_method_token="tok_ap2_99", human_confirmed=True)
    result = vault.verify_chain(intent, cart, payment)

    print(
        json.dumps(
            {
                "valid": result.valid,
                "intentId": result.intent_id,
                "cartId": result.cart_id,
                "paymentId": result.payment_id,
                "merchantId": result.merchant_id,
                "authorizedAmountMinor": result.authorized_amount_minor,
                "currency": result.currency,
                "chainDigest": result.chain_digest,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

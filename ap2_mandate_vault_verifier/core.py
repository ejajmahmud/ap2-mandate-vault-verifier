"""Core AP2 Intent, Cart, and Payment Mandate cryptographic chain verifier."""
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple


class MandateError(ValueError):
    """Base error for AP2 mandate issuance or verification."""


class MandateChainError(MandateError):
    """Raised when cryptographic signatures, digests, or nonces fail validation."""


class MandateConstraintError(MandateError):
    """Raised when spend caps, merchants, categories, currencies, or TTL constraints fail."""


@dataclass(frozen=True)
class CartLineItem:
    sku: str
    category: str
    unit_price_minor: int
    quantity: int

    @property
    def subtotal_minor(self) -> int:
        return self.unit_price_minor * self.quantity


@dataclass(frozen=True)
class IntentMandate:
    mandate_id: str
    principal_id: str
    agent_id: str
    max_amount_minor: int
    currency: str
    allowed_merchants: Tuple[str, ...]
    allowed_categories: Tuple[str, ...]
    issued_at: float
    expires_at: float
    requires_human_confirmation: bool = True
    signature: str = ""

    def canonical_payload(self) -> Dict[str, Any]:
        return {
            "type": "intent",
            "mandate_id": self.mandate_id,
            "principal_id": self.principal_id,
            "agent_id": self.agent_id,
            "max_amount_minor": self.max_amount_minor,
            "currency": self.currency,
            "allowed_merchants": list(self.allowed_merchants),
            "allowed_categories": list(self.allowed_categories),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "requires_human_confirmation": self.requires_human_confirmation,
        }


@dataclass(frozen=True)
class CartMandate:
    mandate_id: str
    intent_id: str
    intent_digest: str
    merchant_id: str
    currency: str
    items: Tuple[CartLineItem, ...]
    total_minor: int
    issued_at: float
    expires_at: float
    signature: str = ""

    def canonical_payload(self) -> Dict[str, Any]:
        return {
            "type": "cart",
            "mandate_id": self.mandate_id,
            "intent_id": self.intent_id,
            "intent_digest": self.intent_digest,
            "merchant_id": self.merchant_id,
            "currency": self.currency,
            "items": [
                {
                    "sku": it.sku,
                    "category": it.category,
                    "unit_price_minor": it.unit_price_minor,
                    "quantity": it.quantity,
                }
                for it in self.items
            ],
            "total_minor": self.total_minor,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }


@dataclass(frozen=True)
class PaymentMandate:
    mandate_id: str
    cart_id: str
    cart_digest: str
    payment_method_token: str
    authorized_amount_minor: int
    currency: str
    nonce: str
    human_confirmed: bool
    issued_at: float
    expires_at: float
    signature: str = ""

    def canonical_payload(self) -> Dict[str, Any]:
        return {
            "type": "payment",
            "mandate_id": self.mandate_id,
            "cart_id": self.cart_id,
            "cart_digest": self.cart_digest,
            "payment_method_token": self.payment_method_token,
            "authorized_amount_minor": self.authorized_amount_minor,
            "currency": self.currency,
            "nonce": self.nonce,
            "human_confirmed": self.human_confirmed,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }


@dataclass(frozen=True)
class MandateVerificationResult:
    valid: bool
    intent_id: str
    cart_id: str
    payment_id: str
    merchant_id: str
    authorized_amount_minor: int
    currency: str
    chain_digest: str


def _canonical_bytes(payload: Dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _payload_digest(payload: Dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_bytes(payload)).hexdigest()


class MandateVaultVerifier:
    """Issues and cryptographically verifies AP2 Intent -> Cart -> Payment mandate chains."""

    def __init__(
        self,
        signing_secret: str,
        now_fn: Optional[Callable[[], float]] = None,
    ) -> None:
        if not signing_secret:
            raise ValueError("signing_secret must be non-empty")
        self._secret = signing_secret.encode("utf-8")
        self._now_fn = now_fn or time.time
        self._consumed_nonces: Set[str] = set()

    def _sign(self, payload: Dict[str, Any]) -> str:
        return hmac.new(self._secret, _canonical_bytes(payload), hashlib.sha256).hexdigest()

    def _verify_sig(self, payload: Dict[str, Any], signature: str, label: str) -> None:
        expected = self._sign(payload)
        if not signature or not hmac.compare_digest(expected, signature):
            raise MandateChainError(f"Invalid HMAC-SHA256 signature on {label} mandate")

    def issue_intent(
        self,
        principal_id: str,
        agent_id: str,
        max_amount_minor: int,
        currency: str,
        allowed_merchants: Sequence[str],
        allowed_categories: Sequence[str],
        expires_at: float,
        requires_human_confirmation: bool = True,
    ) -> IntentMandate:
        if max_amount_minor <= 0:
            raise MandateConstraintError("max_amount_minor must be positive")
        now = float(self._now_fn())
        if expires_at <= now:
            raise MandateConstraintError("Intent mandate expires_at must be in the future")
        unsigned = IntentMandate(
            mandate_id=f"int_{secrets.token_hex(6)}",
            principal_id=principal_id,
            agent_id=agent_id,
            max_amount_minor=max_amount_minor,
            currency=currency.upper(),
            allowed_merchants=tuple(sorted(set(allowed_merchants))),
            allowed_categories=tuple(sorted(set(allowed_categories))),
            issued_at=now,
            expires_at=float(expires_at),
            requires_human_confirmation=requires_human_confirmation,
        )
        sig = self._sign(unsigned.canonical_payload())
        return IntentMandate(**{**unsigned.__dict__, "signature": sig})

    def issue_cart(
        self,
        intent: IntentMandate,
        merchant_id: str,
        items: Sequence[CartLineItem],
        expires_at: Optional[float] = None,
    ) -> CartMandate:
        if not items:
            raise MandateConstraintError("Cart mandate requires at least one line item")
        for it in items:
            if it.unit_price_minor < 0 or it.quantity <= 0:
                raise MandateConstraintError(f"Invalid price or quantity for SKU '{it.sku}'")
        now = float(self._now_fn())
        exp = float(expires_at if expires_at is not None else intent.expires_at)
        total = sum(it.subtotal_minor for it in items)
        unsigned = CartMandate(
            mandate_id=f"crt_{secrets.token_hex(6)}",
            intent_id=intent.mandate_id,
            intent_digest=_payload_digest(intent.canonical_payload()),
            merchant_id=merchant_id,
            currency=intent.currency,
            items=tuple(items),
            total_minor=total,
            issued_at=now,
            expires_at=exp,
        )
        sig = self._sign(unsigned.canonical_payload())
        return CartMandate(**{**unsigned.__dict__, "signature": sig})

    def issue_payment(
        self,
        cart: CartMandate,
        payment_method_token: str,
        human_confirmed: bool,
        expires_at: Optional[float] = None,
    ) -> PaymentMandate:
        if not payment_method_token:
            raise MandateConstraintError("payment_method_token cannot be empty")
        now = float(self._now_fn())
        exp = float(expires_at if expires_at is not None else cart.expires_at)
        unsigned = PaymentMandate(
            mandate_id=f"pay_{secrets.token_hex(6)}",
            cart_id=cart.mandate_id,
            cart_digest=_payload_digest(cart.canonical_payload()),
            payment_method_token=payment_method_token,
            authorized_amount_minor=cart.total_minor,
            currency=cart.currency,
            nonce=secrets.token_hex(12),
            human_confirmed=human_confirmed,
            issued_at=now,
            expires_at=exp,
        )
        sig = self._sign(unsigned.canonical_payload())
        return PaymentMandate(**{**unsigned.__dict__, "signature": sig})

    def verify_chain(
        self,
        intent: IntentMandate,
        cart: CartMandate,
        payment: PaymentMandate,
        consume_nonce: bool = True,
    ) -> MandateVerificationResult:
        now = float(self._now_fn())

        self._verify_sig(intent.canonical_payload(), intent.signature, "intent")
        self._verify_sig(cart.canonical_payload(), cart.signature, "cart")
        self._verify_sig(payment.canonical_payload(), payment.signature, "payment")

        if now > intent.expires_at:
            raise MandateConstraintError("Intent mandate has expired")
        if now > cart.expires_at or cart.expires_at > intent.expires_at:
            raise MandateConstraintError("Cart mandate expired or exceeds Intent expiry")
        if now > payment.expires_at or payment.expires_at > cart.expires_at:
            raise MandateConstraintError("Payment mandate expired or exceeds Cart expiry")

        expected_intent_digest = _payload_digest(intent.canonical_payload())
        if cart.intent_id != intent.mandate_id or not hmac.compare_digest(cart.intent_digest, expected_intent_digest):
            raise MandateChainError("Cart mandate is not cryptographically bound to Intent mandate")

        expected_cart_digest = _payload_digest(cart.canonical_payload())
        if payment.cart_id != cart.mandate_id or not hmac.compare_digest(payment.cart_digest, expected_cart_digest):
            raise MandateChainError("Payment mandate is not cryptographically bound to Cart mandate")

        if cart.currency != intent.currency or payment.currency != cart.currency:
            raise MandateConstraintError("Currency mismatch across mandate chain")

        if intent.allowed_merchants and cart.merchant_id not in intent.allowed_merchants:
            raise MandateConstraintError(f"Merchant '{cart.merchant_id}' not allowed by Intent mandate")

        if intent.allowed_categories:
            disallowed = [it.category for it in cart.items if it.category not in intent.allowed_categories]
            if disallowed:
                raise MandateConstraintError(f"Disallowed categories in cart: {', '.join(disallowed)}")

        recomputed_total = sum(it.subtotal_minor for it in cart.items)
        if recomputed_total != cart.total_minor:
            raise MandateConstraintError("Cart total_minor does not match sum of line items")
        if cart.total_minor > intent.max_amount_minor:
            raise MandateConstraintError(
                f"Cart total {cart.total_minor} exceeds Intent cap {intent.max_amount_minor}"
            )
        if payment.authorized_amount_minor != cart.total_minor:
            raise MandateConstraintError("Payment authorized_amount_minor must equal Cart total_minor")

        if intent.requires_human_confirmation and not payment.human_confirmed:
            raise MandateConstraintError("Intent requires explicit human confirmation on Payment mandate")

        if payment.nonce in self._consumed_nonces:
            raise MandateChainError(f"Payment mandate nonce '{payment.nonce}' has already been consumed")
        if consume_nonce:
            self._consumed_nonces.add(payment.nonce)

        chain_digest = _payload_digest({
            "intent": expected_intent_digest,
            "cart": expected_cart_digest,
            "payment": _payload_digest(payment.canonical_payload()),
        })
        return MandateVerificationResult(
            valid=True,
            intent_id=intent.mandate_id,
            cart_id=cart.mandate_id,
            payment_id=payment.mandate_id,
            merchant_id=cart.merchant_id,
            authorized_amount_minor=payment.authorized_amount_minor,
            currency=payment.currency,
            chain_digest=chain_digest,
        )

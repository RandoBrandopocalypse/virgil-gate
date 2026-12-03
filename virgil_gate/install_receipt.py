"""Signed install-verdict receipts.

The MAC is HMAC-SHA256 over the canonical JSON of the receipt with the signature
object removed — the same construction as a source-check contract. A receipt that
says the artifact was executed or installed is rejected even if the MAC matches.
Holding the HMAC key is trusted; anyone with the key can sign a verdict.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
from typing import Any

from .canonical import canonical_bytes
from .install_limits import MIN_KEY_BYTES, RECEIPT_MAC_PREFIX, SIG_ALG

_SIGNATURE_KEYS = {"alg", "key_id", "value"}


class ReceiptError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _mac(key: bytes, payload: dict) -> str:
    if len(key) < MIN_KEY_BYTES:
        raise ReceiptError("KEY_TOO_SHORT", "HMAC key is shorter than 16 bytes")
    # Domain separation: this MAC is not a contract signature and not a raw file hash.
    message = RECEIPT_MAC_PREFIX + canonical_bytes(payload)
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def sign_receipt(body: dict, key: bytes, *, key_id: str = "env") -> dict:
    if not isinstance(key, (bytes, bytearray)) or not bytes(key):
        raise ReceiptError("KEY_MISSING", "refusing to sign an install receipt without an HMAC key")
    payload = copy.deepcopy(body)
    payload.pop("signature", None)
    # These two bits are part of the signed bytes, and they are not optional.
    payload["executed"] = False
    payload["installed"] = False
    payload["signature"] = {"alg": SIG_ALG, "key_id": key_id, "value": _mac(bytes(key), payload)}
    return payload


def receipt_sha256(signed: dict) -> str:
    return hashlib.sha256(canonical_bytes(signed)).hexdigest()


def verify_receipt_signature(receipt: dict, key: bytes) -> dict:
    """Return the signed body (no signature key) or raise ReceiptError."""
    if not isinstance(key, (bytes, bytearray)) or not key:
        raise ReceiptError("KEY_MISSING", "no HMAC key provided")
    if not isinstance(receipt, dict):
        raise ReceiptError("SCHEMA_ERROR", "receipt must be a JSON object")
    signature = receipt.get("signature")
    if not isinstance(signature, dict):
        raise ReceiptError("SIGNATURE_INVALID", "receipt has no signature")
    extra = set(signature) - _SIGNATURE_KEYS
    if extra or signature.get("alg") != SIG_ALG:
        raise ReceiptError("SIGNATURE_INVALID", "unsupported receipt signature")
    value = signature.get("value")
    if not isinstance(value, str) or len(value) != 64:
        raise ReceiptError("SIGNATURE_INVALID", "receipt signature has the wrong shape")
    body = copy.deepcopy(receipt)
    body.pop("signature", None)
    if body.get("executed") is not False or body.get("installed") is not False:
        raise ReceiptError("SIGNATURE_INVALID", "a receipt cannot claim the artifact was executed or installed")
    try:
        expected = _mac(bytes(key), body)
    except ReceiptError:
        raise
    except Exception as exc:
        raise ReceiptError("SIGNATURE_INVALID", "receipt signature could not be checked") from exc
    if not hmac.compare_digest(expected, value.lower()):
        raise ReceiptError("SIGNATURE_INVALID", "receipt signature does not match")
    return body


def hashes_equal(left: object, right: object) -> bool:
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    if len(left) != 64 or len(right) != 64:
        return False
    folded_left = left.lower()
    folded_right = right.lower()
    if any(ch not in "0123456789abcdef" for ch in folded_left + folded_right):
        return False
    return hmac.compare_digest(folded_left, folded_right)


def command_sha256(command: str) -> str:
    """Domain-separated fingerprint of an install command. This is not a file digest."""
    return hashlib.sha256(b"virgil-gate-command-v1\x00" + command.encode("utf-8")).hexdigest()


def as_dict(value: Any) -> dict:
    if isinstance(value, dict):
        return value
    raise ReceiptError("SCHEMA_ERROR", "expected an object")

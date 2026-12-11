"""Checking that a webhook delivery came from TaxStreem."""
from __future__ import annotations

import hashlib
import hmac
from typing import Optional, Union


def verify_webhook(raw_body: Union[bytes, str], signature: Optional[str], secret: str) -> bool:
    """
    True when ``signature`` (the X-Webhook-Signature header) is the HMAC-SHA512, in hex, of the raw request body keyed
    with your webhook secret. Pass the body exactly as received, before any JSON parsing.
    """
    if not signature or not secret:
        return False
    body = raw_body.encode("utf-8") if isinstance(raw_body, str) else raw_body
    expected = hmac.new(secret.encode("utf-8"), body, hashlib.sha512).hexdigest()
    return hmac.compare_digest(expected, signature.strip().lower())

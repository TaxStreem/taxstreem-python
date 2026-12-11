"""Tests for the generated product methods, the version 1.0 call path, sealing logins and webhook signatures."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import unittest
from unittest.mock import MagicMock, patch
from urllib.parse import urlparse

from requests import ConnectionError as RequestsConnectionError

from taxstreem import OPERATIONS, TaxStreem, TaxStreemError, verify_webhook


def answer(status: int, body) -> MagicMock:
    r = MagicMock()
    r.status_code = status
    r.content = json.dumps(body).encode()
    r.json.return_value = body
    r.text = json.dumps(body)
    return r


def client(**kw) -> TaxStreem:
    t = TaxStreem("txsm_test_key", "shared-secret-for-tests", max_retries=2, **kw)
    t.runtime._config.base_delay_s = 0.0
    return t


class TestCalls(unittest.TestCase):
    def test_get_with_a_path_value(self):
        t = client()
        with patch.object(t.runtime._session, "request", return_value=answer(200, {"status": "success", "data": {"companyName": "Sandbox Company Limited"}})) as req:
            r = t.flux.validate_rc("RC 38931")
        self.assertEqual(r["data"]["companyName"], "Sandbox Company Limited")
        method, url = req.call_args.args
        self.assertEqual(method, "GET")
        self.assertEqual(url, "https://api.taxstreem.com/v1/flux/validate/rc/RC%2038931")
        self.assertIsNone(req.call_args.kwargs["data"])
        self.assertEqual(t.runtime._session.headers["x-api-key"], "txsm_test_key")

    def test_body_as_json_and_query_on_the_address(self):
        t = client()
        with patch.object(t.runtime._session, "request", return_value=answer(200, {"status": "success"})) as req:
            t.numen.cit_compute({"taxYear": 2026})
            self.assertEqual(req.call_args.args, ("POST", "https://api.taxstreem.com/v1/numen/cit/compute"))
            self.assertEqual(json.loads(req.call_args.kwargs["data"]), {"taxYear": 2026})
            t.countev.list_merchants({"limit": 5, "cursor": None})
            self.assertEqual(req.call_args.kwargs["params"], {"limit": 5})
            t.countev.stock_levels("mer_1", {"low": True})
            self.assertEqual(req.call_args.kwargs["params"], {"low": "true"})

    def test_idempotency_key_yours_or_a_new_one(self):
        t = client()
        with patch.object(t.runtime._session, "request", return_value=answer(200, {"status": "success"})) as req:
            t.countev.create_merchant({"name": "Acme"}, idempotency_key="merchant-acme-1")
            self.assertEqual(req.call_args.kwargs["headers"]["Idempotency-Key"], "merchant-acme-1")
            t.countev.create_merchant({"name": "Acme"})
            self.assertRegex(req.call_args.kwargs["headers"]["Idempotency-Key"], r"^[0-9a-f-]{36}$")
            t.flux.validate_rc("1")
            self.assertNotIn("Idempotency-Key", req.call_args.kwargs["headers"])

    def test_error_answer(self):
        t = client()
        body = {"status": "error", "message": "Invalid request", "errors": [{"field": "taxYear", "message": "Required"}]}
        with patch.object(t.runtime._session, "request", return_value=answer(400, body)) as req:
            with self.assertRaises(TaxStreemError) as ctx:
                t.numen.cit_compute({})
        e = ctx.exception
        self.assertEqual((e.status, e.status_code, str(e)), (400, 400, "Invalid request"))
        self.assertEqual(e.errors, [{"field": "taxYear", "message": "Required"}])
        self.assertEqual(req.call_count, 1)

    def test_retries_only_where_a_repeat_is_safe(self):
        t = client()
        with patch.object(t.runtime._session, "request", side_effect=[answer(503, {"message": "busy"}), answer(200, {"status": "success"})]) as req:
            self.assertEqual(t.flux.validate_rc("1")["status"], "success")
            self.assertEqual(req.call_count, 2)
        with patch.object(t.runtime._session, "request", side_effect=[answer(503, {"message": "busy"}), answer(200, {"status": "success"})]) as req:
            t.countev.create_merchant({"name": "A"})
            keys = [c.kwargs["headers"]["Idempotency-Key"] for c in req.call_args_list]
            self.assertEqual(len(keys), 2)
            self.assertEqual(keys[0], keys[1])
        with patch.object(t.runtime._session, "request", side_effect=[answer(503, {"message": "busy"}), answer(200, {})]) as req:
            with self.assertRaises(TaxStreemError):
                t.numen.cit_compute({})
            self.assertEqual(req.call_count, 1)

    def test_daily_cap_is_not_retried(self):
        t = client()
        body = {"status": "error", "code": "DAILY_CAP_EXCEEDED", "message": "Daily consumption cap reached for this API key."}
        with patch.object(t.runtime._session, "request", return_value=answer(429, body)) as req:
            with self.assertRaises(TaxStreemError) as ctx:
                t.flux.validate_rc("1")
        self.assertEqual(ctx.exception.code, "DAILY_CAP_EXCEEDED")
        self.assertEqual(req.call_count, 1)

    def test_network_failure(self):
        t = client()
        with patch.object(t.runtime._session, "request", side_effect=RequestsConnectionError("down")) as req:
            with self.assertRaises(TaxStreemError) as ctx:
                t.flux.validate_rc("1")
        self.assertEqual(ctx.exception.status, 0)
        self.assertIn("Could not reach", str(ctx.exception))
        self.assertEqual(req.call_count, 3)

    def test_every_endpoint_has_a_method(self):
        t = client()
        self.assertGreaterEqual(len(OPERATIONS), 100)
        for op in OPERATIONS:
            self.assertTrue(callable(getattr(getattr(t, op["product"]), op["method"], None)), f'{op["product"]}.{op["method"]}')

    def test_version_01_names_still_there(self):
        t = client()
        for name in ("file_vat_single", "file_vat_batch", "file_wht_single", "file_wht_batch", "vat_single", "cit_single"):
            self.assertTrue(callable(getattr(t.flux, name)))


class TestSealAndWebhooks(unittest.TestCase):
    def test_seal_login_opens_with_the_shared_secret(self):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        sealed = base64.b64decode(client().seal_login({"payerId": "C-0001234", "password": "pw"}))
        key = hashlib.sha256(b"shared-secret-for-tests").digest()
        plain = AESGCM(key).decrypt(sealed[:12], sealed[12:], b"shared-secret-for-tests")
        self.assertEqual(json.loads(plain), {"payerId": "C-0001234", "password": "pw"})

    def test_verify_webhook(self):
        body = b'{"eventType":"developer.filing.completion","eventPayload":{},"timestamp":"2026-12-11T00:00:00Z"}'
        sig = hmac.new(b"whsec", body, hashlib.sha512).hexdigest()
        self.assertTrue(verify_webhook(body, sig, "whsec"))
        self.assertTrue(TaxStreem.verify_webhook(body.decode(), sig.upper(), "whsec"))
        self.assertFalse(verify_webhook(body + b" ", sig, "whsec"))
        self.assertFalse(verify_webhook(body, sig, "other"))
        self.assertFalse(verify_webhook(body, None, "whsec"))


if __name__ == "__main__":
    unittest.main()

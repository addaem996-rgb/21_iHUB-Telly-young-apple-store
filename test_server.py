import json
import os
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import server


class StoreApiTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_database = server.DATABASE
        self.original_hash_iterations = server.PASSWORD_HASH_ITERATIONS
        server.PASSWORD_HASH_ITERATIONS = 1000
        server.DATABASE = Path(self.temp_dir.name) / "test.sqlite3"
        server.initialize_database()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.StoreHandler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.httpd.server_port}"
        self.admin_email = "owner@example.com"
        self.admin_password = "local-test-admin-password-2026"
        self.setup_token = "test-first-admin-setup-token-0001"
        self.environment = patch.dict(
            os.environ,
            {
                "ADMIN_SETUP_TOKEN": self.setup_token,
                "PAYSTACK_SECRET_KEY": "sk_test_never-used",
                "PUBLIC_BASE_URL": self.base_url,
            },
        )
        self.environment.start()
        with server.SESSION_LOCK:
            server.ADMIN_SESSIONS.clear()
            server.LOGIN_FAILURES.clear()
        self.admin_cookie = None
        self.set_cookie = ""
        server.ensure_first_admin_setup()
        self.signup()

    def tearDown(self):
        self.environment.stop()
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)
        server.DATABASE = self.original_database
        server.PASSWORD_HASH_ITERATIONS = self.original_hash_iterations
        self.temp_dir.cleanup()

    def request_json(self, path, payload=None, headers=None, method=None):
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        request = Request(self.base_url + path, data=body, headers=headers or {}, method=method)
        with urlopen(request, timeout=3) as response:
            return response.status, json.loads(response.read().decode("utf-8"))

    def login(self):
        body = json.dumps({"email": self.admin_email, "password": self.admin_password}).encode("utf-8")
        request = Request(
            self.base_url + "/api/admin/login",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urlopen(request, timeout=3) as response:
            self.assertEqual(response.status, 200)
            cookie = response.headers["Set-Cookie"]
            self.set_cookie = cookie
            self.assertIn("HttpOnly", cookie)
            self.assertIn("SameSite=Strict", cookie)
            self.admin_cookie = cookie.split(";", 1)[0]
            return self.admin_cookie

    def signup(self):
        body = json.dumps(
            {
                "email": self.admin_email,
                "password": self.admin_password,
                "setup_token": self.setup_token,
            }
        ).encode("utf-8")
        request = Request(
            self.base_url + "/api/admin/signup",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urlopen(request, timeout=3) as response:
            self.assertEqual(response.status, 200)
            cookie = response.headers["Set-Cookie"]
            self.assertIn("HttpOnly", cookie)
            self.assertIn("SameSite=Strict", cookie)
            self.set_cookie = cookie
            self.admin_cookie = cookie.split(";", 1)[0]
            return self.admin_cookie

    def create_product(self, price="12.50"):
        _, response = self.request_json(
            "/api/products",
            {
                "name": "Test phone",
                "category": "iPhone",
                "description": "Test item",
                "price": price,
                "image": "",
            },
            {"Cookie": self.admin_cookie, "Content-Type": "application/json"},
            "POST",
        )
        return response["product"]

    def test_payment_uses_server_price_and_verifies_paystack_return(self):
        self.login()
        product = self.create_product()
        provider_calls = []

        def fake_paystack(path, payload=None):
            provider_calls.append((path, payload))
            if path == "/transaction/initialize":
                return {"status": True, "data": {"authorization_url": "https://checkout.paystack.com/test"}}
            return {
                "status": True,
                "data": {
                    "reference": path.rsplit("/", 1)[-1],
                    "status": "success",
                    "amount": 2500,
                    "currency": "GHS",
                },
            }

        with patch.object(server, "paystack_request", side_effect=fake_paystack):
            _, initialized = self.request_json(
                "/api/payments/initialize",
                {
                    "items": [{"id": product["id"], "quantity": 2, "price": 0.01}],
                    "customer": {
                        "name": "Customer",
                        "phone": "0240000000",
                        "email": "customer@example.com",
                        "address": "Accra",
                    },
                },
                {"Content-Type": "application/json"},
                "POST",
            )
            self.assertEqual(provider_calls[0][1]["amount"], 2500)
            self.assertEqual(provider_calls[0][1]["currency"], "GHS")

            with urlopen(self.base_url + "/payment-return?reference=" + initialized["reference"], timeout=3) as response:
                self.assertEqual(response.status, 200)
                self.assertIn(b"21_iHub", response.read())

        with server.database() as connection:
            order = connection.execute(
                "SELECT amount_minor, currency, status FROM orders WHERE reference = ?",
                (initialized["reference"],),
            ).fetchone()
        self.assertEqual(tuple(order), (2500, "GHS", "paid"))
        self.assertTrue(provider_calls[1][0].startswith("/transaction/verify/"))

    def test_product_write_requires_admin_session_not_bearer_password(self):
        request = Request(
            self.base_url + "/api/products",
            data=b"{}",
            headers={"Authorization": "Bearer local-test-admin-password-2026", "Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(HTTPError) as error:
            urlopen(request, timeout=3)
        self.assertEqual(error.exception.code, 401)

    def test_admin_session_login_logout_and_protected_orders(self):
        with self.assertRaises(HTTPError) as error:
            urlopen(self.base_url + "/api/admin/orders", timeout=3)
        self.assertEqual(error.exception.code, 401)

        cookie = self.login()
        headers = {"Cookie": cookie}
        _, session = self.request_json("/api/admin/session", headers=headers)
        self.assertTrue(session["authenticated"])

        self.request_json("/api/admin/logout", headers=headers, method="POST")
        _, session = self.request_json("/api/admin/session", headers=headers)
        self.assertFalse(session["authenticated"])

    def test_first_admin_signup_is_one_time_and_password_is_hashed(self):
        with server.database() as connection:
            admin = connection.execute(
                "SELECT email, password_salt, password_hash FROM admin_users WHERE id = 1"
            ).fetchone()
            setup = connection.execute("SELECT id FROM admin_setup").fetchone()
        self.assertEqual(admin["email"], self.admin_email)
        self.assertNotEqual(admin["password_hash"], self.admin_password)
        self.assertEqual(len(admin["password_hash"]), 64)
        self.assertIsNone(setup)

        request = Request(
            self.base_url + "/api/admin/signup",
            data=json.dumps(
                {"email": "second@example.com", "password": self.admin_password, "setup_token": self.setup_token}
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(HTTPError) as error:
            urlopen(request, timeout=3)
        self.assertEqual(error.exception.code, 409)

    def test_admin_cookie_is_secure_when_public_site_uses_https(self):
        os.environ["PUBLIC_BASE_URL"] = "https://shop.example"
        self.login()
        self.assertIn("Secure", self.set_cookie)

    def test_login_is_rate_limited(self):
        for _ in range(5):
            request = Request(
                self.base_url + "/api/admin/login",
                data=b'{"email":"owner@example.com","password":"wrong"}',
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(HTTPError) as error:
                urlopen(request, timeout=3)
            self.assertEqual(error.exception.code, 401)
        request = Request(
            self.base_url + "/api/admin/login",
            data=json.dumps({"email": self.admin_email, "password": self.admin_password}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(HTTPError) as error:
            urlopen(request, timeout=3)
        self.assertEqual(error.exception.code, 429)

    def test_mobile_money_and_cash_pickup_orders(self):
        cookie = self.login()
        self.create_product(price="12.50")
        settings = {
            "mobile_money_provider": "MTN Mobile Money",
            "mobile_money_number": "024 000 0000",
            "mobile_money_account_name": "21 iHub",
            "mobile_money_instructions": "Use the order reference.",
            "cash_on_pickup": True,
        }
        self.request_json(
            "/api/admin/settings",
            settings,
            {"Cookie": cookie, "Content-Type": "application/json"},
            "POST",
        )
        _, options = self.request_json("/api/payment-options")
        self.assertTrue(options["mobile_money"])
        self.assertTrue(options["cash_on_pickup"])

        with server.database() as connection:
            product_id = connection.execute("SELECT id FROM products").fetchone()["id"]
        order_payload = {
            "items": [{"id": product_id, "quantity": 2, "price": 0.01}],
            "customer": {"name": "Customer", "phone": "0240000000", "email": "", "address": "Accra"},
        }
        _, momo_order = self.request_json(
            "/api/orders",
            {**order_payload, "payment_method": "mobile_money"},
            {"Content-Type": "application/json"},
            "POST",
        )
        self.assertEqual(momo_order["amount"], "25.00")
        self.assertEqual(momo_order["mobile_money"]["number"], settings["mobile_money_number"])

        _, pickup_order = self.request_json(
            "/api/orders",
            {
                "items": order_payload["items"],
                "customer": {"name": "Customer", "phone": "0240000000", "email": "", "address": ""},
                "payment_method": "cash_on_pickup",
            },
            {"Content-Type": "application/json"},
            "POST",
        )
        self.assertEqual(pickup_order["payment_method"], "cash_on_pickup")

        _, orders = self.request_json("/api/admin/orders", headers={"Cookie": cookie})
        self.assertEqual(len(orders["orders"]), 2)
        reference = momo_order["reference"]
        self.request_json(
            f"/api/admin/orders/{reference}/status",
            {"status": "paid"},
            {"Cookie": cookie, "Content-Type": "application/json"},
            "POST",
        )
        self.request_json(
            f"/api/admin/orders/{pickup_order['reference']}/status",
            {"status": "cancelled"},
            {"Cookie": cookie, "Content-Type": "application/json"},
            "POST",
        )
        with self.assertRaises(HTTPError) as error:
            self.request_json(
                f"/api/admin/orders/{pickup_order['reference']}/status",
                {"status": "collected"},
                {"Cookie": cookie, "Content-Type": "application/json"},
                "POST",
            )
        self.assertEqual(error.exception.code, 400)

    def test_payment_is_rejected_when_paystack_is_not_configured(self):
        os.environ["PAYSTACK_SECRET_KEY"] = ""
        request = Request(
            self.base_url + "/api/payments/initialize",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(HTTPError) as error:
            urlopen(request, timeout=3)
        self.assertEqual(error.exception.code, 503)

    def test_price_requires_positive_amount_with_at_most_two_decimals(self):
        self.assertEqual(server.price_to_minor("12.50"), 1250)
        for value in ("0", "-1", "1.001", "NaN"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                server.price_to_minor(value)


if __name__ == "__main__":
    unittest.main()

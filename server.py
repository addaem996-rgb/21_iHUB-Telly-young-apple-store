from __future__ import annotations

import base64
import binascii
from contextlib import contextmanager
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import uuid
from decimal import Decimal, InvalidOperation
from email.utils import parseaddr
from http.cookies import CookieError, SimpleCookie
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Generator
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parent
DATABASE = Path(os.environ.get("STORE_DATABASE", ROOT / "store.sqlite3"))
PAYSTACK_API = "https://api.paystack.co"
CURRENCY = "GHS"
MAX_REQUEST_BYTES = 4 * 1024 * 1024
MAX_IMAGE_BYTES = 2 * 1024 * 1024
SESSION_LIFETIME = 8 * 60 * 60
PASSWORD_HASH_ITERATIONS = 600_000
IMAGE_DATA_URL = re.compile(r"^data:image/(?:png|jpeg|webp|gif);base64,")
SESSION_LOCK = threading.Lock()
ADMIN_SESSIONS: dict[str, float] = {}
LOGIN_FAILURES: dict[str, list[float]] = {}


class GatewayError(Exception):
    pass


def connect_database() -> sqlite3.Connection:
    connection = sqlite3.connect(DATABASE, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


@contextmanager
def database() -> Generator[sqlite3.Connection, None, None]:
    connection = connect_database()
    try:
        with connection:
            yield connection
    finally:
        connection.close()


def initialize_database() -> None:
    DATABASE.parent.mkdir(parents=True, exist_ok=True)
    with database() as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS products (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                category TEXT NOT NULL,
                description TEXT NOT NULL,
                price_minor INTEGER NOT NULL CHECK (price_minor > 0),
                image TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS orders (
                reference TEXT PRIMARY KEY,
                email TEXT NOT NULL,
                customer_json TEXT NOT NULL,
                items_json TEXT NOT NULL,
                amount_minor INTEGER NOT NULL CHECK (amount_minor > 0),
                currency TEXT NOT NULL,
                payment_method TEXT NOT NULL DEFAULT 'paystack',
                status TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS store_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS admin_users (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                email TEXT NOT NULL UNIQUE,
                password_salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS admin_setup (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                token_hash TEXT NOT NULL
            );
            """
        )
        order_columns = {
            row["name"] for row in connection.execute("PRAGMA table_info(orders)").fetchall()
        }
        if "payment_method" not in order_columns:
            connection.execute(
                "ALTER TABLE orders ADD COLUMN payment_method TEXT NOT NULL DEFAULT 'paystack'"
            )


def ensure_first_admin_setup() -> None:
    provided_token = os.environ.get("ADMIN_SETUP_TOKEN", "")
    if provided_token and len(provided_token) < 24:
        raise RuntimeError("ADMIN_SETUP_TOKEN must be at least 24 characters.")
    created_token = ""
    with database() as connection:
        connection.execute("BEGIN IMMEDIATE")
        admin = connection.execute("SELECT id FROM admin_users WHERE id = 1").fetchone()
        setup = connection.execute("SELECT id FROM admin_setup WHERE id = 1").fetchone()
        if admin:
            connection.execute("DELETE FROM admin_setup WHERE id = 1")
        elif provided_token:
            token_hash = hashlib.sha256(provided_token.encode("utf-8")).hexdigest()
            connection.execute(
                "INSERT INTO admin_setup (id, token_hash) VALUES (1, ?) "
                "ON CONFLICT(id) DO UPDATE SET token_hash = excluded.token_hash",
                (token_hash,),
            )
        elif not setup:
            created_token = provided_token or secrets.token_urlsafe(32)
            token_hash = hashlib.sha256(created_token.encode("utf-8")).hexdigest()
            connection.execute(
                "INSERT INTO admin_setup (id, token_hash) VALUES (1, ?)",
                (token_hash,),
            )
    if created_token and not provided_token:
        print("One-time first-admin setup token (enter it in Admin login):")
        print(created_token)


def hash_admin_password(password: str, salt: bytes | None = None) -> tuple[str, str]:
    salt_bytes = salt or secrets.token_bytes(16)
    password_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt_bytes, PASSWORD_HASH_ITERATIONS
    ).hex()
    return salt_bytes.hex(), password_hash


def admin_is_configured() -> bool:
    with database() as connection:
        return connection.execute("SELECT 1 FROM admin_users WHERE id = 1").fetchone() is not None


def store_settings() -> dict[str, Any]:
    with database() as connection:
        rows = connection.execute("SELECT key, value FROM store_settings").fetchall()
    settings = {row["key"]: row["value"] for row in rows}
    return {
        "mobile_money_provider": settings.get("mobile_money_provider", ""),
        "mobile_money_number": settings.get("mobile_money_number", ""),
        "mobile_money_account_name": settings.get("mobile_money_account_name", ""),
        "mobile_money_instructions": settings.get("mobile_money_instructions", ""),
        "cash_on_pickup": settings.get("cash_on_pickup", "true") == "true",
    }


def create_order(payload: dict[str, Any], payment_method: str, initial_status: str, require_email: bool) -> dict[str, Any]:
    customer = payload.get("customer")
    items = payload.get("items")
    if not isinstance(customer, dict) or not isinstance(items, list) or not items:
        raise ValueError("Your order or customer details are incomplete.")
    name = str(customer.get("name", "")).strip()
    phone = str(customer.get("phone", "")).strip()
    address = str(customer.get("address", "")).strip()
    email = str(customer.get("email", "")).strip()
    if not name or len(name) > 120 or not phone or len(phone) > 40:
        raise ValueError("Enter a valid name and phone number.")
    if payment_method != "cash_on_pickup" and (not address or len(address) > 500):
        raise ValueError("Enter a valid delivery address.")
    if require_email and (parseaddr(email)[1] != email or "@" not in email):
        raise ValueError("Enter a valid email address for your Paystack receipt.")
    if email and (parseaddr(email)[1] != email or "@" not in email):
        raise ValueError("Enter a valid email address.")

    quantities: dict[str, int] = {}
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("Your cart contains an invalid item.")
        product_id = str(item.get("id", ""))
        quantity = item.get("quantity")
        if not re.fullmatch(r"[a-f0-9]{32}", product_id) or isinstance(quantity, bool) or not isinstance(quantity, int) or not 1 <= quantity <= 20:
            raise ValueError("Your cart contains an invalid product or quantity.")
        quantities[product_id] = quantities.get(product_id, 0) + quantity
        if quantities[product_id] > 20:
            raise ValueError("A product quantity cannot exceed 20.")

    order_items: list[dict[str, Any]] = []
    total_minor = 0
    with database() as connection:
        for product_id, quantity in quantities.items():
            product = connection.execute(
                "SELECT id, name, price_minor FROM products WHERE id = ?", (product_id,)
            ).fetchone()
            if product is None:
                raise ValueError("A product in your cart is no longer available.")
            line_total = product["price_minor"] * quantity
            total_minor += line_total
            order_items.append(
                {"id": product["id"], "name": product["name"], "quantity": quantity, "line_total_minor": line_total}
            )
        reference = "IHUB" + secrets.token_hex(12).upper()
        connection.execute(
            """INSERT INTO orders
            (reference, email, customer_json, items_json, amount_minor, currency, payment_method, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                reference,
                email,
                json.dumps({"name": name, "phone": phone, "address": address}),
                json.dumps(order_items),
                total_minor,
                CURRENCY,
                payment_method,
                initial_status,
            ),
        )
    return {
        "reference": reference,
        "amount_minor": total_minor,
        "email": email,
        "customer": {"name": name, "phone": phone, "address": address},
        "items": order_items,
        "currency": CURRENCY,
    }


def price_to_minor(value: Any) -> int:
    try:
        price = Decimal(str(value))
    except (InvalidOperation, ValueError):
        raise ValueError("Enter a valid product price.") from None
    if not price.is_finite() or price <= 0 or price != price.quantize(Decimal("0.01")):
        raise ValueError("Price must be greater than zero and have no more than two decimal places.")
    return int(price * 100)


def public_product(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "name": row["name"],
        "category": row["category"],
        "description": row["description"],
        "price": f'{row["price_minor"] / 100:.2f}',
        "image": row["image"],
    }


def paystack_request(path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    secret_key = os.environ.get("PAYSTACK_SECRET_KEY", "").strip()
    if not secret_key:
        raise GatewayError("Paystack is not configured on the server.")
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    request = Request(
        PAYSTACK_API + path,
        data=data,
        headers={
            "Authorization": f"Bearer {secret_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST" if data is not None else "GET",
    )
    try:
        with urlopen(request, timeout=20) as response:
            result = json.loads(response.read().decode("utf-8"))
    except HTTPError as error:
        raise GatewayError(f"Paystack returned HTTP {error.code}.") from None
    except (URLError, TimeoutError):
        raise GatewayError("Could not reach Paystack. Please try again.") from None
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise GatewayError("Paystack returned an invalid response.") from None
    if not isinstance(result, dict) or result.get("status") is not True:
        message = result.get("message", "Paystack could not process the request.") if isinstance(result, dict) else ""
        raise GatewayError(str(message))
    return result


class StoreHandler(SimpleHTTPRequestHandler):
    extensions_map = {
        **SimpleHTTPRequestHandler.extensions_map,
        ".webmanifest": "application/manifest+json",
    }

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def _json(self, status: int, payload: dict[str, Any], headers: dict[str, str] | None = None) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict[str, Any]:
        try:
            size = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ValueError("Invalid request size.") from None
        if size <= 0 or size > MAX_REQUEST_BYTES:
            raise ValueError("Request body is empty or too large.")
        try:
            payload = json.loads(self.rfile.read(size).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ValueError("Request body must be valid JSON.") from None
        if not isinstance(payload, dict):
            raise ValueError("Request body must be a JSON object.")
        return payload

    def _admin_authorized(self) -> bool:
        token = self._session_token()
        if not token:
            self._json(401, {"error": "Sign in to manage the store."})
            return False
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        now = time.time()
        with SESSION_LOCK:
            expires_at = ADMIN_SESSIONS.get(digest)
            if expires_at is None or expires_at <= now:
                ADMIN_SESSIONS.pop(digest, None)
                self._json(401, {"error": "Your admin session expired. Please sign in again."})
                return False
        return True

    def _session_token(self) -> str:
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except CookieError:
            return ""
        session_cookie = cookie.get("21ihub_admin")
        return session_cookie.value if session_cookie else ""

    def _secure_cookie(self) -> bool:
        configured_url = urlsplit(os.environ.get("PUBLIC_BASE_URL", ""))
        return configured_url.scheme == "https"

    def _login_rate_limit(self, remote_address: str) -> bool:
        now = time.time()
        with SESSION_LOCK:
            recent_failures = [when for when in LOGIN_FAILURES.get(remote_address, []) if when > now - 300]
            LOGIN_FAILURES[remote_address] = recent_failures
            return len(recent_failures) < 5

    def _record_login_failure(self, remote_address: str) -> None:
        with SESSION_LOCK:
            LOGIN_FAILURES.setdefault(remote_address, []).append(time.time())

    def _issue_admin_session(self) -> None:
        now = time.time()
        session_token = secrets.token_urlsafe(32)
        with SESSION_LOCK:
            for digest, expires_at in list(ADMIN_SESSIONS.items()):
                if expires_at <= now:
                    ADMIN_SESSIONS.pop(digest, None)
            ADMIN_SESSIONS[hashlib.sha256(session_token.encode("utf-8")).hexdigest()] = now + SESSION_LIFETIME
        cookie = f"21ihub_admin={session_token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_LIFETIME}"
        if self._secure_cookie():
            cookie += "; Secure"
        self._json(200, {"ok": True}, {"Set-Cookie": cookie})

    def _admin_signup(self) -> None:
        remote_address = self.client_address[0]
        if not self._login_rate_limit(remote_address):
            self._json(429, {"error": "Too many sign-up attempts. Wait five minutes and try again."})
            return
        try:
            payload = self._read_json()
            email = str(payload.get("email", "")).strip().lower()
            password = str(payload.get("password", ""))
            setup_token = str(payload.get("setup_token", ""))
            if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email) or len(email) > 254:
                raise ValueError("Enter a valid email address.")
            if len(password) < 12 or len(password) > 128:
                raise ValueError("Use a password between 12 and 128 characters.")
            if not setup_token or len(setup_token) > 256:
                raise ValueError("Enter the one-time setup token shown by the server.")
        except ValueError as error:
            self._json(400, {"error": str(error)})
            return

        with database() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if connection.execute("SELECT 1 FROM admin_users WHERE id = 1").fetchone():
                self._json(409, {"error": "The first admin account already exists. Sign in instead."})
                return
            setup = connection.execute(
                "SELECT token_hash FROM admin_setup WHERE id = 1"
            ).fetchone()
            supplied_hash = hashlib.sha256(setup_token.encode("utf-8")).hexdigest()
            if not setup or not hmac.compare_digest(supplied_hash, setup["token_hash"]):
                self._record_login_failure(remote_address)
                self._json(401, {"error": "The one-time setup token is incorrect."})
                return
            salt, password_hash = hash_admin_password(password)
            connection.execute(
                "INSERT INTO admin_users (id, email, password_salt, password_hash) VALUES (1, ?, ?, ?)",
                (email, salt, password_hash),
            )
            connection.execute("DELETE FROM admin_setup WHERE id = 1")
        with SESSION_LOCK:
            LOGIN_FAILURES.pop(remote_address, None)
        self._issue_admin_session()

    def _admin_login(self) -> None:
        remote_address = self.client_address[0]
        if not self._login_rate_limit(remote_address):
            self._json(429, {"error": "Too many sign-in attempts. Wait five minutes and try again."})
            return
        try:
            payload = self._read_json()
            email = str(payload.get("email", "")).strip().lower()
            password = str(payload.get("password", ""))
        except ValueError as error:
            self._json(400, {"error": str(error)})
            return
        with database() as connection:
            admin = connection.execute(
                "SELECT email, password_salt, password_hash FROM admin_users WHERE id = 1"
            ).fetchone()
        salt = bytes.fromhex(admin["password_salt"]) if admin else bytes(16)
        _, supplied_hash = hash_admin_password(password, salt)
        authenticated = (
            admin is not None
            and re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email) is not None
            and hmac.compare_digest(supplied_hash, admin["password_hash"])
            and email == admin["email"]
        )
        if not authenticated:
            self._record_login_failure(remote_address)
            self._json(401, {"error": "The admin password is incorrect."})
            return
        with SESSION_LOCK:
            LOGIN_FAILURES.pop(remote_address, None)
        self._issue_admin_session()

    def _admin_session(self) -> None:
        authenticated = self._admin_authorized_silent()
        response = {"authenticated": authenticated, "configured": admin_is_configured()}
        if authenticated:
            response["paystack_configured"] = bool(os.environ.get("PAYSTACK_SECRET_KEY", "").strip())
        self._json(200, response)

    def _admin_authorized_silent(self) -> bool:
        token = self._session_token()
        if not token:
            return False
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        now = time.time()
        with SESSION_LOCK:
            expires_at = ADMIN_SESSIONS.get(digest)
            if expires_at is None or expires_at <= now:
                ADMIN_SESSIONS.pop(digest, None)
                return False
        return True

    def _admin_logout(self) -> None:
        token = self._session_token()
        if token:
            digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
            with SESSION_LOCK:
                ADMIN_SESSIONS.pop(digest, None)
        cookie = "21ihub_admin=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
        if self._secure_cookie():
            cookie += "; Secure"
        self._json(200, {"ok": True}, {"Set-Cookie": cookie})

    def do_GET(self) -> None:
        path = urlsplit(self.path)
        if path.path == "/api/products":
            with database() as connection:
                products = connection.execute(
                    "SELECT id, name, category, description, price_minor, image FROM products ORDER BY rowid DESC"
                ).fetchall()
            self._json(200, {"products": [public_product(row) for row in products], "currency": CURRENCY})
            return
        if path.path == "/api/payment-options":
            settings = store_settings()
            self._json(
                200,
                {
                    "paystack": bool(os.environ.get("PAYSTACK_SECRET_KEY", "").strip()),
                    "mobile_money": bool(settings["mobile_money_number"]),
                    "mobile_money_provider": settings["mobile_money_provider"],
                    "mobile_money_number": settings["mobile_money_number"],
                    "mobile_money_account_name": settings["mobile_money_account_name"],
                    "mobile_money_instructions": settings["mobile_money_instructions"],
                    "cash_on_pickup": settings["cash_on_pickup"],
                },
            )
            return
        if path.path == "/api/admin/session":
            self._admin_session()
            return
        if path.path == "/api/admin/settings":
            if not self._admin_authorized():
                return
            self._json(200, store_settings())
            return
        if path.path == "/api/admin/orders":
            if not self._admin_authorized():
                return
            self._admin_orders()
            return
        if path.path == "/payment-return":
            self._handle_payment_return(parse_qs(path.query).get("reference", [""])[0])
            return
        super().do_GET()

    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        if path == "/api/admin/login":
            self._admin_login()
        elif path == "/api/admin/signup":
            self._admin_signup()
        elif path == "/api/admin/logout":
            self._admin_logout()
        elif path == "/api/admin/settings":
            self._save_admin_settings()
        elif re.fullmatch(r"/api/admin/orders/[A-Za-z0-9_-]+/status", path):
            self._update_order_status(path.split("/")[-2])
        elif path == "/api/orders":
            self._create_manual_order()
        elif path == "/api/products":
            self._create_product()
        elif path == "/api/payments/initialize":
            self._initialize_payment()
        else:
            self._json(404, {"error": "Route not found."})

    def do_DELETE(self) -> None:
        match = re.fullmatch(r"/api/products/([A-Za-z0-9_-]+)", urlsplit(self.path).path)
        if not match:
            self._json(404, {"error": "Route not found."})
            return
        if not self._admin_authorized():
            return
        with database() as connection:
            cursor = connection.execute("DELETE FROM products WHERE id = ?", (match.group(1),))
        if cursor.rowcount == 0:
            self._json(404, {"error": "Product not found."})
            return
        self._json(200, {"ok": True})

    def _admin_orders(self) -> None:
        with database() as connection:
            rows = connection.execute(
                """SELECT reference, email, customer_json, items_json, amount_minor,
                currency, payment_method, status, created_at
                FROM orders ORDER BY created_at DESC LIMIT 100"""
            ).fetchall()
        orders = []
        for row in rows:
            customer = json.loads(row["customer_json"])
            orders.append(
                {
                    "reference": row["reference"],
                    "email": row["email"],
                    "customer": customer,
                    "items": json.loads(row["items_json"]),
                    "amount": f'{row["amount_minor"] / 100:.2f}',
                    "currency": row["currency"],
                    "payment_method": row["payment_method"],
                    "status": row["status"],
                    "created_at": row["created_at"],
                }
            )
        self._json(200, {"orders": orders})

    def _save_admin_settings(self) -> None:
        if not self._admin_authorized():
            return
        try:
            payload = self._read_json()
            provider = str(payload.get("mobile_money_provider", "")).strip()
            number = str(payload.get("mobile_money_number", "")).strip()
            account_name = str(payload.get("mobile_money_account_name", "")).strip()
            instructions = str(payload.get("mobile_money_instructions", "")).strip()
            cash_on_pickup = payload.get("cash_on_pickup")
            if len(provider) > 40 or len(number) > 40 or len(account_name) > 100 or len(instructions) > 500:
                raise ValueError("A payment setting is too long.")
            if number and (not re.fullmatch(r"[0-9+() \-]{6,40}", number) or not provider or not account_name):
                raise ValueError("Enter a valid Mobile Money provider, number, and account name.")
            if not isinstance(cash_on_pickup, bool):
                raise ValueError("Choose whether cash on pickup is available.")
            values = {
                "mobile_money_provider": provider,
                "mobile_money_number": number,
                "mobile_money_account_name": account_name,
                "mobile_money_instructions": instructions,
                "cash_on_pickup": "true" if cash_on_pickup else "false",
            }
            with database() as connection:
                connection.executemany(
                    "INSERT INTO store_settings (key, value) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    values.items(),
                )
            self._json(200, {"ok": True, **store_settings()})
        except ValueError as error:
            self._json(400, {"error": str(error)})

    def _create_manual_order(self) -> None:
        try:
            payload = self._read_json()
            method = payload.get("payment_method")
            settings = store_settings()
            if method == "mobile_money":
                if not settings["mobile_money_number"]:
                    raise ValueError("Mobile Money is not configured. Choose another payment method.")
                status = "awaiting_mobile_money"
            elif method == "cash_on_pickup":
                if not settings["cash_on_pickup"]:
                    raise ValueError("Cash on pickup is not available.")
                status = "cash_on_pickup"
            else:
                raise ValueError("Choose Mobile Money or cash on pickup.")
            order = create_order(payload, method, status, require_email=False)
            self._json(
                201,
                {
                    "reference": order["reference"],
                    "amount": f'{order["amount_minor"] / 100:.2f}',
                    "currency": order["currency"],
                    "payment_method": method,
                    "mobile_money": {
                        "provider": settings["mobile_money_provider"],
                        "number": settings["mobile_money_number"],
                        "account_name": settings["mobile_money_account_name"],
                        "instructions": settings["mobile_money_instructions"],
                    } if method == "mobile_money" else None,
                },
            )
        except ValueError as error:
            self._json(400, {"error": str(error)})

    def _update_order_status(self, reference: str) -> None:
        if not self._admin_authorized():
            return
        try:
            status = self._read_json().get("status")
            if status not in {"paid", "collected", "cancelled"}:
                raise ValueError("Choose a supported order status.")
            with database() as connection:
                order = connection.execute(
                    "SELECT payment_method, status FROM orders WHERE reference = ?", (reference,)
                ).fetchone()
                if order is None:
                    self._json(404, {"error": "Order not found."})
                    return
                allowed = {
                    "mobile_money": {"paid", "cancelled"},
                    "cash_on_pickup": {"collected", "cancelled"},
                    "paystack": {"cancelled"},
                }
                if status not in allowed.get(order["payment_method"], set()):
                    raise ValueError("That status is not valid for this payment method.")
                if order["status"] in {"paid", "collected", "cancelled"} and status != order["status"]:
                    raise ValueError("A completed order cannot be changed.")
                connection.execute("UPDATE orders SET status = ? WHERE reference = ?", (status, reference))
            self._json(200, {"ok": True})
        except ValueError as error:
            self._json(400, {"error": str(error)})

    def _create_product(self) -> None:
        if not self._admin_authorized():
            return
        try:
            payload = self._read_json()
            name = str(payload.get("name", "")).strip()
            category = str(payload.get("category", "")).strip()
            description = str(payload.get("description", "")).strip()
            price_minor = price_to_minor(payload.get("price"))
            image = str(payload.get("image", ""))
            if not name or len(name) > 70 or not category or len(category) > 30 or len(description) > 120:
                raise ValueError("Check the product name, category, and description.")
            if image:
                match = IMAGE_DATA_URL.match(image)
                if not match:
                    raise ValueError("Upload a PNG, JPEG, WebP, or GIF product image.")
                try:
                    image_bytes = base64.b64decode(image[match.end():], validate=True)
                except (binascii.Error, ValueError):
                    raise ValueError("The uploaded image is invalid.") from None
                if len(image_bytes) > MAX_IMAGE_BYTES:
                    raise ValueError("Product images must be 2 MB or smaller.")
            product_id = uuid.uuid4().hex
            with database() as connection:
                connection.execute(
                    "INSERT INTO products (id, name, category, description, price_minor, image) VALUES (?, ?, ?, ?, ?, ?)",
                    (product_id, name, category, description, price_minor, image),
                )
                row = connection.execute(
                    "SELECT id, name, category, description, price_minor, image FROM products WHERE id = ?",
                    (product_id,),
                ).fetchone()
            self._json(201, {"product": public_product(row)})
        except ValueError as error:
            self._json(400, {"error": str(error)})

    def _initialize_payment(self) -> None:
        try:
            if not os.environ.get("PAYSTACK_SECRET_KEY", "").strip():
                raise GatewayError("Paystack is not configured on the server.")
            public_base_url = os.environ.get("PUBLIC_BASE_URL", "").rstrip("/")
            parsed_base_url = urlsplit(public_base_url)
            if parsed_base_url.scheme not in {"https", "http"} or not parsed_base_url.netloc:
                raise GatewayError("Set PUBLIC_BASE_URL to the public HTTPS address of this store.")
            if parsed_base_url.scheme != "https" and parsed_base_url.hostname not in {"localhost", "127.0.0.1"}:
                raise GatewayError("Payment checkout must use HTTPS.")
            payload = self._read_json()
            customer = payload.get("customer")
            items = payload.get("items")
            if not isinstance(customer, dict) or not isinstance(items, list) or not items:
                raise ValueError("Your order or customer details are incomplete.")
            name = str(customer.get("name", "")).strip()
            phone = str(customer.get("phone", "")).strip()
            address = str(customer.get("address", "")).strip()
            email = str(customer.get("email", "")).strip()
            if not name or len(name) > 120 or not phone or len(phone) > 40 or not address or len(address) > 500:
                raise ValueError("Enter a valid name, phone number, and delivery address.")
            if parseaddr(email)[1] != email or "@" not in email:
                raise ValueError("Enter a valid email address for your Paystack receipt.")

            quantities: dict[str, int] = {}
            for item in items:
                if not isinstance(item, dict):
                    raise ValueError("Your cart contains an invalid item.")
                product_id = str(item.get("id", ""))
                quantity = item.get("quantity")
                if not re.fullmatch(r"[a-f0-9]{32}", product_id) or isinstance(quantity, bool) or not isinstance(quantity, int) or not 1 <= quantity <= 20:
                    raise ValueError("Your cart contains an invalid product or quantity.")
                quantities[product_id] = quantities.get(product_id, 0) + quantity
                if quantities[product_id] > 20:
                    raise ValueError("A product quantity cannot exceed 20.")

            order_items: list[dict[str, Any]] = []
            total_minor = 0
            with database() as connection:
                for product_id, quantity in quantities.items():
                    product = connection.execute(
                        "SELECT id, name, price_minor FROM products WHERE id = ?", (product_id,)
                    ).fetchone()
                    if product is None:
                        raise ValueError("A product in your cart is no longer available.")
                    line_total = product["price_minor"] * quantity
                    total_minor += line_total
                    order_items.append(
                        {"id": product["id"], "name": product["name"], "quantity": quantity, "line_total_minor": line_total}
                    )

                reference = "IHUB" + secrets.token_hex(12).upper()
                connection.execute(
                    """INSERT INTO orders
                    (reference, email, customer_json, items_json, amount_minor, currency, status)
                    VALUES (?, ?, ?, ?, ?, ?, 'initializing')""",
                    (
                        reference,
                        email,
                        json.dumps({"name": name, "phone": phone, "address": address}),
                        json.dumps(order_items),
                        total_minor,
                        CURRENCY,
                    ),
                )

            try:
                response = paystack_request(
                    "/transaction/initialize",
                    {
                        "email": email,
                        "amount": total_minor,
                        "currency": CURRENCY,
                        "reference": reference,
                        "callback_url": public_base_url + "/payment-return",
                        "metadata": {
                            "order_reference": reference,
                            "customer_name": name,
                            "customer_phone": phone,
                        },
                    },
                )
            except GatewayError:
                with database() as connection:
                    connection.execute("UPDATE orders SET status = 'initialization_failed' WHERE reference = ?", (reference,))
                raise
            data = response.get("data")
            authorization_url = data.get("authorization_url") if isinstance(data, dict) else None
            checkout_url = urlsplit(str(authorization_url or ""))
            if checkout_url.scheme != "https" or not checkout_url.hostname or not checkout_url.hostname.endswith(".paystack.com"):
                raise GatewayError("Paystack did not return a valid secure checkout URL.")
            with database() as connection:
                connection.execute("UPDATE orders SET status = 'pending' WHERE reference = ?", (reference,))
            self._json(200, {"authorization_url": authorization_url, "reference": reference})
        except ValueError as error:
            self._json(400, {"error": str(error)})
        except GatewayError as error:
            self._json(503, {"error": str(error)})

    def _handle_payment_return(self, reference: str) -> None:
        if not reference or len(reference) > 80:
            self._redirect_payment_status("failed")
            return
        try:
            with database() as connection:
                order = connection.execute(
                    "SELECT amount_minor, currency, status FROM orders WHERE reference = ?", (reference,)
                ).fetchone()
            if order is None:
                self._redirect_payment_status("failed")
                return
            if order["status"] == "paid":
                self._redirect_payment_status("success")
                return
            result = paystack_request("/transaction/verify/" + reference)
            transaction = result.get("data")
            if not isinstance(transaction, dict) or transaction.get("reference") != reference:
                raise GatewayError("Paystack returned an invalid payment reference.")
            if transaction.get("status") == "success":
                if transaction.get("amount") != order["amount_minor"] or transaction.get("currency") != order["currency"]:
                    with database() as connection:
                        connection.execute("UPDATE orders SET status = 'review' WHERE reference = ?", (reference,))
                    self._redirect_payment_status("review")
                    return
                with database() as connection:
                    connection.execute("UPDATE orders SET status = 'paid' WHERE reference = ?", (reference,))
                self._redirect_payment_status("success")
                return
            self._redirect_payment_status("failed")
        except GatewayError:
            self._redirect_payment_status("pending")

    def _redirect_payment_status(self, status: str) -> None:
        target = "/?" + urlencode({"payment": status})
        self.send_response(303)
        self.send_header("Location", target)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def log_message(self, format_string: str, *args: Any) -> None:
        print("%s - %s" % (self.address_string(), format_string % args))


def main() -> None:
    initialize_database()
    ensure_first_admin_setup()
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8765"))
    server = ThreadingHTTPServer((host, port), StoreHandler)
    print(f"21_iHub server listening at http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping 21_iHub server.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

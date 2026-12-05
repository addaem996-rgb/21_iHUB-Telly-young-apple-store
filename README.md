# 21_iHub store

The store uses a small Python standard-library server for shared products,
protected admin sessions, and orders. Paystack amounts are calculated from
server-stored product prices; the browser never chooses the amount to charge.

## Run locally

From PowerShell in this folder:

```powershell
$env:PUBLIC_BASE_URL = "http://127.0.0.1:8765"
# Optional: set a private token before first startup; otherwise use the generated console token.
# $env:ADMIN_SETUP_TOKEN = "paste-a-private-random-token-here"
# Optional: add a Paystack test key to enable Paystack checkout.
$env:PAYSTACK_SECRET_KEY = "sk_test_your_paystack_secret_key"
python server.py
```

Open `http://127.0.0.1:8765`. On first startup, the server prints a one-time
admin setup token unless `ADMIN_SETUP_TOKEN` was configured. Keep it private.
Use **Admin login** to create the first admin account with an email and a
12–128 character password. The token can only be used once; later visits use
that email and password to sign in. The password is stored as a salted PBKDF2
hash, not as plain text. Add products and manage orders from the protected
dashboard.
If the generated token is lost before signup, set a private `ADMIN_SETUP_TOKEN`
and restart the server to replace it.

Use a Paystack **test** secret key while testing. If you have not created a
Paystack account, use the dashboard's account link. After signup, configure the
secret key in the server environment, never in the browser.

Mobile Money and cash-on-pickup orders are also supported. Set the Mobile Money
provider, merchant number, and account name in the dashboard. These payment
details are shown publicly to customers. The store admin must confirm Mobile
Money transfers manually; cash-on-pickup orders remain unpaid until collected.
Cash on pickup is enabled by default and can be turned off in the dashboard.
If there is no Paystack secret key configured, customers still see the available
Mobile Money and cash-on-pickup options; Paystack is hidden until configured.

## Deploy and accept live payments

- Deploy `server.py` and the site together, with persistent storage for
  `store.sqlite3`.
- Set `PUBLIC_BASE_URL` and any optional `ADMIN_SETUP_TOKEN` or
  `PAYSTACK_SECRET_KEY` in the hosting provider's secret/environment settings.
  Use a Paystack live secret key only in the server environment; never put it
  in `index.html`.
- Set `PUBLIC_BASE_URL` to the public HTTPS origin of the store. Serve the
  application over HTTPS.
- If you set `ADMIN_SETUP_TOKEN`, use a private value of at least 24 characters.
  Otherwise copy the generated token from private server logs during first
  setup. Keep server logs private until the first admin account is created.

The server initializes Paystack transactions in GHS using prices looked up
from its SQLite catalog, then verifies the returned reference, amount, and
currency server-side. The Paystack payment does not include delivery fees.
Admin sessions use HttpOnly, SameSite cookies, expire after eight hours, and
are rate-limited at login. Configure the HTTPS public URL in production so the
session cookie is also marked Secure. The admin setup token is deleted after
the first account is registered.

Run the backend tests with:

```powershell
python -m unittest -v test_server
```

# CLIPPJET Backend — real production files

This is the real backend for **CLIPPJET** (double P). Nothing here is simulated:
accounts, free tries, coins, plans, Admin control and NOWPayments crypto payments
all run server-side in a Cloudflare Worker with a Cloudflare D1 database.

The code is complete. What only you can supply are the keys from your own accounts
(Cloudflare, NOWPayments, Backblaze B2, Fish Audio, and your downloader extraction
provider). Until a key is set, that feature answers with a clear "not configured"
error — it never fakes a result, a payment, or a user.

## What is in this zip

| File | Purpose |
| --- | --- |
| `src/worker.js` | The whole API: auth, tools, downloads, NOWPayments, B2, Fish Audio, Admin |
| `src/default-settings.json` | Default Admin-controlled settings (prices, coin costs, free tries, 46 services, ads, currencies) |
| `schema.sql` | D1 tables + the default settings seed. Safe to re-run; it never overwrites Admin changes |
| `wrangler.toml` | Worker config: D1 binding, routes, public vars |
| `.dev.vars.example` | Local secret names only — no values |
| `package.json` | `npm run` shortcuts for Wrangler |

The front file (`index.html`) and Admin file (`admin.html`) are separate. They are
deployed on Cloudflare Pages on the **same domain** as this API, and they call
`/api/*`. Same-origin matters: the login cookie is `HttpOnly; Secure; SameSite=Lax`
and every mutation needs the CSRF token returned by sign-in / `GET /api/me`.

## How Admin controls the front

Admin edits one settings object stored in D1 (`PUT /api/admin/settings`). The front
reads `GET /api/settings` and renders from it: site name, announcement, maintenance
mode, registration open/closed, hero text, plan prices/durations/bonus coins/badges/
features, coin pack prices, coin costs, free tries (count, reset hours, max minutes,
max MB, max free quality, watermark), referral rewards, all 46 services
(enabled/paused, FREE TRY / COIN / PREMIUM, coin cost, free-eligible), ad slots and
ad code, and NOWPayments currencies/sandbox/minimum. Change a price in Admin and the
front pricing **and** the NOWPayments invoice amount change with it — invoice prices
are read from D1 on the server, never from the browser.

Default prices in the seed (change them in Admin before launch): 7 Days $4.99,
1 Month $9.99, 6 Months $39.99, 1 Year $69.99; coin packs 100/$2.99, 300/$7.99,
1,000/$19.99, 3,000/$49.99. Defaults also include 3 free tries per 24 hours,
referral +5 coins/+2 tries for both users, and coin costs: voice 10 per 100
characters, separate voice 15, remove watermark 10, subtitles 8, speech to text 8,
background removal 5, basic services 2–5.

## Deploy, step by step

You need Node.js 18+ and a Cloudflare account with your domain added.

```bash
npm install
npx wrangler login
```

### 1. Create the D1 database and apply the schema

```bash
npx wrangler d1 create clippjet-db
```

Copy the `database_id` it prints into `wrangler.toml` (replace
`REPLACE_WITH_YOUR_D1_DATABASE_ID`), then:

```bash
npm run db:schema
```

### 2. Set your domain in wrangler.toml

Set `PUBLIC_BASE_URL` and `ALLOWED_ORIGIN` to `https://yourdomain.com`, and
uncomment the `routes` block with your real domain so this Worker owns
`yourdomain.com/api/*`.

### 3. Set secrets (your keys, from your accounts)

Run each command and paste the value when asked. Secrets never go in code,
in `wrangler.toml`, or in the browser.

```bash
npx wrangler secret put NOWPAYMENTS_API_KEY      # NOWPayments dashboard -> API keys
npx wrangler secret put NOWPAYMENTS_IPN_SECRET   # NOWPayments dashboard -> IPN secret
npx wrangler secret put SETUP_TOKEN              # invent a long random string, used once below
npx wrangler secret put B2_KEY_ID                # Backblaze B2 application key ID
npx wrangler secret put B2_APPLICATION_KEY       # Backblaze B2 application key
npx wrangler secret put B2_BUCKET                # your B2 bucket name
npx wrangler secret put B2_ENDPOINT              # e.g. https://s3.us-west-004.backblazeb2.com
npx wrangler secret put FISH_AUDIO_API_KEY       # Fish Audio API key
npx wrangler secret put EXTRACTION_API_URL       # your downloader extraction endpoint
npx wrangler secret put EXTRACTION_API_KEY       # only if that endpoint needs a key
```

Optional, for password-reset email via Resend:

```bash
npx wrangler secret put RESEND_API_KEY
npx wrangler secret put EMAIL_FROM               # e.g. CLIPPJET <no-reply@yourdomain.com>
```

Without email configured, "forgot password" still answers safely and Admin can
reset a user's password from the users screen.

### 4. Deploy the Worker and the Pages front

```bash
npm run deploy
```

Deploy `index.html` + `admin.html` to Cloudflare Pages on the same domain.
Check the API is alive: open `https://yourdomain.com/api/health` — it should
answer `{"ok":true,"service":"CLIPPJET API"}`.

### 5. Create your first admin (once), then close setup

```bash
curl -X POST https://yourdomain.com/api/setup/admin \
  -H "content-type: application/json" \
  -H "x-setup-token: YOUR_SETUP_TOKEN" \
  -d '{"email":"you@yourdomain.com","password":"a-strong-password","name":"Admin"}'
```

This only works while no admin exists. Immediately after, remove the setup token:

```bash
npx wrangler secret delete SETUP_TOKEN
```

Then sign in at `https://yourdomain.com/admin.html`. Every `/api/admin/*` route
requires a signed-in user whose role is `admin` in D1 — there is no passcode in
the browser and no back door.

### 6. NOWPayments IPN URL

In your NOWPayments dashboard, set the IPN callback URL to:

```
https://yourdomain.com/api/payments/nowpayments/ipn
```

The Worker also sends this URL with every invoice it creates. Payments activate
only when NOWPayments calls this URL with a valid `x-nowpayments-sig` signature
(HMAC-SHA512 of the key-sorted JSON, checked with your IPN secret) and
`payment_status` is `finished`. `waiting / confirming / confirmed / sending` only
update the order status. Returning to the success page activates nothing, and a
duplicate IPN can never grant coins or Premium twice.

## Secrets and environment variables — complete list

| Name | Required | Where it comes from |
| --- | --- | --- |
| `NOWPAYMENTS_API_KEY` | Yes, for payments | Your NOWPayments account |
| `NOWPAYMENTS_IPN_SECRET` | Yes, for payments | Your NOWPayments account |
| `NOWPAYMENTS_SANDBOX` | No (`false` default) | `wrangler.toml` var; `true` = NOWPayments sandbox |
| `PUBLIC_BASE_URL` | Yes | Your site origin, in `wrangler.toml` |
| `ALLOWED_ORIGIN` | No | Only if the front is served from another origin |
| `SETUP_TOKEN` | Once | Invented by you; delete after creating the admin |
| `B2_KEY_ID` | Yes, for voice/profile/logo storage | Your Backblaze B2 account |
| `B2_APPLICATION_KEY` | Yes, same as above | Your Backblaze B2 account |
| `B2_BUCKET` | Yes, same as above | Your B2 bucket name |
| `B2_ENDPOINT` | Yes, same as above | Your B2 S3 endpoint, e.g. `https://s3.us-west-004.backblazeb2.com` |
| `B2_REGION` | No | Only if the region cannot be read from `B2_ENDPOINT` |
| `FISH_AUDIO_API_KEY` | Yes, for voice clone / text to voice | Your Fish Audio account |
| `FISH_AUDIO_MODEL` | No (`s3-pro-free` default) | Fish Audio model name |
| `FISH_AUDIO_API_BASE` | No (`https://api.fish.audio` default) | Fish Audio API base URL |
| `EXTRACTION_API_URL` | Yes, for downloads | Your extraction provider endpoint |
| `EXTRACTION_API_KEY` | If provider needs one | Your extraction provider |
| `RESEND_API_KEY` + `EMAIL_FROM` | No | Resend, for password-reset email |

No `SESSION_SECRET` is needed: session tokens are random, only their SHA-256 hash
is stored in D1, and CSRF tokens are derived from the session token itself.
Admin can check which integrations are configured (true/false only, never values)
at `GET /api/admin/integrations/status`.

## What you must supply from your own accounts

- **Cloudflare** — account, domain, Pages project for `index.html`/`admin.html`,
  this Worker, and the D1 database (free tier is enough to start).
- **NOWPayments** — account, API key, IPN secret, and your payout wallet set up
  inside NOWPayments. Crypto only: USDT TRC20/BEP20/ERC20, BTC, ETH, BNB, SOL,
  LTC, TRX are enabled by default and can be toggled in Admin settings.
- **Backblaze B2** — bucket + application key. B2 stores only fundamental files:
  voice clone samples, profile pictures, site logo/admin assets. User downloads
  and tool results are never stored on B2 or any server — they go straight to
  the user's phone, and history metadata stays in the browser.
- **Fish Audio** — API key for voice clone and text to voice (`s3-pro-free`).
- **Extraction provider** — the endpoint that turns a TikTok/Instagram/etc. link
  into downloadable formats. The Worker validates the platform host, then POSTs
  `{ "url": "...", "service_id": "..." }` to `EXTRACTION_API_URL` with your key
  as `Authorization: Bearer` and `x-api-key`, and returns the provider's JSON
  (title, thumbnail, author, duration, formats) to the front.

## Money and tries rules enforced on the server

- Register first: every tool/download/payment route requires a signed-in user.
- Free user: 3 free tries per 24 hours (Admin-editable), SD quality, max
  3 minutes / 50MB, watermark on free results. HD, no-watermark, bulk and other
  locked options return `402 premium_required` and do **not** consume a try.
- `POST /api/tools/authorize` reserves a try or coins; `POST /api/tools/complete`
  consumes them only after success. Failure or abandonment releases the
  reservation, so nobody pays coins for a failed job.
- Coin balance, plan, tries and referral rewards live in D1, never in
  `localStorage`. Every coin movement writes a `coin_ledger` row.
- Sessions auto-log-out after 2 minutes idle (Admin-editable in settings under
  `security.session_idle_minutes`). Passwords are PBKDF2-hashed with per-user
  salt. Sign-in attempts are rate-limited. Banned users lose their sessions.

## API reference

Public: `GET /api/health`, `GET /api/settings`,
`POST /api/auth/signup|signin|signout|forgot|reset`, `POST /api/setup/admin`
(setup token, first admin only), `POST /api/payments/nowpayments/ipn`
(NOWPayments only, signature-verified).

Signed-in user: `GET|PATCH /api/me`, `POST /api/tools/authorize`,
`POST /api/tools/complete`, `POST /api/tools/release`,
`POST /api/download/extract`, `POST /api/payments/nowpayments/invoice`,
`GET /api/payments`, `GET /api/payments/:orderId/status`,
`POST /api/storage/b2/presign-upload`, `POST /api/storage/b2/presign-download`,
`DELETE /api/storage/b2/object`, `GET|POST /api/voices`,
`DELETE /api/voices/:id` (also deletes the B2 sample),
`POST /api/ai/voice-clone`, `POST /api/ai/text-to-voice`.

Admin (role `admin` required): `POST /api/admin/auth/signin|signout`,
`GET /api/admin/me`, `GET /api/admin/stats`, `GET|PUT /api/admin/settings`,
`GET /api/admin/integrations/status`, `GET|POST /api/admin/users`,
`GET|PATCH|DELETE /api/admin/users/:id`,
`POST /api/admin/users/:id/coins|plan|reset-tries|ban|unban`,
`GET /api/admin/payments`, `POST /api/admin/payments/:id/approve|reject`
(manual override, written to the audit log), `GET /api/admin/audit-log`.

Errors are simple English JSON: `{ "error": "...", "code": "..." }`.
Mutations need the `x-csrf-token` header from sign-in or `GET /api/me`.

## Local development

```bash
cp .dev.vars.example .dev.vars   # fill in your own test values, never commit it
npm run db:schema:local
npm run dev
```

## Test checklist before you announce launch

1. `GET /api/health` and `GET /api/settings` answer on your domain; settings
   show CLIPPJET, your prices, and 46 services.
2. Create the admin with the setup token, delete `SETUP_TOKEN`, sign in to
   `admin.html`; a normal user account gets `403` on every Admin screen.
3. Register a fresh user: 3 free tries shown; a guest tapping a service is sent
   to sign up. Use one free try — it drops to 2 only after the job succeeds.
4. Try an HD download as a free user: Premium lock, try count unchanged.
5. Change a plan price in Admin, reload the front: new price shows everywhere.
6. With `NOWPAYMENTS_SANDBOX=true`, buy a plan with sandbox crypto: order moves
   `waiting -> confirming -> finished`, Premium and bonus coins appear once.
   Replay the same IPN: nothing is granted twice.
7. Set `NOWPAYMENTS_SANDBOX=false`, redeploy, and make one small real payment
   yourself before opening to users.
8. Upload a voice sample: it lands in B2 under `voice-samples/`; delete the
   voice and confirm the object is gone from B2. Download a video and confirm
   nothing was written to B2.
9. Leave the site idle for over 2 minutes: you are signed out automatically.
10. Check `GET /api/admin/integrations/status`: every integration you use
    reads `true`.

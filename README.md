# CLIPPJET

- `index.html` — public website (Cloudflare Pages)
- `admin.html` — admin, reach at /admin.html (Cloudflare Pages)
- `backend/` — Cloudflare Worker + D1 API (Workers Builds, root directory: backend)

## Deploy
1. Push this repo to GitHub (private repo recommended).
2. Cloudflare Pages: connect the GitHub repo. Framework preset: None. Build command: (empty). Build output directory: `/` (root).
3. Create D1 database, put its database_id in backend/wrangler.toml, apply backend/schema.sql.
4. Cloudflare Workers Builds: connect same GitHub repo, root directory `backend`, deploy command `npx wrangler deploy`.
5. Set Worker secrets (never commit them): NOWPAYMENTS_API_KEY, NOWPAYMENTS_IPN_SECRET, PUBLIC_BASE_URL, B2_KEY_ID, B2_APPLICATION_KEY, B2_BUCKET, B2_ENDPOINT, FISH_AUDIO_API_KEY, EXTRACTION_API_URL, EXTRACTION_API_KEY, SETUP_TOKEN.
6. Add Worker route on your domain: `yourdomain.com/api/*`
7. Attach your domain to the Pages project.
8. Create first admin with the one-time SETUP_TOKEN, then remove that secret.
9. NOWPayments IPN URL: `https://yourdomain.com/api/payments/nowpayments/ipn`

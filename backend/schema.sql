-- CLIPPJET (double P) production database schema for Cloudflare D1.
-- Apply once:  npx wrangler d1 execute clippjet-db --remote --file=./schema.sql
-- Safe to re-run: tables/indexes use IF NOT EXISTS and the settings seed uses INSERT OR IGNORE,
-- so re-running never overwrites prices or settings you changed in Admin.
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  name TEXT NOT NULL DEFAULT '',
  password_hash TEXT NOT NULL,
  password_salt TEXT NOT NULL,
  password_iterations INTEGER NOT NULL,
  role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user','admin')),
  plan_id TEXT NOT NULL DEFAULT 'free',
  plan_expires_at INTEGER,
  coins INTEGER NOT NULL DEFAULT 0 CHECK (coins >= 0),
  coins_expire_at INTEGER,
  bonus_tries INTEGER NOT NULL DEFAULT 0 CHECK (bonus_tries >= 0),
  referral_code TEXT NOT NULL UNIQUE,
  referred_by TEXT REFERENCES users(id),
  avatar_key TEXT,
  banned INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_users_plan ON users(plan_id, plan_expires_at);
CREATE INDEX IF NOT EXISTS idx_users_created ON users(created_at);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,               -- SHA-256 hash of the session token, never the token itself
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  ip TEXT,
  user_agent TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,               -- JSON settings object controlled from Admin
  updated_by TEXT REFERENCES users(id),
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS coin_ledger (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  delta INTEGER NOT NULL,            -- positive = added, negative = spent
  balance_after INTEGER NOT NULL,
  reason TEXT NOT NULL,              -- purchase, plan_bonus, referral, tool, admin_adjust, refund
  ref TEXT UNIQUE,                   -- idempotency key, e.g. order id or authorization id
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ledger_user ON coin_ledger(user_id, created_at);

CREATE TABLE IF NOT EXISTS free_try_usage (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  service_id TEXT NOT NULL,
  authorization_id TEXT UNIQUE,
  is_bonus INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'reserved' CHECK (status IN ('reserved','completed','released')),
  created_at INTEGER NOT NULL,
  completed_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_tries_user_time ON free_try_usage(user_id, created_at);

CREATE TABLE IF NOT EXISTS referrals (
  id TEXT PRIMARY KEY,
  referrer_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  referred_user_id TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
  coins_awarded INTEGER NOT NULL,
  tries_awarded INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS orders (
  id TEXT PRIMARY KEY,                -- our unique order_id sent to NOWPayments
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('plan','coins')),
  item_id TEXT NOT NULL,             -- plan id or coin pack id from Admin settings
  amount_usd REAL NOT NULL,
  status TEXT NOT NULL DEFAULT 'created',
  invoice_id TEXT,
  invoice_url TEXT,
  payment_id TEXT,
  pay_currency TEXT,
  actually_paid REAL,
  activated_at INTEGER,              -- set exactly once when plan/coins are granted
  raw_ipn TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_payment_id ON orders(payment_id) WHERE payment_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_orders_user ON orders(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_orders_status ON orders(status, created_at);

CREATE TABLE IF NOT EXISTS tool_authorizations (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  service_id TEXT NOT NULL,
  access_type TEXT NOT NULL CHECK (access_type IN ('free_try','coin','premium')),
  coin_cost INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'reserved' CHECK (status IN ('reserved','completed','released','expired')),
  metadata TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  completed_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_authz_user_status ON tool_authorizations(user_id, status, expires_at);

CREATE TABLE IF NOT EXISTS voices (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  b2_key TEXT,                       -- voice sample in Backblaze B2 (fundamental file only)
  fish_voice_id TEXT,                -- Fish Audio reference/model id after cloning
  consent_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_voices_user ON voices(user_id, created_at);

CREATE TABLE IF NOT EXISTS password_resets (
  id TEXT PRIMARY KEY,               -- SHA-256 hash of the reset token
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS login_attempts (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL,
  ip TEXT,
  success INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_login_attempts ON login_attempts(email, ip, created_at);

CREATE TABLE IF NOT EXISTS audit_log (
  id TEXT PRIMARY KEY,
  actor_id TEXT REFERENCES users(id),
  action TEXT NOT NULL,
  target TEXT,
  detail TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at);

-- Default Admin-controlled settings (prices, coin costs, free tries, services, ads, currencies).
-- Admin edits replace this row through PUT /api/admin/settings; the front reads GET /api/settings.
INSERT OR IGNORE INTO settings (key, value, updated_at)
VALUES ('public', '{
  "version": 1,
  "site": {
    "name": "CLIPPJET",
    "tagline": "Download, save, enjoy.",
    "announcement": "",
    "announcement_enabled": false,
    "maintenance_mode": false,
    "maintenance_message": "CLIPPJET is under maintenance. Please come back soon.",
    "registration_open": true,
    "hero_title": "Download videos. Create with AI tools.",
    "hero_subtitle": "Paste a link, download in seconds, and use video, audio, photo and AI tools from your phone.",
    "logo_url": "",
    "watermark_text": "CLIPPJET",
    "support_email": ""
  },
  "security": {
    "session_idle_minutes": 2,
    "session_max_days": 30
  },
  "free_tries": {
    "count": 3,
    "reset_hours": 24,
    "max_minutes": 3,
    "max_mb": 50,
    "max_quality": "480p",
    "watermark": true,
    "rewarded_ad_extra_tries": 1,
    "rewarded_ad_daily_limit": 3
  },
  "referral": {
    "coins": 5,
    "bonus_tries": 2
  },
  "coin_costs": {
    "voice_per_100_chars": 10,
    "separate_voice": 15,
    "remove_watermark": 10,
    "subtitles": 8,
    "speech_to_text": 8,
    "background_removal": 5,
    "basic_min": 2,
    "basic_max": 5
  },
  "plans": [
    {
      "id": "free",
      "name": "Free",
      "price_usd": 0,
      "duration_days": 0,
      "bonus_coins": 0,
      "badge": "",
      "enabled": true,
      "features": [
        "3 free tries every 24 hours",
        "SD 360p / 480p downloads",
        "Watermark on free results",
        "Ads"
      ]
    },
    {
      "id": "7-days",
      "name": "7 Days",
      "price_usd": 4.99,
      "duration_days": 7,
      "bonus_coins": 100,
      "badge": "",
      "enabled": true,
      "features": [
        "HD 720p / 1080p",
        "No watermark",
        "No ads",
        "Bulk download ZIP",
        "100 bonus coins"
      ]
    },
    {
      "id": "1-month",
      "name": "1 Month",
      "price_usd": 9.99,
      "duration_days": 30,
      "bonus_coins": 300,
      "badge": "Most Popular",
      "enabled": true,
      "features": [
        "HD 720p / 1080p",
        "No watermark",
        "No ads",
        "Bulk download ZIP",
        "300 bonus coins"
      ]
    },
    {
      "id": "6-months",
      "name": "6 Months",
      "price_usd": 39.99,
      "duration_days": 180,
      "bonus_coins": 2000,
      "badge": "Best Value",
      "enabled": true,
      "features": [
        "HD 720p / 1080p",
        "No watermark",
        "No ads",
        "Bulk download ZIP",
        "2,000 bonus coins"
      ]
    },
    {
      "id": "1-year",
      "name": "1 Year",
      "price_usd": 69.99,
      "duration_days": 365,
      "bonus_coins": 4500,
      "badge": "",
      "enabled": true,
      "features": [
        "HD 720p / 1080p",
        "No watermark",
        "No ads",
        "Bulk download ZIP",
        "4,500 bonus coins"
      ]
    }
  ],
  "coin_packs": [
    {
      "id": "coins-100",
      "name": "100 Coins",
      "coins": 100,
      "price_usd": 2.99,
      "badge": "",
      "enabled": true
    },
    {
      "id": "coins-300",
      "name": "300 Coins",
      "coins": 300,
      "price_usd": 7.99,
      "badge": "Popular",
      "enabled": true
    },
    {
      "id": "coins-1000",
      "name": "1,000 Coins",
      "coins": 1000,
      "price_usd": 19.99,
      "badge": "Best Value",
      "enabled": true
    },
    {
      "id": "coins-3000",
      "name": "3,000 Coins",
      "coins": 3000,
      "price_usd": 49.99,
      "badge": "",
      "enabled": true
    }
  ],
  "services": [
    {
      "id": "tiktok-downloader",
      "name": "TikTok No Watermark",
      "category": "downloader",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 3,
      "free_eligible": true
    },
    {
      "id": "instagram-downloader",
      "name": "Instagram Reel / Video / Photo",
      "category": "downloader",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 3,
      "free_eligible": true
    },
    {
      "id": "facebook-downloader",
      "name": "Facebook Downloader",
      "category": "downloader",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 3,
      "free_eligible": true
    },
    {
      "id": "pinterest-downloader",
      "name": "Pinterest Video / Photo",
      "category": "downloader",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 3,
      "free_eligible": true
    },
    {
      "id": "snapchat-downloader",
      "name": "Snapchat Downloader",
      "category": "downloader",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 3,
      "free_eligible": true
    },
    {
      "id": "x-twitter-downloader",
      "name": "X / Twitter Downloader",
      "category": "downloader",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 3,
      "free_eligible": true
    },
    {
      "id": "youtube-shorts-downloader",
      "name": "YouTube Shorts Downloader",
      "category": "downloader",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 3,
      "free_eligible": true
    },
    {
      "id": "threads-downloader",
      "name": "Threads Downloader",
      "category": "downloader",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 3,
      "free_eligible": true
    },
    {
      "id": "reddit-downloader",
      "name": "Reddit Downloader",
      "category": "downloader",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 3,
      "free_eligible": true
    },
    {
      "id": "bulk-download",
      "name": "Bulk Download ZIP",
      "category": "downloader",
      "enabled": true,
      "access": "PREMIUM",
      "coin_cost": 25,
      "free_eligible": false
    },
    {
      "id": "thumbnail-downloader",
      "name": "Thumbnail Downloader HD",
      "category": "downloader",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 2,
      "free_eligible": true
    },
    {
      "id": "profile-picture-downloader",
      "name": "Profile Picture DP Downloader",
      "category": "downloader",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 2,
      "free_eligible": true
    },
    {
      "id": "remove-watermark",
      "name": "Remove Watermark",
      "category": "video",
      "enabled": true,
      "access": "COIN",
      "coin_cost": 10,
      "free_eligible": false
    },
    {
      "id": "compress-video",
      "name": "Compress Video",
      "category": "video",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 3,
      "free_eligible": true
    },
    {
      "id": "trim-video",
      "name": "Trim / Cut Video",
      "category": "video",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 2,
      "free_eligible": true
    },
    {
      "id": "resize-video",
      "name": "Resize Video (WhatsApp Status / Reels 9:16)",
      "category": "video",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 3,
      "free_eligible": true
    },
    {
      "id": "speed-changer",
      "name": "Speed Changer",
      "category": "video",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 2,
      "free_eligible": true
    },
    {
      "id": "add-text-video",
      "name": "Add Text to Video",
      "category": "video",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 2,
      "free_eligible": true
    },
    {
      "id": "add-watermark",
      "name": "Add Watermark",
      "category": "video",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 2,
      "free_eligible": true
    },
    {
      "id": "video-to-gif",
      "name": "Video to GIF",
      "category": "video",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 3,
      "free_eligible": true
    },
    {
      "id": "gif-to-video",
      "name": "GIF to Video",
      "category": "video",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 3,
      "free_eligible": true
    },
    {
      "id": "extract-frames",
      "name": "Extract Frames",
      "category": "video",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 3,
      "free_eligible": true
    },
    {
      "id": "convert-video",
      "name": "Convert MP4 / MOV / WEBM",
      "category": "video",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 3,
      "free_eligible": true
    },
    {
      "id": "enhance-video",
      "name": "Enhance Video HD",
      "category": "video",
      "enabled": true,
      "access": "PREMIUM",
      "coin_cost": 15,
      "free_eligible": false
    },
    {
      "id": "video-to-mp3",
      "name": "Video to MP3",
      "category": "audio",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 3,
      "free_eligible": true
    },
    {
      "id": "extract-audio",
      "name": "Extract Audio",
      "category": "audio",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 3,
      "free_eligible": true
    },
    {
      "id": "remove-voice",
      "name": "Remove Voice",
      "category": "audio",
      "enabled": true,
      "access": "COIN",
      "coin_cost": 10,
      "free_eligible": false
    },
    {
      "id": "separate-voice",
      "name": "Separate Voice / Instrument",
      "category": "audio",
      "enabled": true,
      "access": "COIN",
      "coin_cost": 15,
      "free_eligible": false
    },
    {
      "id": "instrument-only",
      "name": "Instrument Only Karaoke",
      "category": "audio",
      "enabled": true,
      "access": "COIN",
      "coin_cost": 15,
      "free_eligible": false
    },
    {
      "id": "mp3-cutter",
      "name": "MP3 Cutter / Ringtone",
      "category": "audio",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 2,
      "free_eligible": true
    },
    {
      "id": "voice-changer",
      "name": "Voice Changer",
      "category": "audio",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 3,
      "free_eligible": true
    },
    {
      "id": "song-finder",
      "name": "Song Finder",
      "category": "audio",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 2,
      "free_eligible": true
    },
    {
      "id": "lyrics-finder",
      "name": "Lyrics Finder",
      "category": "audio",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 2,
      "free_eligible": true
    },
    {
      "id": "remove-background",
      "name": "Remove Background",
      "category": "photo",
      "enabled": true,
      "access": "COIN",
      "coin_cost": 5,
      "free_eligible": true
    },
    {
      "id": "remove-object",
      "name": "Remove Object / Person",
      "category": "photo",
      "enabled": true,
      "access": "COIN",
      "coin_cost": 8,
      "free_eligible": false
    },
    {
      "id": "ai-enhance-photo",
      "name": "AI Enhance Blurry to HD",
      "category": "photo",
      "enabled": true,
      "access": "PREMIUM",
      "coin_cost": 10,
      "free_eligible": false
    },
    {
      "id": "old-photo-restore",
      "name": "Old Photo Restore",
      "category": "photo",
      "enabled": true,
      "access": "PREMIUM",
      "coin_cost": 10,
      "free_eligible": false
    },
    {
      "id": "compress-photo",
      "name": "Compress Photo",
      "category": "photo",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 2,
      "free_eligible": true
    },
    {
      "id": "resize-photo",
      "name": "Resize Photo",
      "category": "photo",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 2,
      "free_eligible": true
    },
    {
      "id": "convert-photo",
      "name": "Convert JPG / PNG / WEBP",
      "category": "photo",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 2,
      "free_eligible": true
    },
    {
      "id": "add-text-photo",
      "name": "Add Text to Photo",
      "category": "photo",
      "enabled": true,
      "access": "FREE_TRY",
      "coin_cost": 2,
      "free_eligible": true
    },
    {
      "id": "voice-clone",
      "name": "Voice Clone",
      "category": "ai",
      "enabled": true,
      "access": "COIN",
      "coin_cost": 20,
      "free_eligible": false
    },
    {
      "id": "text-to-voice",
      "name": "Text to Voice",
      "category": "ai",
      "enabled": true,
      "access": "COIN",
      "coin_cost": 10,
      "free_eligible": false
    },
    {
      "id": "speech-to-text",
      "name": "Speech to Text",
      "category": "ai",
      "enabled": true,
      "access": "COIN",
      "coin_cost": 8,
      "free_eligible": true
    },
    {
      "id": "auto-subtitles",
      "name": "Auto Subtitles",
      "category": "ai",
      "enabled": true,
      "access": "COIN",
      "coin_cost": 8,
      "free_eligible": true
    },
    {
      "id": "subtitle-translator",
      "name": "Subtitle Translator",
      "category": "ai",
      "enabled": true,
      "access": "COIN",
      "coin_cost": 8,
      "free_eligible": false
    }
  ],
  "ads": {
    "enabled": true,
    "show_to_premium": false,
    "slots": {
      "top_banner": {
        "enabled": true,
        "size": "320x50",
        "code": ""
      },
      "in_feed": {
        "enabled": true,
        "size": "300x250",
        "code": ""
      },
      "bottom_sticky": {
        "enabled": true,
        "size": "320x50",
        "code": ""
      },
      "interstitial": {
        "enabled": true,
        "size": "300x250",
        "code": ""
      },
      "rewarded": {
        "enabled": true,
        "size": "300x250",
        "code": ""
      },
      "desktop_leaderboard": {
        "enabled": true,
        "size": "728x90",
        "code": ""
      }
    }
  },
  "payments": {
    "provider": "NOWPayments",
    "sandbox": false,
    "minimum_usd": 1,
    "currencies": [
      {
        "code": "usdttrc20",
        "label": "USDT",
        "network": "TRC20",
        "enabled": true
      },
      {
        "code": "usdtbsc",
        "label": "USDT",
        "network": "BEP20",
        "enabled": true
      },
      {
        "code": "usdterc20",
        "label": "USDT",
        "network": "ERC20",
        "enabled": true
      },
      {
        "code": "btc",
        "label": "BTC",
        "network": "Bitcoin",
        "enabled": true
      },
      {
        "code": "eth",
        "label": "ETH",
        "network": "ERC20",
        "enabled": true
      },
      {
        "code": "bnbbsc",
        "label": "BNB",
        "network": "BEP20",
        "enabled": true
      },
      {
        "code": "sol",
        "label": "SOL",
        "network": "Solana",
        "enabled": true
      },
      {
        "code": "ltc",
        "label": "LTC",
        "network": "Litecoin",
        "enabled": true
      },
      {
        "code": "trx",
        "label": "TRX",
        "network": "TRON",
        "enabled": true
      }
    ]
  },
  "limits": {
    "max_upload_mb": 200,
    "voice_sample_min_seconds": 30,
    "voice_sample_max_seconds": 60,
    "text_to_voice_max_chars": 5000
  }
}', CAST(strftime('%s','now') AS INTEGER));

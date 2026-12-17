'use strict';

require('dotenv').config();

const crypto = require('node:crypto');
const path = require('node:path');
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { Pool } = require('pg');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const IS_PROD = process.env.NODE_ENV === 'production';
const SESSION_SECRET = process.env.SESSION_SECRET || '';
const ADMIN_TOKEN_SECRET = process.env.ADMIN_TOKEN_SECRET || '';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const DATABASE_URL = process.env.DATABASE_URL || '';
const PANEL_BASE_URL = String(process.env.PASARGUARD_BASE_URL || '').replace(/\/+$/, '');
const PANEL_API_KEY = process.env.PASARGUARD_API_KEY || '';
const PANEL_TIMEOUT_MS = Math.max(3000, Number(process.env.PASARGUARD_TIMEOUT_MS || 12000));
const BODY_LIMIT = process.env.BODY_LIMIT || '7mb';

if (!DATABASE_URL) throw new Error('DATABASE_URL is required. Attach a PostgreSQL database before starting.');
if (SESSION_SECRET.length < 32 || SESSION_SECRET.startsWith('REPLACE_')) throw new Error('Set a unique SESSION_SECRET with at least 32 characters.');
if (ADMIN_TOKEN_SECRET.length < 32 || ADMIN_TOKEN_SECRET.startsWith('REPLACE_')) throw new Error('Set a different unique ADMIN_TOKEN_SECRET with at least 32 characters.');
if (ADMIN_PASSWORD.length < 12 || ADMIN_PASSWORD.startsWith('REPLACE_')) throw new Error('Set a unique ADMIN_PASSWORD with at least 12 characters.');
if (process.env.TELEGRAM_WEBHOOK_SECRET && process.env.TELEGRAM_WEBHOOK_SECRET.length < 32) throw new Error('TELEGRAM_WEBHOOK_SECRET must contain at least 32 characters.');

const pool = new Pool({
  connectionString: DATABASE_URL,
  max: Number(process.env.PG_POOL_MAX || 10),
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000,
  ssl: process.env.PGSSL === 'true' ? { rejectUnauthorized: true } : undefined
});
pool.on('error', error => console.error('PostgreSQL pool error:', error.message));

app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: false, crossOriginEmbedderPolicy: false }));
app.use(express.json({ limit: BODY_LIMIT, strict: true }));
app.use(express.urlencoded({ extended: false, limit: '32kb' }));

const apiLimiter = rateLimit({ windowMs: 60_000, limit: 120, standardHeaders: 'draft-7', legacyHeaders: false });
const loginLimiter = rateLimit({ windowMs: 15 * 60_000, limit: 8, standardHeaders: 'draft-7', legacyHeaders: false, message: { ok: false, error: 'too_many_attempts' } });
app.use('/api', apiLimiter);

function b64url(input) { return Buffer.from(input).toString('base64url'); }
function safeEqual(a, b) {
  const aa = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}
function sign(value, secret) {
  return crypto.createHmac('sha256', secret).update(value).digest('base64url');
}
function cookieValue(req, name) {
  const raw = req.headers.cookie || '';
  for (const part of raw.split(';')) {
    const item = part.trim();
    const index = item.indexOf('=');
    if (index > 0 && item.slice(0, index) === name) return decodeURIComponent(item.slice(index + 1));
  }
  return '';
}
function makeSessionCookie(userId) {
  const expires = Math.floor(Date.now() / 1000) + 365 * 24 * 60 * 60;
  const payload = b64url(JSON.stringify({ sub: userId, exp: expires }));
  const value = `${payload}.${sign(payload, SESSION_SECRET)}`;
  const secure = IS_PROD ? '; Secure' : '';
  return `tm_session=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=31536000${secure}`;
}
function readSession(req) {
  const raw = cookieValue(req, 'tm_session');
  const [payload, signature] = raw.split('.');
  if (!payload || !signature || !safeEqual(signature, sign(payload, SESSION_SECRET))) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!data.sub || !data.exp || data.exp < Math.floor(Date.now() / 1000)) return null;
    return String(data.sub);
  } catch { return null; }
}
function requireUser(req, res, next) {
  const userId = readSession(req);
  if (!userId) return res.status(401).json({ ok: false, error: 'session_required' });
  req.userId = userId;
  next();
}
function makeAdminToken() {
  const payload = b64url(JSON.stringify({ role: 'admin', exp: Math.floor(Date.now() / 1000) + 8 * 60 * 60, nonce: crypto.randomBytes(12).toString('hex') }));
  return `${payload}.${sign(payload, ADMIN_TOKEN_SECRET)}`;
}
function requireAdmin(req, res, next) {
  const token = req.get('X-Admin-Token') || (req.get('Authorization') || '').replace(/^Bearer\s+/i, '');
  const [payload, signature] = String(token).split('.');
  if (!payload || !signature || !safeEqual(signature, sign(payload, ADMIN_TOKEN_SECRET))) return res.status(401).json({ ok: false, error: 'unauthorized' });
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (data.role !== 'admin' || data.exp < Math.floor(Date.now() / 1000)) throw new Error('expired');
    next();
  } catch { return res.status(401).json({ ok: false, error: 'unauthorized' }); }
}
function sameOrigin(req, res, next) {
  const origin = req.get('Origin');
  if (origin) {
    try {
      const parsed = new URL(origin);
      if (parsed.host !== req.get('host')) return res.status(403).json({ ok: false, error: 'origin_not_allowed' });
    } catch { return res.status(403).json({ ok: false, error: 'origin_not_allowed' }); }
  }
  next();
}
app.use('/api', sameOrigin);

function jsonError(res, status, error, extra) {
  return res.status(status).json(Object.assign({ ok: false, error }, extra || {}));
}
function asInt(value, min, max) {
  const n = Number(value);
  return Number.isSafeInteger(n) && n >= min && n <= max ? n : null;
}
function parseJsonEnv(name, fallback) {
  const raw = process.env[name];
  if (!raw) return fallback;
  try { return JSON.parse(raw); } catch { throw new Error(`${name} must be valid JSON.`); }
}
function appSettings() {
  return {
    card: {
      number: process.env.CARD_NUMBER || '---- ---- ---- ----',
      holder: process.env.CARD_HOLDER || '—',
      bank: process.env.CARD_BANK || '—'
    },
    volume: {
      price_per_gb: Number(process.env.CUSTOM_PRICE_PER_GB || 110000),
      min_gb: Number(process.env.CUSTOM_MIN_GB || 10),
      step: Number(process.env.CUSTOM_STEP_GB || 5),
      max: Number(process.env.CUSTOM_MAX_GB || 200)
    },
    support_id: process.env.SUPPORT_TELEGRAM || '',
    brand: process.env.BRAND_NAME || 'TM NETWORK'
  };
}

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      balance BIGINT NOT NULL DEFAULT 0 CHECK (balance >= 0),
      telegram_chat_id TEXT UNIQUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS plans (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      type TEXT NOT NULL CHECK (type IN ('normal','fulltunnel')),
      gb INTEGER NOT NULL CHECK (gb > 0),
      price BIGINT NOT NULL CHECK (price > 0),
      template_id INTEGER,
      active BOOLEAN NOT NULL DEFAULT TRUE,
      sort_order INTEGER NOT NULL DEFAULT 0,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS orders (
      id BIGSERIAL PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id),
      plan_id TEXT,
      plan_name TEXT NOT NULL,
      type TEXT NOT NULL,
      gb INTEGER NOT NULL,
      price BIGINT NOT NULL CHECK (price > 0),
      payment_status TEXT NOT NULL DEFAULT 'unpaid' CHECK (payment_status IN ('unpaid','paid','refunded')),
      status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','provisioning','delivered','canceled','failed')),
      config_link TEXT,
      panel_username TEXT UNIQUE,
      panel_user_id TEXT,
      panel_error TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      delivered_at TIMESTAMPTZ
    );
    CREATE INDEX IF NOT EXISTS orders_user_idx ON orders(user_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS orders_status_idx ON orders(status, created_at DESC);
    CREATE TABLE IF NOT EXISTS transactions (
      id BIGSERIAL PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id),
      amount BIGINT NOT NULL CHECK (amount <> 0),
      note TEXT NOT NULL DEFAULT '',
      order_id BIGINT REFERENCES orders(id),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS transactions_user_idx ON transactions(user_id, created_at DESC);
    CREATE TABLE IF NOT EXISTS receipts (
      id BIGSERIAL PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id),
      amount BIGINT NOT NULL CHECK (amount > 0),
      image TEXT,
      note TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected')),
      reviewed_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS telegram_link_codes (
      code_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at TIMESTAMPTZ NOT NULL,
      used_at TIMESTAMPTZ
    );
    CREATE TABLE IF NOT EXISTS resellers (
      id BIGSERIAL PRIMARY KEY,
      user_id TEXT REFERENCES users(id),
      telegram TEXT NOT NULL,
      gb INTEGER NOT NULL,
      period TEXT NOT NULL,
      budget BIGINT NOT NULL,
      notes TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new','contacted','done')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
}

async function telegramSend(chatId, message) {
  const token = process.env.TG_BOT_TOKEN;
  if (!token || !chatId) return false;
  try {
    const response = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ chat_id: chatId, text: message, disable_web_page_preview: true }),
      signal: AbortSignal.timeout(8000)
    });
    return response.ok;
  } catch (error) {
    console.error('Telegram message failed:', error.message);
    return false;
  }
}
async function telegramNotify(message) {
  const chatId = process.env.ADMIN_CHAT_ID;
  if (chatId) await telegramSend(chatId, message);
}

async function panelRequest(endpoint, options = {}) {
  if (!PANEL_BASE_URL || !PANEL_API_KEY) throw new Error('PasarGuard is not configured');
  const url = `${PANEL_BASE_URL}${endpoint}`;
  const response = await fetch(url, {
    method: options.method || 'GET',
    headers: {
      'X-Api-Key': PANEL_API_KEY,
      ...(options.body ? { 'Content-Type': 'application/json' } : {}),
      ...(options.headers || {})
    },
    body: options.body ? JSON.stringify(options.body) : undefined,
    signal: AbortSignal.timeout(PANEL_TIMEOUT_MS)
  });
  const text = await response.text();
  let data = null;
  try { data = text ? JSON.parse(text) : {}; } catch { data = { raw: text.slice(0, 500) }; }
  if (!response.ok) {
    const error = new Error(`PasarGuard API returned HTTP ${response.status}`);
    error.status = response.status;
    error.panel = data;
    throw error;
  }
  return data;
}
function findSubscriptionLink(value, depth = 0) {
  if (!value || depth > 5 || typeof value !== 'object') return '';
  const keys = ['subscription_url', 'subscription_link', 'subscriptionUrl', 'subscriptionLink', 'sub_url', 'sub_link', 'subscription'];
  for (const key of keys) {
    const candidate = value[key];
    if (typeof candidate === 'string' && /^https?:\/\//i.test(candidate)) return candidate;
  }
  for (const child of Object.values(value)) {
    const found = findSubscriptionLink(child, depth + 1);
    if (found) return found;
  }
  return '';
}
function findPanelUserId(value, depth = 0) {
  if (!value || depth > 4 || typeof value !== 'object') return '';
  for (const key of ['id', 'user_id']) if (value[key] != null && (typeof value[key] === 'string' || typeof value[key] === 'number')) return String(value[key]);
  for (const child of Object.values(value)) { const found = findPanelUserId(child, depth + 1); if (found) return found; }
  return '';
}
async function provisionOrder(orderId) {
  const lock = await pool.connect();
  let order;
  try {
    await lock.query('BEGIN');
    const result = await lock.query('SELECT * FROM orders WHERE id=$1 FOR UPDATE', [orderId]);
    order = result.rows[0];
    if (!order) throw new Error('order_not_found');
    if (order.status === 'delivered') { await lock.query('COMMIT'); return order; }
    if (order.payment_status !== 'paid') throw new Error('payment_not_confirmed');
    if (order.status === 'provisioning') throw new Error('provisioning_in_progress');
    const planResult = order.plan_id ? await lock.query('SELECT template_id FROM plans WHERE id=$1', [order.plan_id]) : { rows: [] };
    let templateId = planResult.rows[0] && planResult.rows[0].template_id;
    if (!templateId && order.plan_id === 'custom') {
      const map = parseJsonEnv('PASARGUARD_CUSTOM_TEMPLATE_MAP', {});
      templateId = map[String(order.gb)];
    }
    if (!templateId) {
      await lock.query('UPDATE orders SET panel_error=$2 WHERE id=$1', [order.id, 'PasarGuard Template ID is missing for this plan']);
      throw new Error('pasarguard_template_id_missing_for_plan');
    }
    const username = order.panel_username || `tm${order.id}${crypto.randomBytes(4).toString('hex')}`;
    await lock.query("UPDATE orders SET status='provisioning', panel_username=$2, panel_error=NULL WHERE id=$1", [order.id, username]);
    await lock.query('COMMIT');
    order.panel_username = username;
    order.template_id = Number(templateId);
  } catch (error) {
    try { await lock.query('ROLLBACK'); } catch {}
    lock.release();
    throw error;
  }
  lock.release();

  try {
    let panelData;
    let panelUserId = order.panel_user_id || '';
    if (panelUserId) {
      panelData = await panelRequest(`/api/user/by-id/${encodeURIComponent(panelUserId)}`);
    } else {
      panelData = await panelRequest('/api/user/from_template', {
        method: 'POST',
        body: {
          user_template_id: Number(order.template_id),
          username: order.panel_username,
          note: `TM NETWORK order #${order.id}`
        }
      });
      panelUserId = findPanelUserId(panelData);
      if (panelUserId) {
        await pool.query('UPDATE orders SET panel_user_id=$2 WHERE id=$1', [order.id, panelUserId]);
        const initialLink = findSubscriptionLink(panelData);
        if (!initialLink) panelData = await panelRequest(`/api/user/by-id/${encodeURIComponent(panelUserId)}`);
      }
    }
    const configLink = findSubscriptionLink(panelData);
    if (!configLink) {
      const error = new Error('PasarGuard user exists but its subscription URL was not present in the API response. The saved panel user ID can be used for a safe retry.');
      error.provisioned = Boolean(panelUserId);
      error.panelUserId = panelUserId;
      throw error;
    }
    const updated = await pool.query(
      "UPDATE orders SET status='delivered', config_link=$2, panel_user_id=$3, panel_error=NULL, delivered_at=NOW() WHERE id=$1 RETURNING *",
      [order.id, configLink, panelUserId || null]
    );
    const owner = await pool.query('SELECT telegram_chat_id FROM users WHERE id=$1', [order.user_id]);
    if (owner.rows[0]?.telegram_chat_id) {
      await telegramSend(owner.rows[0].telegram_chat_id, `✅ اشتراک شما در TM NETWORK آماده شد.\nپلن: ${order.plan_name}\nلینک اتصال:\n${configLink}`);
    }
    await telegramNotify(`✅ TM NETWORK\nسفارش #${order.id} ساخته و تحویل شد.\nکاربر پنل: ${order.panel_username}`);
    return updated.rows[0];
  } catch (error) {
    await pool.query(
      "UPDATE orders SET status='failed', panel_user_id=COALESCE($2,panel_user_id), panel_error=$3 WHERE id=$1 AND status='provisioning'",
      [order.id, error.panelUserId || null, String(error.message || 'panel_error').slice(0, 500)]
    );
    await telegramNotify(`⚠️ خطا در ساخت اشتراک TM NETWORK\nسفارش #${order.id}\n${String(error.message || 'panel_error').slice(0, 300)}`);
    throw error;
  }
}

function publicOrder(row) {
  return {
    id: row.id, plan_name: row.plan_name, type: row.type, gb: row.gb,
    price: Number(row.price), status: row.status === 'failed' || row.status === 'provisioning' ? 'pending' : row.status,
    payment_status: row.payment_status, config_link: row.config_link,
    created_at: row.created_at, delivered_at: row.delivered_at
  };
}

app.get('/api/health', async (req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ ok: true, database: 'connected', pasarguard: PANEL_BASE_URL && PANEL_API_KEY ? 'configured' : 'not_configured' });
  } catch (error) { res.status(503).json({ ok: false, database: 'unavailable' }); }
});

app.get('/api/session', async (req, res) => {
  let userId = readSession(req);
  if (!userId) {
    userId = crypto.randomUUID();
    await pool.query('INSERT INTO users(id) VALUES($1) ON CONFLICT(id) DO NOTHING', [userId]);
    res.setHeader('Set-Cookie', makeSessionCookie(userId));
  } else {
    await pool.query('INSERT INTO users(id) VALUES($1) ON CONFLICT(id) DO NOTHING', [userId]);
  }
  res.json({ ok: true, user_id: userId });
});

app.get('/api/config', async (req, res) => {
  const plans = await pool.query('SELECT id,name,type,gb,price,template_id FROM plans WHERE active=true ORDER BY sort_order,id');
  res.json({ ok: true, plans: plans.rows.map(p => ({ ...p, price: Number(p.price) })), ...appSettings() });
});
app.get('/api/plans', async (req, res) => {
  const plans = await pool.query('SELECT id,name,type,gb,price,template_id FROM plans WHERE active=true ORDER BY sort_order,id');
  res.json({ ok: true, plans: plans.rows.map(p => ({ ...p, price: Number(p.price) })) });
});

app.post('/api/telegram/link', requireUser, async (req, res) => {
  const botUsername = String(process.env.TELEGRAM_BOT_USERNAME || '').replace(/^@/, '');
  if (!botUsername || !process.env.TG_BOT_TOKEN || !process.env.TELEGRAM_WEBHOOK_SECRET) return jsonError(res, 503, 'telegram_link_not_configured');
  const code = crypto.randomBytes(18).toString('base64url');
  const codeHash = crypto.createHash('sha256').update(code).digest('hex');
  await pool.query("INSERT INTO telegram_link_codes(code_hash,user_id,expires_at) VALUES($1,$2,NOW()+INTERVAL '10 minutes')", [codeHash, req.userId]);
  res.json({ ok: true, url: `https://t.me/${botUsername}?start=${code}` });
});

app.post('/api/telegram/webhook', async (req, res) => {
  const expected = process.env.TELEGRAM_WEBHOOK_SECRET || '';
  const received = req.get('X-Telegram-Bot-Api-Secret-Token') || '';
  if (!expected || !safeEqual(received, expected)) return res.sendStatus(403);
  const message = req.body && req.body.message;
  const chatId = message && message.chat && message.chat.id;
  const text = String(message && message.text || '');
  const match = text.match(/^\/start\s+([A-Za-z0-9_-]{20,80})$/);
  if (chatId && match) {
    const codeHash = crypto.createHash('sha256').update(match[1]).digest('hex');
    const result = await pool.query(`UPDATE telegram_link_codes SET used_at=NOW() WHERE code_hash=$1 AND used_at IS NULL AND expires_at>NOW() RETURNING user_id`, [codeHash]);
    if (result.rowCount) {
      await pool.query('UPDATE users SET telegram_chat_id=$2 WHERE id=$1', [result.rows[0].user_id, String(chatId)]);
      await telegramSend(chatId, 'اتصال تلگرام به حساب TM NETWORK با موفقیت انجام شد. از این پس لینک اشتراک‌ها برای شما ارسال می‌شود.');
    } else {
      await telegramSend(chatId, 'کد اتصال نامعتبر یا منقضی شده است. دوباره از داخل سایت درخواست اتصال بدهید.');
    }
  } else if (chatId && text.trim() === '/start') {
    await telegramSend(chatId, 'برای اتصال حساب، ابتدا از داخل سایت TM NETWORK گزینه اتصال تلگرام را بزنید.');
  }
  res.sendStatus(200);
});

app.get('/api/user/me', requireUser, async (req, res) => {
  const [user, orders, transactions] = await Promise.all([
    pool.query('SELECT balance FROM users WHERE id=$1', [req.userId]),
    pool.query('SELECT * FROM orders WHERE user_id=$1 ORDER BY created_at DESC LIMIT 50', [req.userId]),
    pool.query('SELECT amount,note,created_at FROM transactions WHERE user_id=$1 ORDER BY created_at DESC LIMIT 50', [req.userId])
  ]);
  res.json({ ok: true, balance: Number(user.rows[0]?.balance || 0), orders: orders.rows.map(publicOrder), transactions: transactions.rows.map(t => ({ ...t, amount: Number(t.amount) })) });
});

app.post('/api/order', requireUser, async (req, res) => {
  const payWithWallet = req.body && req.body.pay_with_wallet === true;
  const client = await pool.connect();
  let order;
  try {
    await client.query('BEGIN');
    await client.query('INSERT INTO users(id) VALUES($1) ON CONFLICT(id) DO NOTHING', [req.userId]);
    let plan;
    if (req.body.plan_id === 'custom') {
      const gb = asInt(req.body.gb, Number(process.env.CUSTOM_MIN_GB || 10), Number(process.env.CUSTOM_MAX_GB || 200));
      const step = Number(process.env.CUSTOM_STEP_GB || 5);
      const map = parseJsonEnv('PASARGUARD_CUSTOM_TEMPLATE_MAP', {});
      if (!gb || (gb - Number(process.env.CUSTOM_MIN_GB || 10)) % step !== 0 || !map[String(gb)]) throw new Error('custom_plan_unavailable');
      const price = gb * Number(process.env.CUSTOM_PRICE_PER_GB || 110000);
      plan = { id: 'custom', name: `حجم دلخواه ${gb} گیگ`, type: 'fulltunnel', gb, price };
    } else {
      const planResult = await client.query('SELECT id,name,type,gb,price,template_id FROM plans WHERE id=$1 AND active=true FOR SHARE', [String(req.body.plan_id || '')]);
      plan = planResult.rows[0];
      if (!plan) throw new Error('plan_not_found');
      plan.price = Number(plan.price);
      if (!plan.template_id) throw new Error('plan_template_not_configured');
    }
    if (payWithWallet) {
      const debit = await client.query('UPDATE users SET balance=balance-$2 WHERE id=$1 AND balance >= $2 RETURNING balance', [req.userId, plan.price]);
      if (!debit.rowCount) throw new Error('insufficient_balance');
    }
    const inserted = await client.query(
      `INSERT INTO orders(user_id,plan_id,plan_name,type,gb,price,payment_status,status)
       VALUES($1,$2,$3,$4,$5,$6,$7,'pending') RETURNING *`,
      [req.userId, plan.id, plan.name, plan.type, plan.gb, plan.price, payWithWallet ? 'paid' : 'unpaid']
    );
    order = inserted.rows[0];
    if (payWithWallet) {
      await client.query('INSERT INTO transactions(user_id,amount,note,order_id) VALUES($1,$2,$3,$4)', [req.userId, -plan.price, `خرید ${plan.name}`, order.id]);
    }
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK');
    client.release();
    const known = ['insufficient_balance','plan_not_found','plan_template_not_configured','custom_plan_unavailable'];
    return jsonError(res, known.includes(error.message) ? 400 : 500, known.includes(error.message) ? error.message : 'order_create_failed');
  }
  client.release();
  if (payWithWallet) {
    try {
      order = await provisionOrder(order.id);
    } catch (error) {
      return res.status(202).json({ ok: true, order: publicOrder({ ...order, status: 'pending', config_link: null }), provisioning_error: error.message });
    }
  } else {
    await telegramNotify(`🧾 سفارش جدید TM NETWORK\n#${order.id} — ${order.plan_name}\nمبلغ: ${Number(order.price).toLocaleString('en-US')} ریال\nپرداخت کارت‌به‌کارت در انتظار تأیید مدیر است.`);
  }
  res.status(201).json({ ok: true, order: publicOrder(order) });
});

app.post('/api/charge', requireUser, async (req, res) => {
  const amount = asInt(req.body.amount, 10000, 1_000_000_000_000);
  const image = typeof req.body.receipt === 'string' ? req.body.receipt : '';
  if (!amount) return jsonError(res, 400, 'invalid_amount');
  if (image && (!/^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(image) || image.length > 5_500_000)) return jsonError(res, 400, 'invalid_receipt_image');
  const result = await pool.query(
    'INSERT INTO receipts(user_id,amount,image,note) VALUES($1,$2,$3,$4) RETURNING id',
    [req.userId, amount, image || null, String(req.body.note || '').slice(0, 300)]
  );
  await telegramNotify(`🧾 رسید شارژ جدید\nرسید #${result.rows[0].id}\nمبلغ: ${amount.toLocaleString('en-US')} ریال`);
  res.status(201).json({ ok: true, receipt_id: result.rows[0].id });
});

app.post('/api/reseller', requireUser, async (req, res) => {
  const telegram = String(req.body.telegram || '').trim().slice(0, 100);
  const gb = asInt(req.body.gb, 1, 100000);
  const budget = asInt(req.body.budget, 0, 1_000_000_000_000);
  const period = String(req.body.period || '').slice(0, 40);
  if (!telegram || !gb || budget === null || !period) return jsonError(res, 400, 'invalid_reseller_request');
  await pool.query('INSERT INTO resellers(user_id,telegram,gb,period,budget,notes) VALUES($1,$2,$3,$4,$5,$6)', [req.userId, telegram, gb, period, budget, String(req.body.notes || '').slice(0, 1000)]);
  await telegramNotify(`📩 درخواست نمایندگی جدید\n${telegram}\n${gb} GB — ${period}`);
  res.status(201).json({ ok: true });
});

app.post('/api/admin/login', loginLimiter, (req, res) => {
  const pass = String(req.body.pass || '');
  if (!safeEqual(crypto.createHash('sha256').update(pass).digest('hex'), crypto.createHash('sha256').update(ADMIN_PASSWORD).digest('hex'))) return jsonError(res, 401, 'invalid_credentials');
  res.json({ ok: true, token: makeAdminToken() });
});

app.get('/api/admin/stats', requireAdmin, async (req, res) => {
  const [receipts, orders, users] = await Promise.all([
    pool.query("SELECT COUNT(*)::int AS count FROM receipts WHERE status='pending'"),
    pool.query('SELECT COUNT(*)::int AS count FROM orders'),
    pool.query('SELECT COUNT(*)::int AS count FROM users')
  ]);
  res.json({ ok: true, pending_receipts: receipts.rows[0].count, orders: orders.rows[0].count, users: users.rows[0].count });
});
app.get('/api/admin/receipts', requireAdmin, async (req, res) => {
  const result = await pool.query('SELECT r.id,r.amount,r.image,r.note,r.status,r.created_at,u.id AS chat_id FROM receipts r JOIN users u ON u.id=r.user_id ORDER BY r.created_at DESC LIMIT 100');
  res.json({ ok: true, receipts: result.rows.map(r => ({ ...r, amount: Number(r.amount) })) });
});
app.post('/api/admin/receipts/:id/:action', requireAdmin, async (req, res) => {
  const id = asInt(req.params.id, 1, Number.MAX_SAFE_INTEGER);
  const action = req.params.action;
  if (!id || !['approve','reject'].includes(action)) return jsonError(res, 400, 'invalid_receipt_action');
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await client.query('SELECT * FROM receipts WHERE id=$1 FOR UPDATE', [id]);
    const receipt = result.rows[0];
    if (!receipt) throw new Error('receipt_not_found');
    if (receipt.status !== 'pending') throw new Error('receipt_already_reviewed');
    const status = action === 'approve' ? 'approved' : 'rejected';
    await client.query('UPDATE receipts SET status=$2,reviewed_at=NOW() WHERE id=$1', [id, status]);
    if (action === 'approve') {
      await client.query('UPDATE users SET balance=balance+$2 WHERE id=$1', [receipt.user_id, receipt.amount]);
      await client.query('INSERT INTO transactions(user_id,amount,note) VALUES($1,$2,$3)', [receipt.user_id, receipt.amount, `شارژ کیف پول - رسید #${id}`]);
    }
    await client.query('COMMIT');
    res.json({ ok: true });
  } catch (error) {
    await client.query('ROLLBACK');
    jsonError(res, 400, error.message);
  } finally { client.release(); }
});
app.get('/api/admin/orders', requireAdmin, async (req, res) => {
  const result = await pool.query('SELECT o.*,u.id AS chat_id FROM orders o JOIN users u ON u.id=o.user_id ORDER BY o.created_at DESC LIMIT 100');
  res.json({ ok: true, orders: result.rows.map(o => ({ ...publicOrder(o), chat_id: o.chat_id, panel_username: o.panel_username, panel_error: o.panel_error })) });
});
app.post('/api/admin/orders/:id/provision', requireAdmin, async (req, res) => {
  const id = asInt(req.params.id, 1, Number.MAX_SAFE_INTEGER);
  if (!id) return jsonError(res, 400, 'invalid_order_id');
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await client.query('SELECT * FROM orders WHERE id=$1 FOR UPDATE', [id]);
    const order = result.rows[0];
    if (!order) throw new Error('order_not_found');
    if (order.status === 'delivered') { await client.query('COMMIT'); return res.json({ ok: true, order: publicOrder(order) }); }
    if (order.status === 'provisioning') throw new Error('provisioning_in_progress');
    if (order.payment_status === 'unpaid') await client.query("UPDATE orders SET payment_status='paid' WHERE id=$1", [id]);
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK');
    return jsonError(res, 400, error.message);
  } finally { client.release(); }
  try {
    const order = await provisionOrder(id);
    res.json({ ok: true, order: publicOrder(order) });
  } catch (error) { jsonError(res, 502, 'pasarguard_provision_failed', { detail: String(error.message || '').slice(0, 300) }); }
});
app.post('/api/admin/orders/:id/cancel', requireAdmin, async (req, res) => {
  const id = asInt(req.params.id, 1, Number.MAX_SAFE_INTEGER);
  if (!id) return jsonError(res, 400, 'invalid_order_id');
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await client.query('SELECT * FROM orders WHERE id=$1 FOR UPDATE', [id]);
    const order = result.rows[0];
    if (!order) throw new Error('order_not_found');
    if (order.status === 'delivered') throw new Error('delivered_order_cannot_be_canceled_automatically');
    if (order.status === 'canceled') { await client.query('COMMIT'); return res.json({ ok: true }); }
    if (order.payment_status === 'paid') {
      await client.query('UPDATE users SET balance=balance+$2 WHERE id=$1', [order.user_id, order.price]);
      await client.query('INSERT INTO transactions(user_id,amount,note,order_id) VALUES($1,$2,$3,$4)', [order.user_id, order.price, `عودت وجه سفارش #${id}`, id]);
      await client.query("UPDATE orders SET payment_status='refunded' WHERE id=$1", [id]);
    }
    await client.query("UPDATE orders SET status='canceled' WHERE id=$1", [id]);
    await client.query('COMMIT');
    res.json({ ok: true });
  } catch (error) {
    await client.query('ROLLBACK');
    jsonError(res, 400, error.message);
  } finally { client.release(); }
});
app.get('/api/admin/resellers', requireAdmin, async (req, res) => {
  const result = await pool.query('SELECT id,telegram,gb,period,budget,notes,status,created_at FROM resellers ORDER BY created_at DESC LIMIT 100');
  res.json({ ok: true, resellers: result.rows.map(r => ({ ...r, budget: Number(r.budget) })) });
});
app.put('/api/admin/resellers/:id/status', requireAdmin, async (req, res) => {
  const id = asInt(req.params.id, 1, Number.MAX_SAFE_INTEGER);
  const status = String(req.body.status || '');
  if (!id || !['new','contacted','done'].includes(status)) return jsonError(res, 400, 'invalid_reseller_status');
  await pool.query('UPDATE resellers SET status=$2 WHERE id=$1', [id, status]);
  res.json({ ok: true });
});
app.put('/api/admin/plans', requireAdmin, async (req, res) => {
  const plans = Array.isArray(req.body.plans) ? req.body.plans : [];
  if (!plans.length || plans.length > 50) return jsonError(res, 400, 'invalid_plans');
  const clean = [];
  for (let i = 0; i < plans.length; i++) {
    const p = plans[i];
    const name = String(p.name || '').trim().slice(0, 80);
    const type = p.type === 'fulltunnel' ? 'fulltunnel' : 'normal';
    const gb = asInt(p.gb, 1, 100000);
    const price = asInt(p.price, 1, 1_000_000_000_000);
    const templateId = asInt(p.template_id, 1, 2_147_483_647);
    if (!name || !gb || !price || !templateId) return jsonError(res, 400, 'each_plan_requires_name_gb_price_and_template_id');
    clean.push({ id: String(p.id || crypto.randomUUID()), name, type, gb, price, templateId, sort: i });
  }
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('UPDATE plans SET active=false');
    for (const p of clean) {
      await client.query(
        `INSERT INTO plans(id,name,type,gb,price,template_id,active,sort_order)
         VALUES($1,$2,$3,$4,$5,$6,true,$7)
         ON CONFLICT(id) DO UPDATE SET name=EXCLUDED.name,type=EXCLUDED.type,gb=EXCLUDED.gb,price=EXCLUDED.price,template_id=EXCLUDED.template_id,active=true,sort_order=EXCLUDED.sort_order`,
        [p.id, p.name, p.type, p.gb, p.price, p.templateId, p.sort]
      );
    }
    await client.query('COMMIT');
    res.json({ ok: true });
  } catch (error) {
    await client.query('ROLLBACK');
    jsonError(res, 500, 'plans_save_failed');
  } finally { client.release(); }
});

app.get('/api/admin/pasarguard/status', requireAdmin, async (req, res) => {
  if (!PANEL_BASE_URL || !PANEL_API_KEY) return res.json({ ok: true, configured: false });
  try {
    await panelRequest('/api/admin/users?limit=1');
    res.json({ ok: true, configured: true, reachable: true });
  } catch (error) {
    res.json({ ok: true, configured: true, reachable: false, error: String(error.message || '').slice(0, 200) });
  }
});

app.use('/api', (req, res) => jsonError(res, 404, 'not_found'));
app.use(express.static(path.join(__dirname, 'public'), { index: 'index.html', maxAge: IS_PROD ? '1h' : 0 }));
app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));
app.use((error, req, res, next) => {
  console.error('Unhandled request error:', error.message);
  if (res.headersSent) return next(error);
  res.status(error.type === 'entity.too.large' ? 413 : 500).json({ ok: false, error: error.type === 'entity.too.large' ? 'payload_too_large' : 'internal_error' });
});

(async () => {
  await initDb();
  app.listen(PORT, '0.0.0.0', () => console.log(`TM NETWORK listening on ${PORT}`));
})().catch(error => {
  console.error('Startup failed:', error);
  process.exit(1);
});

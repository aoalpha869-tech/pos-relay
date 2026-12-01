/**
 * POS Relay + License API Server  (نسخة آمنة + لا تنام)
 * =====================================================
 *  - Relay Server  : ربط الهاتف (scanner) بالـ POS عبر WebSocket
 *  - License API   : إدارة مفاتيح التفعيل السحابية
 *  - Dashboard     : محمية بتوكن سري (dash token) لكل محل
 *  - Keep-Alive    : self-ping يمنع نوم السيرفر على Render المجاني
 *
 * متغيرات البيئة على Render:
 *   DATABASE_URL          — رابط PostgreSQL (يُضاف تلقائياً عند ربط القاعدة)
 *   ADMIN_SECRET          — كلمة مرور السوبر أدمن (إجبارية — لا قيمة افتراضية)
 *   ALLOWED_ORIGINS       — (اختياري) نطاقات مسموح بها مفصولة بفواصل، مثال:
 *                           https://tauri.localhost,tauri://localhost
 *                           إن لم تُضبط يُسمح للجميع (الحماية تتم بالتوكن/كلمة السر).
 *   RENDER_EXTERNAL_URL   — يضبطه Render تلقائياً، يُستخدم للـ keep-alive
 */

const express   = require('express');
const { WebSocketServer } = require('ws');
const http      = require('http');
const path      = require('path');
const fs        = require('fs');
const { Pool }  = require('pg');
const crypto    = require('crypto');
const zlib      = require('zlib');

// ─────────────────────────────────────────────
//  تحقق إجباري من ADMIN_SECRET عند الإقلاع
// ─────────────────────────────────────────────
const ADMIN_SECRET = process.env.ADMIN_SECRET;
if (!ADMIN_SECRET || ADMIN_SECRET.length < 8) {
  console.error('[FATAL] متغير البيئة ADMIN_SECRET غير مضبوط أو قصير جداً (8 أحرف على الأقل).');
  console.error('        اضبطه في إعدادات Render > Environment ثم أعد النشر.');
  process.exit(1);
}

const app    = express();
const server = http.createServer(app);
const wss    = new WebSocketServer({ server });

// ─────────────────────────────────────────────
//  CORS — مفتوح بالكامل، ومُطبَّق قبل أي شيء آخر (حتى قبل express.json())
//  باش هيدرز الـ CORS تتبعث حتى مع أخطاء زي 413 (حمولة كبيرة) وماشي غير عند النجاح
//  (التحقق الحقيقي يتم عبر التوكن فكل طلب، ماشي عبر الـ Origin)
// ─────────────────────────────────────────────
app.use((req, res, next) => {
  const origin = req.headers.origin;
  res.header('Access-Control-Allow-Origin', origin || '*');
  res.header('Vary', 'Origin, Accept-Encoding');
  res.header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
  res.header('Access-Control-Allow-Headers', 'Content-Type, Authorization, x-admin-password, x-dash-token');
  res.header('Access-Control-Expose-Headers', 'X-Sub-Status, X-Quota-Used, X-Quota-Limit, X-Quota-Pct, X-Sub-Expires, X-Sub-Days-Left, X-Sub-Plan, X-Sub-Code, X-Sub-Reset, X-Dash-Used');
  if (req.method === 'OPTIONS') return res.sendStatus(200);
  next();
});

// حد أقصى أكبر لحجم الـ JSON (كاتالوغات كبيرة: آلاف المنتجات/المبيعات فطلب واحد،
// وأحياناً تتجاوز 100 ميغا بسبب صور المنتجات المُخزَّنة base64 — انظر stripHeavyImages تحت)
app.use(express.json({ limit: '250mb' }));

// ─────────────────────────────────────────────
//  تنظيف الصور الثقيلة (base64) من بيانات POS الضخمة
//  قبل تخزينها فـ Postgres أو تمريرها للهاتف/اللوحة —
//  الصور غير ضرورية لا للوحة المتابعة ولا لعمليات البيع عن بُعد،
//  وهي المسؤولة عادة عن أغلب حجم البيانات (عشرات/مئات الميغا لآلاف المنتجات)
// ─────────────────────────────────────────────
function stripHeavyImages(node, depth) {
  depth = depth || 0;
  if (depth > 12 || node == null) return node;
  if (typeof node === 'string') {
    // أي سلسلة base64 لصورة أطول من 500 حرف تُحذف (تُستبدل بـ null)
    if (node.length > 500 && node.slice(0, 11) === 'data:image/') return null;
    return node;
  }
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) node[i] = stripHeavyImages(node[i], depth + 1);
    return node;
  }
  if (typeof node === 'object') {
    for (const k in node) node[k] = stripHeavyImages(node[k], depth + 1);
    return node;
  }
  return node;
}

// يطبّق التنظيف على بيانات POS الواردة، سواء كانت كائن مباشر (لقطة اللوحة)
// أو نص JSON مُغلَّف داخل {status, body} (رد api_request لتطبيق الهاتف)
function sanitizePosData(data) {
  try {
    if (data && typeof data.body === 'string') {
      const parsed = JSON.parse(data.body);
      data.body = JSON.stringify(stripHeavyImages(parsed));
      return data;
    }
    return stripHeavyImages(data);
  } catch (e) {
    return data; // إن فشل التحليل (بيانات غير JSON)، مرّرها كما هي بدل ما نكسر التدفق
  }
}

// ─────────────────────────────────────────────
//  قاعدة البيانات PostgreSQL
// ─────────────────────────────────────────────
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

async function initDB() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS licenses (
      key          TEXT PRIMARY KEY,
      type         TEXT NOT NULL,
      duration     INTEGER NOT NULL,
      created_at   DATE NOT NULL DEFAULT CURRENT_DATE,
      activated_at DATE DEFAULT NULL,
      expires_at   DATE DEFAULT NULL,
      instance_id  TEXT DEFAULT NULL,
      note         TEXT DEFAULT '',
      revoked      INTEGER NOT NULL DEFAULT 0
    )
  `);
  await pool.query(`
    ALTER TABLE licenses ADD COLUMN IF NOT EXISTS revoked INTEGER NOT NULL DEFAULT 0
  `).catch(() => {});
  await pool.query(`
    CREATE TABLE IF NOT EXISTS client_snapshots (
      license_key   TEXT PRIMARY KEY REFERENCES licenses(key) ON DELETE CASCADE,
      last_seen     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      is_online     BOOLEAN NOT NULL DEFAULT FALSE,
      room_id       TEXT DEFAULT NULL,
      token         TEXT DEFAULT NULL
    )
  `);
  await pool.query(`
    ALTER TABLE client_snapshots ADD COLUMN IF NOT EXISTS token TEXT DEFAULT NULL
  `).catch(() => {});
  // إزالة عمود اللقطات القديم نهائياً (لا نخزّن أي بيانات POS في هذه القاعدة)
  await pool.query(`ALTER TABLE client_snapshots DROP COLUMN IF EXISTS snapshot`).catch(() => {});

  // ── جدول اشتراكات الاتصال السحابي والحصة الشهرية (200 MB افتراضياً) ──
  await pool.query(`
    CREATE TABLE IF NOT EXISTS cloud_subscriptions (
      room_id         TEXT PRIMARY KEY,
      note            TEXT DEFAULT '',
      status          TEXT NOT NULL DEFAULT 'locked',
      plan_type       TEXT DEFAULT NULL,
      months          INTEGER NOT NULL DEFAULT 0,
      cycle_index     INTEGER NOT NULL DEFAULT 1,
      quota_mb        INTEGER NOT NULL DEFAULT 200,
      used_bytes      BIGINT NOT NULL DEFAULT 0,
      total_bytes     BIGINT NOT NULL DEFAULT 0,
      dash_bytes      BIGINT NOT NULL DEFAULT 0,
      activated_at    TIMESTAMPTZ DEFAULT NULL,
      cycle_reset_at  TIMESTAMPTZ DEFAULT NULL,
      expires_at      TIMESTAMPTZ DEFAULT NULL,
      last_token      TEXT DEFAULT NULL,
      last_seen       TIMESTAMPTZ DEFAULT NULL,
      updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
  await pool.query(`ALTER TABLE cloud_subscriptions ADD COLUMN IF NOT EXISTS dash_bytes BIGINT NOT NULL DEFAULT 0`).catch(() => {});
  // ترقية/بذر أي غرف مسجّلة مسبقاً في client_snapshots بحالة مقفلة افتراضياً
  await pool.query(`
    INSERT INTO cloud_subscriptions (room_id, last_token, last_seen, note)
    SELECT cs.room_id, cs.token, cs.last_seen, COALESCE(l.note, '')
    FROM client_snapshots cs
    LEFT JOIN licenses l ON l.key = cs.license_key
    WHERE cs.room_id IS NOT NULL
    ON CONFLICT (room_id) DO UPDATE SET
      last_token = COALESCE(EXCLUDED.last_token, cloud_subscriptions.last_token),
      note = CASE WHEN COALESCE(cloud_subscriptions.note, '') = '' THEN EXCLUDED.note ELSE cloud_subscriptions.note END
  `).catch(() => {});

  await preloadSubscriptions();
  console.log('[DB] جداول قاعدة البيانات جاهزة');
}
initDB().catch(err => console.error('[DB] فشل إنشاء الجداول:', err.message));

// ─────────────────────────────────────────────
//  محرك اشتراكات السحابة والحصة الشهرية (200 MB)
// ─────────────────────────────────────────────
const DEFAULT_QUOTA_MB = 200; // يمكن تغيير السقف الافتراضي هنا أو لكل عميل من لوحة الأدمن
const BYTES_PER_MB     = 1024 * 1024;
const TZ_OFFSET_MS     = 60 * 60 * 1000; // توقيت الجزائر UTC+1

const subCache = new Map(); // roomId -> sub state object

function _hydrateSubRow(row) {
  if (!row) return null;
  return {
    room_id:        row.room_id,
    note:           row.note || '',
    status:         row.status || 'locked',
    plan_type:      row.plan_type || null,
    months:         Number(row.months || 0),
    cycle_index:    Number(row.cycle_index || 1),
    quota_mb:       Math.max(1, Number(row.quota_mb || DEFAULT_QUOTA_MB)),
    used_bytes:     Number(row.used_bytes || 0), // pg returns BIGINT as string
    total_bytes:    Number(row.total_bytes || 0),
    dash_bytes:     Number(row.dash_bytes || 0),
    activated_at:   row.activated_at ? new Date(row.activated_at) : null,
    cycle_reset_at: row.cycle_reset_at ? new Date(row.cycle_reset_at) : null,
    expires_at:     row.expires_at ? new Date(row.expires_at) : null,
    last_token:     row.last_token || null,
    last_seen:      row.last_seen ? new Date(row.last_seen) : null,
    _dirty:         false
  };
}

async function preloadSubscriptions() {
  try {
    const r = await pool.query('SELECT * FROM cloud_subscriptions');
    for (const row of r.rows) {
      subCache.set(row.room_id, _hydrateSubRow(row));
    }
    console.log(`[SUB] تم تحميل ${subCache.size} سجل اشتراك سحابي`);
  } catch (err) {
    console.error('[SUB] فشل تحميل الاشتراكات:', err.message);
  }
}

async function getSub(roomId) {
  if (!roomId) return null;
  if (subCache.has(roomId)) return subCache.get(roomId);
  try {
    const r = await pool.query('SELECT * FROM cloud_subscriptions WHERE room_id = $1', [roomId]);
    if (r.rows.length > 0) {
      const sub = _hydrateSubRow(r.rows[0]);
      subCache.set(roomId, sub);
      return sub;
    }
  } catch (_) {}
  return null;
}

/** إضافة أشهر تقويمية بدقة بتوقيت الجزائر مع تثبيت يوم التفعيل */
function addMonthsAnchored(anchorDate, monthsToAdd) {
  const base = new Date(anchorDate.getTime() + TZ_OFFSET_MS);
  const y    = base.getUTCFullYear();
  const m    = base.getUTCMonth() + monthsToAdd;
  const day  = base.getUTCDate();
  const lastDay = new Date(Date.UTC(y, m + 1, 0)).getUTCDate();
  const shifted = new Date(Date.UTC(
    y, m, Math.min(day, lastDay),
    base.getUTCHours(), base.getUTCMinutes(), base.getUTCSeconds(), base.getUTCMilliseconds()
  ));
  return new Date(shifted.getTime() - TZ_OFFSET_MS);
}

/** تسجيل/تحديث الغرفة عند اتصال الـ POS حتى تظهر فوراً في لوحة الأدمن (مقفلة افتراضياً) */
function ensureRoomRecord(roomId, token) {
  if (!roomId) return;
  const now = new Date();
  let sub = subCache.get(roomId);
  if (!sub) {
    sub = {
      room_id: roomId, note: '', status: 'locked', plan_type: null,
      months: 0, cycle_index: 1, quota_mb: DEFAULT_QUOTA_MB,
      used_bytes: 0, total_bytes: 0, dash_bytes: 0,
      activated_at: null, cycle_reset_at: null, expires_at: null,
      last_token: token || null, last_seen: now, _dirty: false, _lastTouchAt: Date.now()
    };
    subCache.set(roomId, sub);
    pool.query(
      `INSERT INTO cloud_subscriptions (room_id, last_token, last_seen)
       VALUES ($1, $2, $3)
       ON CONFLICT (room_id) DO UPDATE SET
         last_token = COALESCE(EXCLUDED.last_token, cloud_subscriptions.last_token),
         last_seen  = EXCLUDED.last_seen`,
      [roomId, token || null, now]
    ).then(async () => {
      const r = await pool.query('SELECT * FROM cloud_subscriptions WHERE room_id = $1', [roomId]);
      if (r.rows.length) {
        const cur = subCache.get(roomId);
        const hyd = _hydrateSubRow(r.rows[0]);
        if (cur && cur._dirty) {
          hyd.used_bytes = Math.max(hyd.used_bytes, cur.used_bytes || 0);
          hyd.total_bytes = Math.max(hyd.total_bytes, cur.total_bytes || 0);
          hyd.dash_bytes = Math.max(hyd.dash_bytes, cur.dash_bytes || 0);
          hyd._dirty = true;
        }
        subCache.set(roomId, hyd);
      }
    }).catch(() => {});
    return;
  }

  const tokenChanged = !!(token && token !== sub.last_token);
  const staleTouch   = !sub._lastTouchAt || (Date.now() - sub._lastTouchAt > 300000);
  if (token) sub.last_token = token;
  sub.last_seen = now;
  if (tokenChanged || staleTouch) {
    sub._lastTouchAt = Date.now();
    pool.query(
      `UPDATE cloud_subscriptions SET last_token = COALESCE($2, last_token), last_seen = $3, updated_at = NOW() WHERE room_id = $1`,
      [roomId, token || null, now]
    ).catch(() => {});
  }
}

async function flushSubState(sub) {
  if (!sub || !sub.room_id) return;
  sub._dirty = false;
  try {
    await pool.query(
      `UPDATE cloud_subscriptions
       SET used_bytes = $2, total_bytes = $3, dash_bytes = $4, cycle_index = $5, cycle_reset_at = $6,
           last_token = COALESCE($7, last_token), last_seen = COALESCE($8, last_seen), updated_at = NOW()
       WHERE room_id = $1`,
      [
        sub.room_id,
        Math.round(sub.used_bytes || 0),
        Math.round(sub.total_bytes || 0),
        Math.round(sub.dash_bytes || 0),
        sub.cycle_index || 1,
        sub.cycle_reset_at || null,
        sub.last_token || null,
        sub.last_seen || null
      ]
    );
  } catch (err) {
    sub._dirty = true;
    console.error('[SUB] فشل حفظ الاستهلاك:', err.message);
  }
}

setInterval(() => {
  for (const sub of subCache.values()) {
    if (sub._dirty) flushSubState(sub);
  }
}, 4000);

function flushAllDirtySync() {
  const tasks = [];
  for (const sub of subCache.values()) {
    if (sub._dirty) tasks.push(flushSubState(sub));
  }
  return Promise.allSettled(tasks);
}
process.on('SIGTERM', () => { flushAllDirtySync().finally(() => process.exit(0)); });
process.on('SIGINT',  () => { flushAllDirtySync().finally(() => process.exit(0)); });

/** تدوير الباقة الشهرية (200 MB كل شهر) تلقائياً في الاشتراكات متعددة الأشهر */
function rolloverSubCycleIfNeeded(sub) {
  if (!sub || sub.status !== 'active' || sub.plan_type !== 'monthly' || !sub.activated_at || !sub.expires_at) return;
  const nowMs = Date.now();
  const expMs = sub.expires_at.getTime();
  if (nowMs >= expMs) return;

  let changed = false;
  let guard = 0;
  while (sub.cycle_reset_at && nowMs >= sub.cycle_reset_at.getTime() && nowMs < expMs && guard < 1200) {
    guard++;
    sub.cycle_index = (sub.cycle_index || 1) + 1;
    let nextReset = addMonthsAnchored(sub.activated_at, sub.cycle_index);
    if (nextReset.getTime() > expMs) nextReset = sub.expires_at;
    sub.cycle_reset_at = nextReset;
    sub.used_bytes = 0;
    changed = true;
  }
  if (changed) {
    sub._dirty = true;
    flushSubState(sub);
  }
}

function evaluateSubscription(sub) {
  if (!sub) {
    const limit = DEFAULT_QUOTA_MB * BYTES_PER_MB;
    return {
      allowed: false, code: 'sub_locked', effectiveStatus: 'locked',
      message: 'الخدمة السحابية مقفلة — يرجى تفعيل الاشتراك من الإدارة',
      quotaMb: DEFAULT_QUOTA_MB, quotaBytes: limit, usedBytes: 0, totalBytes: 0,
      pct: 0, activatedAt: null, cycleResetAt: null, expiresAt: null, daysLeft: 0,
      planType: null, months: 0
    };
  }
  rolloverSubCycleIfNeeded(sub);

  const quotaMb    = Math.max(1, Number(sub.quota_mb || DEFAULT_QUOTA_MB));
  const quotaBytes = quotaMb * BYTES_PER_MB;
  const usedBytes  = Math.max(0, Number(sub.used_bytes || 0));
  const totalBytes = Math.max(0, Number(sub.total_bytes || 0));
  const pct        = Math.min(100, Math.round((usedBytes / quotaBytes) * 1000) / 10);
  const nowMs      = Date.now();
  const expMs      = sub.expires_at ? sub.expires_at.getTime() : 0;
  const daysLeft   = expMs > nowMs ? Math.ceil((expMs - nowMs) / 86400000) : 0;

  let allowed = true, code = 'active', effectiveStatus = 'active', message = '';
  if (sub.status === 'locked') {
    allowed = false; code = 'sub_locked'; effectiveStatus = 'locked';
    message = 'الخدمة السحابية مقفلة — يرجى تفعيل الاشتراك من الإدارة';
  } else if (sub.status === 'suspended') {
    allowed = false; code = 'sub_suspended'; effectiveStatus = 'suspended';
    message = 'تم إيقاف الاشتراك السحابي مؤقتاً — تواصل مع الإدارة';
  } else if (!sub.expires_at || nowMs >= expMs) {
    allowed = false; code = 'sub_expired'; effectiveStatus = 'expired';
    message = 'انتهت مدة الاشتراك السحابي — يرجى التجديد للمتابعة';
  } else if (usedBytes >= quotaBytes) {
    allowed = false; code = 'quota_exceeded'; effectiveStatus = 'quota_exceeded';
    message = `نفدت باقة الاتصال الشهرية (${quotaMb} MB) — تواصل مع الإدارة أو انتظر التجديد الشهري`;
  }

  return {
    allowed, code, effectiveStatus, message,
    quotaMb, quotaBytes, usedBytes, totalBytes, pct,
    activatedAt:  sub.activated_at   ? sub.activated_at.toISOString()   : null,
    cycleResetAt: sub.cycle_reset_at ? sub.cycle_reset_at.toISOString() : null,
    expiresAt:    sub.expires_at     ? sub.expires_at.toISOString()     : null,
    daysLeft,
    planType: sub.plan_type || null,
    months: Number(sub.months || 0)
  };
}

function publicSubSummary(ev, sub) {
  return {
    status:         ev.effectiveStatus,
    code:           ev.code,
    plan_type:      ev.planType,
    months:         ev.months,
    quota_mb:       ev.quotaMb,
    quota_bytes:    ev.quotaBytes,
    used_bytes:     ev.usedBytes,
    used_mb:        Math.round((ev.usedBytes / BYTES_PER_MB) * 100) / 100,
    remaining_mb:   Math.max(0, Math.round(((ev.quotaBytes - ev.usedBytes) / BYTES_PER_MB) * 100) / 100),
    total_bytes:    ev.totalBytes,
    pct:            ev.pct,
    activated_at:   ev.activatedAt,
    cycle_reset_at: ev.cycleResetAt,
    expires_at:     ev.expiresAt,
    days_left:      ev.daysLeft,
    note:           sub ? (sub.note || '') : ''
  };
}

function setSubHeaders(res, ev) {
  if (!ev) return;
  res.set('X-Sub-Status',    ev.effectiveStatus);
  res.set('X-Sub-Code',      ev.code);
  res.set('X-Quota-Used',    String(Math.round(ev.usedBytes)));
  res.set('X-Quota-Limit',   String(Math.round(ev.quotaBytes)));
  res.set('X-Quota-Pct',     String(ev.pct));
  res.set('X-Sub-Expires',   ev.expiresAt ? ev.expiresAt.slice(0, 10) : '');
  res.set('X-Sub-Reset',     ev.cycleResetAt ? ev.cycleResetAt.slice(0, 10) : '');
  res.set('X-Sub-Days-Left', String(ev.daysLeft));
  res.set('X-Sub-Plan',      ev.planType === 'trial_7d' ? 'trial_7d' : (ev.months ? 'm' + ev.months : 'locked'));
}

function setDashHeaders(res, sub) {
  res.set('X-Dash-Used', String(Math.round(sub ? (sub.dash_bytes || 0) : 0)));
}

function meterRoomUsage(roomId, bytes) {
  if (!roomId || !bytes || bytes <= 0) return null;
  const sub = subCache.get(roomId);
  if (!sub) return null;
  const prevUsed = Number(sub.used_bytes || 0);
  const quotaBytes = Math.max(1, Number(sub.quota_mb || DEFAULT_QUOTA_MB)) * BYTES_PER_MB;
  sub.used_bytes  = prevUsed + bytes;
  sub.total_bytes = Number(sub.total_bytes || 0) + bytes;
  sub._dirty = true;
  if (prevUsed < quotaBytes && sub.used_bytes >= quotaBytes) {
    flushSubState(sub);
  }
  return sub;
}

/** حساب استهلاك صفحة الداشبورد الخاصة منفصلاً — لا يخصم من باقة الزبون في التطبيق */
function meterDashUsage(roomId, bytes) {
  if (!roomId || !bytes || bytes <= 0) return null;
  const sub = subCache.get(roomId);
  if (!sub) return null;
  sub.dash_bytes = Number(sub.dash_bytes || 0) + bytes;
  sub._dirty = true;
  return sub;
}

// ─────────────────────────────────────────────
//  أدوات مساعدة
// ─────────────────────────────────────────────

/** مقارنة آمنة ضد timing attacks */
function safeEqual(a, b) {
  const ba = Buffer.from(String(a || ''));
  const bb = Buffer.from(String(b || ''));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function checkAdmin(password) {
  return safeEqual(password, ADMIN_SECRET);
}

function generateKey() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const part  = () => Array.from({ length: 4 }, () =>
    chars[crypto.randomInt(0, chars.length)]
  ).join('');
  return `${part()}-${part()}-${part()}-${part()}`;
}

// توقيت الجزائر UTC+1 — نحسب التاريخ محلياً لا بتوقيت UTC حتى تتطابق الأيام مع ساعة المستخدم (TZ_OFFSET_MS معرّف أعلاه)
function today()      { return new Date(Date.now() + TZ_OFFSET_MS).toISOString().slice(0, 10); }
function addDays(d)   { const x = new Date(Date.now() + TZ_OFFSET_MS); x.setUTCDate(x.getUTCDate() + d); return x.toISOString().slice(0, 10); }
// يحوّل أي قيمة تاريخ (Date من PostgreSQL أو نص) إلى صيغة موحّدة YYYY-MM-DD
// مهم جداً: بدونه تُقارَن كائنات Date بنصوص فتفشل المقارنة وتبقى التراخيص المنتهية "صالحة"
function toDateStr(d) {
  if (!d) return null;
  if (typeof d === 'string') return d.slice(0, 10);
  try { return new Date(d).toISOString().slice(0, 10); } catch (_) { return null; }
}

// ─────────────────────────────────────────────
//  Rate limiting بسيط في الذاكرة (ضد brute-force)
// ─────────────────────────────────────────────
const hits = new Map(); // ip -> { count, ts }
function rateLimit(maxPerMin) {
  return (req, res, next) => {
    const ip = req.headers['x-forwarded-for']?.split(',')[0]?.trim() || req.socket.remoteAddress || 'unknown';
    const now = Date.now();
    const rec = hits.get(ip) || { count: 0, ts: now };
    if (now - rec.ts > 60000) { rec.count = 0; rec.ts = now; }
    rec.count++;
    hits.set(ip, rec);
    if (rec.count > maxPerMin) {
      return res.status(429).json({ error: 'طلبات كثيرة جداً — حاول بعد دقيقة' });
    }
    next();
  };
}
// تنظيف دوري للذاكرة
setInterval(() => {
  const now = Date.now();
  for (const [ip, rec] of hits) if (now - rec.ts > 120000) hits.delete(ip);
}, 120000);

function requireAdmin(req, res, next) {
  const pass = req.body?.admin_password || req.headers['x-admin-password'];
  if (!checkAdmin(pass)) {
    return res.status(401).json({ error: 'كلمة مرور غير صحيحة' });
  }
  next();
}

// ═════════════════════════════════════════════
//  LICENSE API
// ═════════════════════════════════════════════
app.post('/api/license/activate', rateLimit(20), async (req, res) => {
  const { key, instance_id } = req.body || {};
  if (!key || !instance_id) return res.status(400).json({ error: 'key و instance_id مطلوبان' });
  try {
    const result = await pool.query('SELECT * FROM licenses WHERE key = $1', [key.toUpperCase().trim()]);
    if (result.rows.length === 0) return res.json({ ok: false, error: 'المفتاح غير صحيح أو غير موجود' });
    const lic = result.rows[0];
    if (lic.instance_id && lic.instance_id !== instance_id)
      return res.json({ ok: false, error: 'هذا المفتاح مُستخدم بالفعل على نسخة أخرى' });
    if (lic.revoked) return res.json({ ok: false, error: 'تم إلغاء هذا الترخيص', revoked: true });

    const isFirstActivation = !lic.activated_at;
    let expires_at = lic.expires_at;
    if (isFirstActivation) {
      expires_at = lic.duration === 0 ? null : addDays(lic.duration);
      await pool.query(
        `UPDATE licenses SET activated_at = $1, expires_at = $2, instance_id = $3 WHERE key = $4`,
        [today(), expires_at, instance_id, lic.key]
      );
      await pool.query(
        `INSERT INTO client_snapshots (license_key, last_seen, is_online, room_id)
         VALUES ($1, NOW(), FALSE, $2) ON CONFLICT (license_key) DO NOTHING`,
        [lic.key, instance_id]
      ).catch(() => {});
    }
    // توحيد صيغة التاريخ قبل المقارنة (إصلاح الخلل: Date مقابل نص كان يفشل دائماً)
    const exp = toDateStr(expires_at);
    if (exp && exp <= today())
      return res.json({ ok: false, error: 'انتهت صلاحية هذا المفتاح', expired: true });

    let days_left = -1;
    if (exp) days_left = Math.max(0, Math.ceil((new Date(exp) - new Date(today())) / 86400000));
    res.json({ ok: true, type: lic.type, expires_at: exp || null, days_left,
      activated_at: isFirstActivation ? today() : toDateStr(lic.activated_at) });
  } catch (err) {
    console.error('[license/activate]', err.message);
    res.status(500).json({ error: 'خطأ في الخاد��' });
  }
});

app.post('/api/license/verify', rateLimit(40), async (req, res) => {
  const { key, instance_id, room_id } = req.body || {};
  if (!key || !instance_id) return res.status(400).json({ ok: false, error: 'key و instance_id مطلوبان' });
  try {
    const result = await pool.query(
      'SELECT * FROM licenses WHERE key = $1 AND instance_id = $2',
      [key.toUpperCase().trim(), instance_id]
    );
    if (result.rows.length === 0) return res.json({ ok: false, error: 'الترخيص غير موجود' });
    const lic = result.rows[0];
    if (lic.revoked) return res.json({ ok: false, error: 'تم إلغاء هذا الترخيص', revoked: true });
    // توحيد صيغة التاريخ قبل المقارنة (إصلاح الخلل: Date مقابل نص كان يفشل دائماً)
    const exp = toDateStr(lic.expires_at);
    if (exp && exp <= today())
      return res.json({ ok: false, error: 'انتهت صلاحية الترخيص', expired: true });

    let days_left = -1;
    if (exp) days_left = Math.max(0, Math.ceil((new Date(exp) - new Date(today())) / 86400000));
    if (room_id && room_id.trim()) {
      pool.query(
        `INSERT INTO client_snapshots (license_key, last_seen, is_online, room_id)
         VALUES ($1, NOW(), FALSE, $2)
         ON CONFLICT (license_key) DO UPDATE SET room_id = $2, last_seen = NOW()`,
        [lic.key, room_id.trim()]
      ).catch(() => {});
    }
    res.json({ ok: true, type: lic.type, expires_at: exp || null, days_left });
  } catch (err) {
    console.error('[license/verify]', err.message);
    res.status(500).json({ ok: false, error: 'خطأ في الخادم' });
  }
});

app.post('/api/license/register-room', rateLimit(40), async (req, res) => {
  const { key, instance_id, room_id } = req.body || {};
  if (!key || !instance_id || !room_id)
    return res.status(400).json({ ok: false, error: 'key و instance_id و room_id مطلوبة' });
  try {
    const result = await pool.query(
      'SELECT key FROM licenses WHERE key = $1 AND instance_id = $2 AND revoked = 0',
      [key.toUpperCase().trim(), instance_id]
    );
    if (result.rows.length === 0) return res.json({ ok: false, error: 'الترخيص غير صالح' });
    const licKey = result.rows[0].key;
    await pool.query(
      `INSERT INTO client_snapshots (license_key, last_seen, is_online, room_id)
       VALUES ($1, NOW(), FALSE, $2)
       ON CONFLICT (license_key) DO UPDATE SET room_id = $2, last_seen = NOW()`,
      [licKey, room_id]
    );
    res.json({ ok: true });
  } catch (err) {
    console.error('[register-room]', err.message);
    res.status(500).json({ ok: false, error: 'خطأ في السيرفر' });
  }
});

// ═════════════════════════════════════════════
//  ADMIN API  (محمية بـ ADMIN_SECRET + rate limit)
// ═════════════════════════════════════════════
app.post('/api/admin/create', rateLimit(30), requireAdmin, async (req, res) => {
  const { type = 'trial', note = '' } = req.body;
  const duration = { trial: 7, trial_day: 1, annual: 365, lifetime: 0 }[type] ?? 7;
  let key, tries = 0;
  do {
    key = generateKey();
    const exists = await pool.query('SELECT 1 FROM licenses WHERE key = $1', [key]);
    if (exists.rows.length === 0) break;
    tries++;
  } while (tries < 10);
  try {
    await pool.query(
      `INSERT INTO licenses (key, type, duration, created_at, note) VALUES ($1, $2, $3, $4, $5)`,
      [key, type, duration, today(), note]
    );
    res.json({ ok: true, key });
  } catch (err) {
    console.error('[admin/create]', err.message);
    res.status(500).json({ error: 'فشل إنشاء المفتاح' });
  }
});

app.get('/api/admin/rooms', rateLimit(30), requireAdmin, async (req, res) => {
  try {
    // السجل الدائم: يدمج اشتراكات السحابة مع الغرف المسجّلة مع التراخيص
    const result = await pool.query(`
      SELECT
        COALESCE(sub.room_id, cs.room_id) AS room_id,
        cs.is_online AS db_online,
        GREATEST(sub.last_seen, cs.last_seen) AS last_seen,
        COALESCE(sub.last_token, cs.token) AS db_token,
        l.key AS license_key,
        COALESCE(NULLIF(sub.note, ''), l.note, '') AS note,
        sub.status AS sub_status,
        sub.plan_type,
        sub.months,
        sub.cycle_index,
        sub.quota_mb,
        sub.used_bytes,
        sub.total_bytes,
        sub.activated_at,
        sub.cycle_reset_at,
        sub.expires_at
      FROM cloud_subscriptions sub
      FULL OUTER JOIN client_snapshots cs ON cs.room_id = sub.room_id
      LEFT JOIN licenses l ON l.key = cs.license_key
      WHERE COALESCE(sub.room_id, cs.room_id) IS NOT NULL
      ORDER BY GREATEST(sub.last_seen, cs.last_seen) DESC NULLS LAST
    `);

    const list = result.rows.map(row => {
      const live = rooms.get(row.room_id);
      const posLive = !!(live && posConnected(live));
      let subObj = subCache.get(row.room_id);
      if (!subObj && row.sub_status) {
        subObj = _hydrateSubRow(row);
        subCache.set(row.room_id, subObj);
      }
      const ev = evaluateSubscription(subObj);
      return {
        room_id: row.room_id,
        token: (live ? live.token : null) || row.db_token || null,
        license_key: row.license_key || null,
        note: row.note || (subObj ? subObj.note : '') || '',
        pos_connected: live ? posLive : !!row.db_online,
        phones_connected: live ? live.phones.filter(p => p.readyState === 1).length : 0,
        pending_requests: live ? live.pendingReqs.size : 0,
        last_seen: row.last_seen || (subObj && subObj.last_seen) || null,
        subscription: publicSubSummary(ev, subObj),
      };
    });

    for (const [id, r] of rooms.entries()) {
      if (!list.find(x => x.room_id === id)) {
        const subObj = subCache.get(id) || null;
        const ev = evaluateSubscription(subObj);
        list.push({
          room_id: id,
          token: r.token,
          license_key: null,
          note: (subObj && subObj.note) || '',
          pos_connected: posConnected(r),
          phones_connected: r.phones.filter(p => p.readyState === 1).length,
          pending_requests: r.pendingReqs.size,
          last_seen: (subObj && subObj.last_seen) || null,
          subscription: publicSubSummary(ev, subObj),
        });
      }
    }

    res.json({ ok: true, count: list.length, default_quota_mb: DEFAULT_QUOTA_MB, rooms: list });
  } catch (err) {
    console.error('[admin/rooms]', err.message);
    res.status(500).json({ ok: false, error: 'فشل جلب قائمة الغرف' });
  }
});

// ── تفعيل / تجديد / تمديد اشتراك السحابة لغرفة معينة (تحكم مباشر من الأدمن) ──
app.post('/api/admin/sub/activate', rateLimit(60), requireAdmin, async (req, res) => {
  const { room_id, plan_type = 'monthly', months = 1, quota_mb, mode = 'fresh', note } = req.body || {};
  const rid = String(room_id || '').trim();
  if (!rid) return res.status(400).json({ ok: false, error: 'room_id مطلوب' });

  const now = new Date();
  const existing = await getSub(rid);
  const effQuotaMb = (quota_mb != null && Number(quota_mb) >= 1)
    ? Math.round(Number(quota_mb))
    : (existing ? existing.quota_mb : DEFAULT_QUOTA_MB);

  let newStatus = 'active';
  let newPlanType = plan_type === 'trial_7d' ? 'trial_7d' : 'monthly';
  let newMonths = newPlanType === 'trial_7d' ? 0 : Math.max(1, Math.min(60, parseInt(months, 10) || 1));
  let newCycleIdx = 1;
  let newUsedBytes = 0;
  let newActivatedAt = now;
  let newCycleResetAt = null;
  let newExpiresAt = null;

  if (newPlanType === 'trial_7d') {
    newExpiresAt = new Date(now.getTime() + 7 * 86400000);
    newCycleResetAt = newExpiresAt;
  } else if (
    mode === 'extend' &&
    existing &&
    existing.status === 'active' &&
    existing.plan_type === 'monthly' &&
    existing.activated_at &&
    existing.expires_at &&
    existing.expires_at.getTime() > now.getTime()
  ) {
    rolloverSubCycleIfNeeded(existing);
    newActivatedAt  = existing.activated_at;
    newMonths       = Math.max(1, (existing.months || 1) + newMonths);
    newCycleIdx     = existing.cycle_index || 1;
    newUsedBytes    = Number(existing.used_bytes || 0);
    newExpiresAt    = addMonthsAnchored(newActivatedAt, newMonths);
    let nextReset   = existing.cycle_reset_at || addMonthsAnchored(newActivatedAt, newCycleIdx);
    if (nextReset.getTime() > newExpiresAt.getTime()) nextReset = newExpiresAt;
    newCycleResetAt = nextReset;
  } else {
    newExpiresAt    = addMonthsAnchored(now, newMonths);
    newCycleResetAt = addMonthsAnchored(now, 1);
  }

  const effNote = note !== undefined ? String(note).trim() : (existing ? existing.note : '');

  try {
    const up = await pool.query(
      `INSERT INTO cloud_subscriptions
         (room_id, note, status, plan_type, months, cycle_index, quota_mb, used_bytes, activated_at, cycle_reset_at, expires_at, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, NOW())
       ON CONFLICT (room_id) DO UPDATE SET
         note           = EXCLUDED.note,
         status         = EXCLUDED.status,
         plan_type      = EXCLUDED.plan_type,
         months         = EXCLUDED.months,
         cycle_index    = EXCLUDED.cycle_index,
         quota_mb       = EXCLUDED.quota_mb,
         used_bytes     = EXCLUDED.used_bytes,
         activated_at   = EXCLUDED.activated_at,
         cycle_reset_at = EXCLUDED.cycle_reset_at,
         expires_at     = EXCLUDED.expires_at,
         updated_at     = NOW()
       RETURNING *`,
      [rid, effNote, newStatus, newPlanType, newMonths, newCycleIdx, effQuotaMb, newUsedBytes, newActivatedAt, newCycleResetAt, newExpiresAt]
    );
    const hydrated = _hydrateSubRow(up.rows[0]);
    subCache.set(rid, hydrated);
    const ev = evaluateSubscription(hydrated);
    res.json({ ok: true, subscription: publicSubSummary(ev, hydrated) });
  } catch (err) {
    console.error('[admin/sub/activate]', err.message);
    res.status(500).json({ ok: false, error: 'فشل تفعيل الاشتراك السحابي' });
  }
});

// ── إجراءات التحكم المباشر (إيقاف، استئناف، قفل، تصفير استهلاك، تعديل الحصة، ملاحظة) ──
app.post('/api/admin/sub/action', rateLimit(60), requireAdmin, async (req, res) => {
  const { room_id, action, quota_mb, note } = req.body || {};
  const rid = String(room_id || '').trim();
  if (!rid || !action) return res.status(400).json({ ok: false, error: 'room_id و action مطلوبان' });

  try {
    let sub = await getSub(rid);
    if (!sub) {
      await pool.query(
        `INSERT INTO cloud_subscriptions (room_id, note, status, quota_mb)
         VALUES ($1, $2, 'locked', $3) ON CONFLICT (room_id) DO NOTHING`,
        [rid, String(note || '').trim(), DEFAULT_QUOTA_MB]
      );
      sub = await getSub(rid);
    }

    if (action === 'suspend') {
      await pool.query(`UPDATE cloud_subscriptions SET status = 'suspended', updated_at = NOW() WHERE room_id = $1`, [rid]);
      sub.status = 'suspended';
    } else if (action === 'resume') {
      await pool.query(`UPDATE cloud_subscriptions SET status = 'active', updated_at = NOW() WHERE room_id = $1`, [rid]);
      sub.status = 'active';
    } else if (action === 'lock') {
      await pool.query(
        `UPDATE cloud_subscriptions SET status = 'locked', plan_type = NULL, months = 0, used_bytes = 0, activated_at = NULL, cycle_reset_at = NULL, expires_at = NULL, updated_at = NOW() WHERE room_id = $1`,
        [rid]
      );
      Object.assign(sub, { status: 'locked', plan_type: null, months: 0, used_bytes: 0, activated_at: null, cycle_reset_at: null, expires_at: null, _dirty: false });
    } else if (action === 'reset_quota') {
      await pool.query(`UPDATE cloud_subscriptions SET used_bytes = 0, updated_at = NOW() WHERE room_id = $1`, [rid]);
      sub.used_bytes = 0;
      sub._dirty = false;
    } else if (action === 'set_quota') {
      const q = Math.max(1, parseInt(quota_mb, 10) || DEFAULT_QUOTA_MB);
      await pool.query(`UPDATE cloud_subscriptions SET quota_mb = $2, updated_at = NOW() WHERE room_id = $1`, [rid, q]);
      sub.quota_mb = q;
    } else if (action === 'set_note') {
      const n = String(note || '').trim();
      await pool.query(`UPDATE cloud_subscriptions SET note = $2, updated_at = NOW() WHERE room_id = $1`, [rid, n]);
      sub.note = n;
    } else if (action === 'add_room') {
      if (note !== undefined) {
        const n = String(note || '').trim();
        await pool.query(`UPDATE cloud_subscriptions SET note = $2, updated_at = NOW() WHERE room_id = $1`, [rid, n]);
        sub.note = n;
      }
    } else {
      return res.status(400).json({ ok: false, error: 'action غير معروف' });
    }

    const ev = evaluateSubscription(sub);
    res.json({ ok: true, subscription: publicSubSummary(ev, sub) });
  } catch (err) {
    console.error('[admin/sub/action]', err.message);
    res.status(500).json({ ok: false, error: 'فشل تنفيذ الإجراء' });
  }
});

app.post('/api/admin/list', rateLimit(30), requireAdmin, async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM licenses ORDER BY created_at DESC');
    res.json({ ok: true, licenses: result.rows });
  } catch (err) { res.status(500).json({ error: 'فشل جلب القائمة' }); }
});

app.post('/api/admin/delete', rateLimit(30), requireAdmin, async (req, res) => {
  const { key } = req.body;
  if (!key) return res.status(400).json({ error: 'key مطلوب' });
  try {
    await pool.query('DELETE FROM licenses WHERE key = $1', [key.toUpperCase().trim()]);
    res.json({ ok: true });
  } catch (err) { res.status(500).json({ error: 'فشل الحذف' }); }
});

app.post('/api/admin/revoke', rateLimit(30), requireAdmin, async (req, res) => {
  const { key } = req.body;
  if (!key) return res.status(400).json({ error: 'key مطلوب' });
  try {
    const result = await pool.query(
      'UPDATE licenses SET revoked = 1 WHERE key = $1 RETURNING key', [key.toUpperCase().trim()]
    );
    if (result.rowCount === 0) return res.json({ ok: false, error: 'المفتاح غير موجود' });
    res.json({ ok: true, message: 'تم قطع الترخيص — سيُوقف البرنامج عند الاتصال بالإنترنت' });
  } catch (err) { res.status(500).json({ error: 'فشل قطع الترخيص' }); }
});

app.post('/api/admin/unrevoke', rateLimit(30), requireAdmin, async (req, res) => {
  const { key } = req.body;
  if (!key) return res.status(400).json({ error: 'key مطلوب' });
  try {
    const result = await pool.query(
      'UPDATE licenses SET revoked = 0 WHERE key = $1 RETURNING key', [key.toUpperCase().trim()]
    );
    if (result.rowCount === 0) return res.json({ ok: false, error: 'المفتاح غير موجود' });
    res.json({ ok: true, message: 'تم استعادة الترخيص' });
  } catch (err) { res.status(500).json({ error: 'فشل استعادة الترخيص' }); }
});

app.post('/api/admin/reset-instance', rateLimit(30), requireAdmin, async (req, res) => {
  const { key } = req.body;
  if (!key) return res.status(400).json({ error: 'key مطلوب' });
  try {
    await pool.query(
      `UPDATE licenses SET instance_id = NULL, activated_at = NULL, expires_at = NULL WHERE key = $1`,
      [key.toUpperCase().trim()]
    );
    res.json({ ok: true, message: 'تم إعادة تعيين المفتاح — يمكن تفعيله على جهاز جديد' });
  } catch (err) { res.status(500).json({ error: 'فشل إعادة التعيين' }); }
});

app.post('/api/admin/link-room', rateLimit(30), requireAdmin, async (req, res) => {
  const { key, room_id } = req.body || {};
  if (!key || !room_id) return res.status(400).json({ error: 'key و room_id مطلوبان' });
  try {
    const lic = await pool.query('SELECT key FROM licenses WHERE key = $1', [key.toUpperCase().trim()]);
    if (lic.rows.length === 0) return res.json({ ok: false, error: 'المفتاح غير موجود' });
    await pool.query(
      `INSERT INTO client_snapshots (license_key, last_seen, is_online, room_id)
       VALUES ($1, NOW(), FALSE, $2)
       ON CONFLICT (license_key) DO UPDATE SET room_id = $2, last_seen = NOW()`,
      [lic.rows[0].key, room_id.trim()]
    );
    const room = rooms.get(room_id.trim());
    if (room?.pos?.readyState === 1) {
      await pool.query('UPDATE client_snapshots SET is_online = TRUE WHERE license_key = $1', [lic.rows[0].key]);
    }
    res.json({ ok: true });
  } catch (err) {
    console.error('[link-room]', err.message);
    res.status(500).json({ error: 'فشل الربط' });
  }
});

app.post('/api/admin/client-snapshot', rateLimit(30), requireAdmin, async (req, res) => {
  const { key } = req.body;
  if (!key) return res.status(400).json({ error: 'key مطلوب' });
  try {
    const result = await pool.query('SELECT license_key, last_seen, is_online, room_id FROM client_snapshots WHERE license_key = $1', [key.toUpperCase().trim()]);
    res.json({ ok: true, snapshot: result.rows[0] || null });
  } catch (err) { res.status(500).json({ error: 'فشل جلب البيانات' }); }
});

app.get('/api/admin/client-live/:key', rateLimit(30), async (req, res) => {
  const pass = req.headers['x-admin-password'];
  if (!checkAdmin(pass)) return res.status(401).json({ error: 'غير مصرح' });
  const key = req.params.key.toUpperCase().trim();
  const snap = await pool.query(
    'SELECT room_id, is_online FROM client_snapshots WHERE license_key = $1', [key]
  ).catch(() => ({ rows: [] }));
  const row = snap.rows[0];
  if (!row || !row.room_id || !row.is_online)
    return res.status(503).json({ error: 'الجهاز غير متصل حالياً', offline: true });
  const room = getRoom(row.room_id);
  if (!posConnected(room)) {
    await pool.query('UPDATE client_snapshots SET is_online = FALSE WHERE license_key = $1', [key]).catch(() => {});
    return res.status(503).json({ error: 'الجهاز غير متصل حالياً', offline: true });
  }
  const reqId = crypto.randomBytes(8).toString('hex');
  try {
    const data = await posRequest(room, 'dashboard_full_request', reqId, 45000);
    res.json({ ok: true, live: true, data });
  } catch (e) {
    res.status(504).json({ error: 'انتهى وقت الانتظار' });
  }
});

// ═════════════════════════════════════════════
//  Static Pages
// ═════════════════════════════════════════════
function sendFile(res, name) {
  const p = path.join(__dirname, name);
  if (!fs.existsSync(p)) return res.status(404).send(name + ' not found');
  // منع التخزين المؤقت حتى تظهر آخر نسخة دائماً (لا نسخة قديمة مخزّنة)
  res.set('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
  res.set('Pragma', 'no-cache');
  res.set('Expires', '0');
  res.sendFile(p);
}
app.get('/scanner/:roomId',   (req, res) => sendFile(res, 'scanner.html'));
app.get('/dashboard/:roomId', (req, res) => sendFile(res, 'dashboard.html'));
app.get('/health', (_, res) => res.json({ ok: true, rooms: rooms.size, time: new Date() }));
app.get('/admin',  (_, res) => sendFile(res, 'admin.html'));
app.get('/',       (_, res) => sendFile(res, 'download.html'));

// ═════════════════════════════════════════════
//  Relay WebSocket (scanner ↔ POS) + Dashboard token
// ═════════════════════════════════════════════
const rooms = new Map();
function getRoom(id) {
  if (!rooms.has(id))
    rooms.set(id, {
      pos: null, phones: [], pendingReqs: new Map(), token: null,
      pollQueue: [], pollWaiters: [], lastPollAt: 0, // ── وضع الـ HTTP Long-Polling (POS بدون WebSocket)
    });
  return rooms.get(id);
}

const POLL_ALIVE_MS = 40000; // إذا ما توصلش طلب poll جديد خلال هاذ المدة، نعتبروه منقطع (أطول من مدة الـ long-poll: 25 ثانية + هامش أمان)

/** واش الـ POS متصل الآن، سواء عبر WebSocket أو عبر Long-Polling */
function posConnected(room) {
  if (room.pos && room.pos.readyState === 1) return true;
  return (Date.now() - room.lastPollAt) < POLL_ALIVE_MS;
}

/** يرسل رسالة للـ POS: مباشرة عبر WebSocket إذا كان متصل بيه، وإلا يحطها فطابور الـ polling */
function sendToPos(room, obj) {
  if (room.pos && room.pos.readyState === 1) {
    room.pos.send(JSON.stringify(obj));
    return;
  }
  room.pollQueue.push(obj);
  if (room.pollWaiters.length) {
    const waiter = room.pollWaiters.shift();
    const msgs = room.pollQueue.splice(0, room.pollQueue.length);
    waiter(msgs);
  }
}

async function posRequest(room, type, reqId, timeout = 12000, extra = null) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => { room.pendingReqs.delete(reqId); reject(new Error('timeout')); }, timeout);
    room.pendingReqs.set(reqId, { resolve, reject, timer });
    sendToPos(room, extra ? Object.assign({}, extra, { type, reqId }) : { type, reqId });
  });
}

/** التحقق من توكن لوحة المتابعة لغرفة معينة */
function checkDashToken(room, token) {
  // إن لم يكن للغرفة توكن (POS قديم لم يُحدّث) نرفض افتراضياً للأمان
  if (!room || !room.token) return false;
  return safeEqual(token, room.token);
}

/** فحص موحّد للتوكن + اشتراك السحابة + حصة 200 MB + اتصال الـ POS */
async function authorizeCloudRequest(req, res, opts = {}) {
  const requirePosLive = opts.requirePosLive !== false;
  const enforceSub     = opts.dashOnly ? false : (opts.enforceSub !== false);
  const dashOnly       = !!opts.dashOnly;
  const roomId = req.params.roomId;
  const room   = getRoom(roomId);
  const sub    = await getSub(roomId);
  const token  = req.query.token || req.headers['x-dash-token'];

  const expectedToken = (room && room.token) || (sub && sub.last_token) || null;
  if (!expectedToken) {
    if (!posConnected(room)) {
      res.status(503).json({ error: 'POS غير متصل حالياً' });
      return null;
    }
    res.status(401).json({ error: 'توكن غير صالح' });
    return null;
  }
  if (!safeEqual(token, expectedToken)) {
    res.status(401).json({ error: 'توكن غير صالح' });
    return null;
  }

  let ev = null;
  if (dashOnly) {
    setDashHeaders(res, sub);
  } else {
    ev = evaluateSubscription(sub);
    setSubHeaders(res, ev);

    if (enforceSub && !ev.allowed) {
      res.status(402).json({
        error: ev.message,
        code: ev.code,
        subscription: publicSubSummary(ev, sub)
      });
      return null;
    }
  }

  if (requirePosLive && !posConnected(room)) {
    res.status(503).json({ error: 'POS غير متصل حالياً' });
    return null;
  }

  return { roomId, room, sub, ev };
}

// نقطة استعلام خفيفة ومجانية لحالة الباقة والاستهلاك (لتطبيق الزبون و Dashboard — لا تُخصم من الرصيد)
app.get('/api/cloud-status/:roomId', rateLimit(120), async (req, res) => {
  const auth = await authorizeCloudRequest(req, res, { requirePosLive: false, enforceSub: false });
  if (!auth) return;
  res.json({
    ok: true,
    pos_connected: posConnected(auth.room),
    subscription: publicSubSummary(auth.ev, auth.sub)
  });
});

app.get('/api/dashboard/:roomId', async (req, res) => {
  const auth = await authorizeCloudRequest(req, res, { requirePosLive: true, dashOnly: true });
  if (!auth) return;
  const reqId = crypto.randomBytes(8).toString('hex');
  try {
    const data = await posRequest(auth.room, 'dashboard_request', reqId);
    return await sendJsonMaybeGzip(req, res, data || {}, auth.roomId);
  } catch (e) {
    res.status(504).json({ error: e.message === 'timeout' ? 'انتهى وقت الانتظار' : e.message });
  }
});

app.get('/api/dashboard-full/:roomId', async (req, res) => {
  const auth = await authorizeCloudRequest(req, res, { requirePosLive: true, dashOnly: true });
  if (!auth) return;

  // بلا أي تخزين: نطلب البيانات حيّة من الحاسوب كل مرة ولا نكتب شيئاً في القاعدة
  const reqId = crypto.randomBytes(8).toString('hex');
  try {
    const data = await posRequest(auth.room, 'dashboard_full_request', reqId, 90000);
    return await sendJsonMaybeGzip(req, res, data || {}, auth.roomId);
  } catch (e) {
    res.status(504).json({ error: e.message === 'timeout' ? 'انتهى وقت الانتظار — أعد المحاولة بعد قليل' : e.message });
  }
});

// ═════════════════════════════════════════════════════════════════════════
//  مزامنة تزايدية للوحة المتابعة — بدون أي تعديل على برنامج المحل
//
//  كيف تعمل (النمط الافتراضي، يعمل مع كل النسخ المباعة):
//   1) الـ relay يطلب من برنامج المحل النسخة الكاملة (dashboard_full_request) كما كان،
//      لكن مرة كل DASH_REFRESH_MS كحد أقصى لكل غرفة ومن يتفرج فقط (وليس مع كل طلب من كل جهاز).
//   2) يحسب بصمة (hash) لكل صف ويقارنها بالمرة السابقة → الجديد/المعدّل/المحذوف فقط.
//   3) يحفظ الفروقات في سجل مضغوط بالذاكرة (لا قاعدة بيانات)، ويقدّمها للأجهزة بحسب
//      آخر رقم وصلها (since). الجهاز الجديد يستلم سجل البداية الكامل مقسّماً على صفحات.
//   4) الأجهزة تخزّن البيانات محلياً (IndexedDB) فلا تعيد تنزيل شيء.
//  وإن كان برنامج المحل محدَّثاً ويعرف dashboard_delta_request نمرّره إليه مباشرة (أخف على المحل).
// ═════════════════════════════════════════════════════════════════════════
const DASH_REFRESH_MS   = parseInt(process.env.DASH_REFRESH_MS, 10)   || 180000;   // أقصى تكرار لسحب النسخة الكاملة من المحل
const DASH_FORCE_MIN_MS = parseInt(process.env.DASH_FORCE_MIN_MS, 10) || 20000;    // أقل مدة بين تحديثين يدويين
const DASH_PROBE_MS     = parseInt(process.env.DASH_PROBE_MS, 10)     || 8000;     // مهلة اختبار دعم المزامنة الأصلية
const DASH_PAGE_ROWS    = parseInt(process.env.DASH_PAGE_ROWS, 10)    || 2000;     // صفوف كل صفحة
const DASH_COMPACT_MIN  = parseInt(process.env.DASH_COMPACT_BYTES, 10) || 16 * 1024 * 1024; // حد ضغط السجل (يُعاد بناؤه من الصفر)
const DASH_TABLES = ['products', 'customers', 'suppliers', 'sales', 'purchases', 'expenses', 'stockLosses', 'reservations', 'saleReturns'];
const DASH_SETTINGS = ['currency', 'cash_drawer', 'cash_history', 'store_settings', 'barcode_sale_returns'];

const gzipAsync   = (buf, level) => new Promise((resolve, reject) => zlib.gzip(buf, { level: level || 6 }, (e, b) => e ? reject(e) : resolve(b)));
const gunzipAsync = (buf) => new Promise((resolve, reject) => zlib.gunzip(buf, (e, b) => e ? reject(e) : resolve(b)));

async function sendJsonStringMaybeGzip(req, res, str, roomId) {
  const body = Buffer.from(str || '{}');
  res.set('Content-Type', 'application/json; charset=utf-8');
  res.set('Cache-Control', 'no-store');
  res.set('Vary', 'Accept-Encoding');
  let outBuf = body;
  if (body.length > 1024 && /\bgzip\b/.test(req.headers['accept-encoding'] || '')) {
    outBuf = await gzipAsync(body, 4);
    res.set('Content-Encoding', 'gzip');
  }
  if (roomId) {
    const meteredDash = meterDashUsage(roomId, outBuf.length) || subCache.get(roomId);
    setDashHeaders(res, meteredDash);
  }
  return res.send(outBuf);
}
const sendJsonMaybeGzip = (req, res, obj, roomId) => sendJsonStringMaybeGzip(req, res, JSON.stringify(obj), roomId);

// بصمة حتمية مطابقة 100% بين السيرفر والمتصفح (ترتب المفاتيح وتنتج بصمة FNV-1a 64-bit)
function _canonStr(v) {
  if (v === null || v === undefined) return 'null';
  if (typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) {
    let s = '[';
    for (let i = 0; i < v.length; i++) {
      if (i) s += ',';
      s += _canonStr(v[i]);
    }
    return s + ']';
  }
  const keys = Object.keys(v).sort();
  let s = '{', first = true;
  for (let i = 0; i < keys.length; i++) {
    const k = keys[i], val = v[k];
    if (val === undefined) continue;
    if (!first) s += ',';
    first = false;
    s += JSON.stringify(k) + ':' + _canonStr(val);
  }
  return s + '}';
}
function _fnv64(str) {
  let h1 = 0x811c9dc5 >>> 0, h2 = 0x811c9dc5 >>> 0;
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    h1 ^= (c & 0xff);
    h1 = Math.imul(h1, 0x01000193) >>> 0;
    h2 ^= ((c >> 8) ^ i) & 0xff;
    h2 = Math.imul(h2, 0x01000193) >>> 0;
  }
  return h1.toString(36) + '_' + h2.toString(36);
}
const rowHash = (row) => _fnv64(_canonStr(row));

const DASH_SYNC_VER = '20261201-r4';
const RECON_BUCKET_SIZE = 200;
function _bucketOfId(id) {
  const n = Math.trunc(Math.abs(Number(id)));
  if (!Number.isFinite(n)) return '0';
  if (n >= 1e11) return 't' + Math.floor(n / 86400000);
  return String(Math.floor(n / RECON_BUCKET_SIZE));
}
function _buildBucketsMap(hashMap) {
  const groups = new Map();
  for (const [id, h] of hashMap.entries()) {
    const b = _bucketOfId(id);
    let arr = groups.get(b);
    if (!arr) { arr = []; groups.set(b, arr); }
    arr.push([id, h]);
  }
  const out = {};
  for (const [b, arr] of groups.entries()) {
    arr.sort((a, c) => a[0] - c[0]);
    let joined = '';
    for (let i = 0; i < arr.length; i++) {
      if (i) joined += '|';
      joined += arr[i][0] + ':' + arr[i][1];
    }
    out[b] = _fnv64(joined);
  }
  return out;
}

// سحب النسخ الكاملة من المحلات واحدة بعد الأخرى (حماية ذاكرة الخطة المجانية 512MB)
let _refreshChain = Promise.resolve();
function enqueueRefresh(fn) {
  const p = _refreshChain.then(fn, fn);
  _refreshChain = p.catch(() => {});
  return p;
}

/** يحوّل (upserts, deletes, settings) إلى صفحات مضغوطة. كل صفحة = نص JSON بلا الأقواس الأولى ولا حقول الوصف */
async function buildPages(upserts, deletes, settings) {
  const pages = [];
  let first = true;
  const push = async (up) => {
    const obj = { upserts: up, deletes: first ? deletes : {}, settings: first ? settings : {} };
    first = false;
    const inner = JSON.stringify(obj).slice(1); // يبدأ بـ "upserts": وينتهي بـ }
    pages.push(await gzipAsync(Buffer.from(inner), 6));
  };
  for (const t of DASH_TABLES) {
    const rows = upserts[t] || [];
    for (let i = 0; i < rows.length; i += DASH_PAGE_ROWS) await push({ [t]: rows.slice(i, i + DASH_PAGE_ROWS) });
  }
  if (first && (Object.keys(deletes).length || Object.keys(settings).length)) await push({});
  return pages;
}

/** يدخل نسخة كاملة جديدة من المحل: يحسب الفروقات ويضيفها للسجل (أو يعيد بناءه عند الحاجة) */
async function ingestSnapshot(room, data) {
  const cur = { hashes: {}, rows: {}, settings: {} };
  const upserts = {}, deletes = {};
  const prev = room.sync;
  let anyPrev = !!prev;
  for (const t of DASH_TABLES) {
    const arr = Array.isArray(data[t]) ? data[t] : [];
    const hm = new Map();
    const changed = [];
    const old = prev ? prev.hashes[t] : null;
    for (const row of arr) {
      if (!row || typeof row.id !== 'number') continue;
      const h = rowHash(row);
      hm.set(row.id, h);
      if (!old || old.get(row.id) !== h) changed.push(row);
    }
    cur.hashes[t] = hm;
    if (changed.length) upserts[t] = changed;
    if (old) {
      const dels = [];
      for (const id of old.keys()) if (!hm.has(id)) dels.push(id);
      if (dels.length) deletes[t] = dels;
    }
  }
  const settings = {};
  for (const k of DASH_SETTINGS) {
    const v = data[k];
    if (typeof v !== 'string') continue;
    const h = rowHash(v);
    cur.settings[k] = h;
    if (!prev || prev.settingHashes[k] !== h) settings[k] = v;
  }

  const hasChanges = Object.keys(upserts).length || Object.keys(deletes).length || Object.keys(settings).length;
  if (prev && !hasChanges) { prev.refreshedAt = Date.now(); return; }

  // أول مرة أو السجل كبر كثيراً → نبدأ سجلاً جديداً (epoch جديد) من النسخة الحالية كاملة
  const needRebuild = !prev || (prev.logBytes > Math.max(DASH_COMPACT_MIN, 3 * prev.baseBytes));
  if (needRebuild) {
    const fullUp = {};
    for (const t of DASH_TABLES) if (Array.isArray(data[t])) fullUp[t] = data[t].filter(r => r && typeof r.id === 'number');
    const fullSet = {};
    for (const k of DASH_SETTINGS) if (typeof data[k] === 'string') fullSet[k] = data[k];
    const pages = await buildPages(fullUp, {}, fullSet);
    const bytes = pages.reduce((n, b) => n + b.length, 0);
    const curBuckets = {};
    for (const t of DASH_TABLES) curBuckets[t] = _buildBucketsMap(cur.hashes[t]);
    room.sync = {
      epoch: crypto.randomBytes(6).toString('hex'),
      pages, seq: pages.length, baseBytes: bytes, logBytes: bytes,
      hashes: cur.hashes, buckets: curBuckets, settingHashes: cur.settings, refreshedAt: Date.now(),
    };
    console.log(`[dash-sync] room log rebuilt: ${pages.length} pages, ${(bytes / 1048576).toFixed(1)}MB gz`);
    return;
  }
  const pages = await buildPages(upserts, deletes, settings);
  prev.pages.push(...pages);
  prev.seq = prev.pages.length;
  prev.logBytes += pages.reduce((n, b) => n + b.length, 0);
  prev.hashes = cur.hashes;
  prev.buckets = {};
  for (const t of DASH_TABLES) prev.buckets[t] = _buildBucketsMap(cur.hashes[t]);
  prev.settingHashes = Object.assign({}, prev.settingHashes, cur.settings);
  prev.refreshedAt = Date.now();
  console.log(`[dash-sync] +${pages.length} pages, log=${(prev.logBytes / 1024).toFixed(0)}KB (base ${(prev.baseBytes / 1024).toFixed(0)}KB)`);
}

/** يبدأ (أو ينضم إلى) تحديث جارٍ من المحل */
function startRefresh(room, roomId) {
  if (room.refreshing) return room.refreshing;
  room.refreshing = enqueueRefresh(async () => {
    const reqId = crypto.randomBytes(8).toString('hex');
    const data = await posRequest(room, 'dashboard_full_request', reqId, 90000);
    if (!data || data.error) throw new Error((data && data.error) || 'empty response');
    await ingestSnapshot(room, data);
    room.nextRefreshAllowedAt = 0;
  }).catch(e => {
    room.nextRefreshAllowedAt = Date.now() + 30000; // لا نلحّ على محل متعثّر
    console.warn(`[dash-sync] refresh failed room=${roomId}: ${e.message}`);
  }).finally(() => { room.refreshing = null; });
  return room.refreshing;
}

async function serveFromLog(req, res, room, roomId, since, epoch, online, canReconcile) {
  const st = room.sync;
  let reset = false, from = since;
  if (epoch !== st.epoch || since < 0 || since > st.seq) {
    // إذا كان لدى المتصفح نسخة محلية كاملة وتغيّر epoch السيرفر (مثلاً بعد إعادة تشغيل Render)،
    // نبلّغه بـ epochMismatch حتى يطابق بالبصمات (~كيلوبايتات) بدل مسح الكاش وإعادة التنزيل الكامل!
    if (canReconcile && epoch) {
      return sendJsonStringMaybeGzip(req, res, JSON.stringify({
        epochMismatch: true,
        epoch: st.epoch,
        seq: st.seq,
        refreshedAt: st.refreshedAt,
        online: online,
        ver: DASH_SYNC_VER,
      }), roomId);
    }
    reset = true; from = 0;
  }
  const head = (seq, more) =>
    `{"epoch":${JSON.stringify(st.epoch)},"reset":${reset},"seq":${seq},"max":${st.seq},"more":${more},` +
    `"refreshedAt":${st.refreshedAt},"online":${online},"ver":${JSON.stringify(DASH_SYNC_VER)},`;
  if (from >= st.pages.length) {
    // لا جديد
    return sendJsonStringMaybeGzip(req, res, head(from, false) + '"upserts":{},"deletes":{},"settings":{}}', roomId);
  }
  const inner = (await gunzipAsync(st.pages[from])).toString('utf8');
  const seq = from + 1;
  return sendJsonStringMaybeGzip(req, res, head(seq, seq < st.seq) + inner, roomId);
}

/** استخراج الصفوف والإعدادات المطلوبة فقط من صفحات السجل المضغوطة (دون إبقاء نسخة غير مضغوطة في الذاكرة) */
async function extractNeededFromPages(st, needIdsMap, needSettingKeys) {
  const foundUpserts = {};
  const foundSettings = {};
  const needSetSet = new Set(needSettingKeys || []);
  let anyNeed = needSetSet.size > 0;
  for (const t of DASH_TABLES) {
    if (needIdsMap[t] && needIdsMap[t].size > 0) {
      anyNeed = true;
      foundUpserts[t] = new Map();
    }
  }
  if (!anyNeed) return { upserts: {}, settings: {} };

  for (let i = 0; i < st.pages.length; i++) {
    const inner = (await gunzipAsync(st.pages[i])).toString('utf8');
    const obj = JSON.parse('{' + inner);
    if (obj.upserts) {
      for (const t of DASH_TABLES) {
        const want = needIdsMap[t];
        const rows = obj.upserts[t];
        if (!want || !want.size || !Array.isArray(rows)) continue;
        const dst = foundUpserts[t];
        for (let j = 0; j < rows.length; j++) {
          const r = rows[j];
          if (r && want.has(r.id)) dst.set(r.id, r);
        }
      }
    }
    if (obj.deletes) {
      for (const t of DASH_TABLES) {
        const dels = obj.deletes[t];
        const dst = foundUpserts[t];
        if (dst && Array.isArray(dels)) {
          for (let j = 0; j < dels.length; j++) dst.delete(dels[j]);
        }
      }
    }
    if (obj.settings && needSetSet.size > 0) {
      for (const k of needSetSet) {
        if (typeof obj.settings[k] === 'string') foundSettings[k] = obj.settings[k];
      }
    }
  }

  const outUpserts = {};
  for (const t of Object.keys(foundUpserts)) {
    const arr = Array.from(foundUpserts[t].values());
    if (arr.length) outUpserts[t] = arr;
  }
  return { upserts: outUpserts, settings: foundSettings };
}

// ── مطابقة ذكية بالبصمات المجمّعة (Bucket Hash Reconciliation) بعد إعادة تشغيل السيرفر ──
app.post('/api/dashboard-reconcile/:roomId', rateLimit(300), async (req, res) => {
  const auth = await authorizeCloudRequest(req, res, { requirePosLive: false, dashOnly: true });
  if (!auth) return;
  const roomId = auth.roomId;
  const room = auth.room;
  const connected = posConnected(room);
  if (!room.sync) {
    if (connected) return res.status(202).json({ pending: true });
    return res.status(503).json({ error: 'POS غير متصل حالياً' });
  }

  const st = room.sync;
  const { phase = 'buckets', epoch = '', buckets: cliBuckets = {}, rows: cliRows = {}, settingHashes: cliSettings = {} } = req.body || {};

  try {
    if (phase === 'buckets') {
      const needBuckets = {};
      let dirtyCount = 0;
      for (const t of DASH_TABLES) {
        const srvB = (st.buckets && st.buckets[t]) || _buildBucketsMap(st.hashes[t]);
        const cB = (cliBuckets && cliBuckets[t]) || {};
        const allKeys = new Set([...Object.keys(srvB), ...Object.keys(cB)]);
        const dirty = [];
        for (const b of allKeys) {
          if (srvB[b] !== cB[b]) { dirty.push(b); dirtyCount++; }
        }
        if (dirty.length) needBuckets[t] = dirty;
      }

      const needSettings = [];
      for (const k of DASH_SETTINGS) {
        const sh = st.settingHashes ? st.settingHashes[k] : undefined;
        if (sh !== undefined && sh !== cliSettings[k]) needSettings.push(k);
      }

      // إذا لا يوجد أي اختلاف في الصفوف (ربما فقط إعداد أو لا شيء على الإطلاق) -> انتهينا من أول طلب!
      if (dirtyCount === 0) {
        const extracted = await extractNeededFromPages(st, {}, needSettings);
        console.log(`[dash-reconcile] room=${roomId} phase=buckets matched=100% settings=${needSettings.length}`);
        return await sendJsonMaybeGzip(req, res, {
          done: true, epoch: st.epoch, seq: st.seq,
          refreshedAt: st.refreshedAt, online: connected,
          upserts: extracted.upserts, deletes: {}, settings: extracted.settings
        }, roomId);
      }

      console.log(`[dash-reconcile] room=${roomId} phase=buckets dirtyBuckets=${dirtyCount}`);
      return await sendJsonMaybeGzip(req, res, {
        done: false, epoch: st.epoch, seq: st.seq,
        need: needBuckets
      }, roomId);
    }

    if (phase === 'rows') {
      if (!epoch || epoch !== st.epoch) {
        return await sendJsonMaybeGzip(req, res, { epochChanged: true, epoch: st.epoch }, roomId);
      }
      const needIdsMap = {};
      const deletes = {};
      let totalUp = 0, totalDel = 0;
      for (const t of DASH_TABLES) {
        const cTableRows = cliRows && cliRows[t];
        const reqNeed = req.body && req.body.dirty && Array.isArray(req.body.dirty[t]) ? req.body.dirty[t] : [];
        if (!cTableRows && !reqNeed.length) continue;
        const srvMap = st.hashes[t];
        const dirtySet = new Set(reqNeed.map(String));
        const cRowsMap = new Map();
        if (Array.isArray(cTableRows)) {
          for (let i = 0; i < cTableRows.length; i++) {
            const pair = cTableRows[i];
            if (!Array.isArray(pair) || typeof pair[0] !== 'number') continue;
            cRowsMap.set(pair[0], pair[1]);
            dirtySet.add(_bucketOfId(pair[0]));
          }
        }

        const wantIds = new Set();
        for (const [id, sh] of srvMap.entries()) {
          if (!dirtySet.has(_bucketOfId(id))) continue;
          if (cRowsMap.get(id) !== sh) wantIds.add(id);
        }
        const delList = [];
        for (const id of cRowsMap.keys()) {
          if (!srvMap.has(id)) delList.push(id);
        }
        if (wantIds.size) { needIdsMap[t] = wantIds; totalUp += wantIds.size; }
        if (delList.length) { deletes[t] = delList; totalDel += delList.length; }
      }

      const needSettings = [];
      for (const k of DASH_SETTINGS) {
        const sh = st.settingHashes ? st.settingHashes[k] : undefined;
        if (sh !== undefined && sh !== cliSettings[k]) needSettings.push(k);
      }

      console.log(`[dash-reconcile] room=${roomId} phase=rows upserts=${totalUp} deletes=${totalDel} settings=${needSettings.length}`);
      const extracted = await extractNeededFromPages(st, needIdsMap, needSettings);
      return await sendJsonMaybeGzip(req, res, {
        done: true, epoch: st.epoch, seq: st.seq,
        refreshedAt: st.refreshedAt, online: connected,
        upserts: extracted.upserts, deletes, settings: extracted.settings
      }, roomId);
    }

    res.status(400).json({ error: 'invalid phase' });
  } catch (e) {
    console.error('[dash-reconcile]', e.message);
    res.status(500).json({ error: e.message });
  }
});

app.get('/api/dashboard-delta/:roomId', rateLimit(300), async (req, res) => {
  const auth = await authorizeCloudRequest(req, res, { requirePosLive: false, dashOnly: true });
  if (!auth) return;
  const roomId = auth.roomId;
  const room = auth.room;
  const connected = posConnected(room);
  const since = Math.max(0, parseInt(req.query.since, 10) || 0);
  const epoch = String(req.query.epoch || '').slice(0, 64);
  const limit = Math.min(5000, Math.max(200, parseInt(req.query.limit, 10) || 2000));
  const force = req.query.force === '1';
  const canReconcile = req.query.reconcile === '1';

  try {
    // ── برنامج محل محدَّث يدعم المزامنة الأصلية: نمرّر له الطلب مباشرة ──
    if (connected && room.native === false && Date.now() - (room.nativeAt || 0) > 6 * 3600 * 1000) room.native = undefined; // إعادة اختبار كل 6 ساعات
    if (connected && room.native !== false) {
      const reqId = crypto.randomBytes(8).toString('hex');
      try {
        const data = await posRequest(room, 'dashboard_delta_request', reqId, room.native === true ? 30000 : DASH_PROBE_MS, { since, epoch, limit });
        if (data && typeof data.seq === 'number' && typeof data.epoch === 'string') {
          room.native = true; room.nativeAt = Date.now();
          return await sendJsonMaybeGzip(req, res, data, roomId);
        }
        if (room.native === true) return await sendJsonMaybeGzip(req, res, data || { error: 'empty' }, roomId);
        room.native = false; room.nativeAt = Date.now(); // رد غير مفهوم → نمط الفروقات من جهة السيرفر
      } catch (e) {
        if (e.message !== 'timeout') throw e;
        if (room.native === true) throw e;
        room.native = false; room.nativeAt = Date.now(); // لا يردّ → برنامج قديم
        console.log(`[dash-sync] room=${roomId}: POS has no native delta → relay-side diff mode`);
      }
    }

    // ── النمط العام: الـ relay يحسب الفروقات من النسخة الكاملة ──
    const now = Date.now();
    const age = room.sync ? now - room.sync.refreshedAt : Infinity;
    const stale = age > DASH_REFRESH_MS;
    const wantForce = force && age > DASH_FORCE_MIN_MS;
    if (connected && (stale || wantForce) && now >= (room.nextRefreshAllowedAt || 0)) {
      const p = startRefresh(room, roomId);
      if (!room.sync) await Promise.race([p, new Promise(r => setTimeout(r, 25000))]);     // أول مرة: ننتظر قليلاً
      else if (wantForce) await Promise.race([p, new Promise(r => setTimeout(r, 20000))]); // تحديث يدوي: ننتظر قليلاً
      // وإلا: نقدّم ما عندنا الآن والتحديث يجري في الخلفية (يصل في الطلب التالي)
    }
    if (!room.sync) {
      if (connected) return res.status(202).json({ pending: true });
      return res.status(503).json({ error: 'POS غير متصل حالياً' });
    }
    return await serveFromLog(req, res, room, roomId, since, epoch, connected, canReconcile);
  } catch (e) {
    res.status(504).json({ error: e.message === 'timeout' ? 'timeout' : e.message });
  }
});

async function _forwardRelayToPos(req, res, auth, { method, path, body, inBytes = 0, dashOnly = false }) {
  const reqId = crypto.randomBytes(8).toString('hex');
  try {
    const result = await new Promise((resolve, reject) => {
      // مهلة أطول (120 ثانية) لتحمّل نقل بيانات ضخمة (كاتالوغ كبير) عبر اتصال
      // إنترنت عادي بين الحاسوب والـrelay، بدل 15 ثانية غير كافية لأي حجم كبير
      const timer = setTimeout(() => { auth.room.pendingReqs.delete(reqId); reject(new Error('timeout')); }, 120000);
      auth.room.pendingReqs.set(reqId, { resolve, reject, timer });
      sendToPos(auth.room, { type: 'api_request', reqId, method: method || 'GET', path, body: body || '' });
    });
    const status = (result && result.status) || 200;
    const rawOut = Buffer.from((result && result.body) || '{}');
    res.status(status);
    res.set('Content-Type', 'application/json; charset=utf-8');
    res.set('Vary', 'Accept-Encoding');
    // ضغط gzip لردود المحل الكبيرة (مثل /api/data): يقلل النطاق الصادر من Render عدة أضعاف.
    let outBuf = rawOut;
    if (rawOut.length > 1024 && /\bgzip\b/.test(req.headers['accept-encoding'] || '')) {
      outBuf = await gzipAsync(rawOut, 4);
      res.set('Content-Encoding', 'gzip');
    }
    if (dashOnly) {
      const meteredDash = meterDashUsage(auth.roomId, inBytes + outBuf.length) || subCache.get(auth.roomId);
      setDashHeaders(res, meteredDash);
    } else {
      const meteredSub = meterRoomUsage(auth.roomId, inBytes + outBuf.length) || subCache.get(auth.roomId);
      setSubHeaders(res, evaluateSubscription(meteredSub));
    }
    res.send(outBuf);
  } catch (e) {
    res.status(504).json({ error: e.message === 'timeout' ? 'انتهى وقت الانتظار' : e.message });
  }
}

// ── نسخة احتياطية خاصة بلوحة المتابعة فقط (قراءة /api/data بلا خصم من باقة الزبون)
app.post('/api/dashboard-backup/:roomId', rateLimit(60), async (req, res) => {
  const auth = await authorizeCloudRequest(req, res, { requirePosLive: true, dashOnly: true });
  if (!auth) return;
  return _forwardRelayToPos(req, res, auth, { method: 'GET', path: '/api/data', body: '', inBytes: 0, dashOnly: true });
});

// ── جسر تشغيل نقطة البيع عن بُعد (الهاتف السحابي) — يمرّر طلب REST إلى الحاسوب عبر الغرفة
app.post('/api/relay/:roomId', rateLimit(600), async (req, res) => {
  const auth = await authorizeCloudRequest(req, res, { requirePosLive: true, enforceSub: true });
  if (!auth) return;
  const { method, path, body } = req.body || {};
  if (!path) return res.status(400).json({ error: 'path مطلوب' });
  const reqBodyStr = typeof body === 'string' ? body : (body ? JSON.stringify(body) : '');
  const inBytes = Buffer.byteLength(reqBodyStr, 'utf8') + Buffer.byteLength(String(path), 'utf8');
  return _forwardRelayToPos(req, res, auth, { method, path, body, inBytes, dashOnly: false });
});

wss.on('connection', (ws, req) => {
  const url    = new URL(req.url, 'http://localhost');
  const role   = url.searchParams.get('role');
  const roomId = url.searchParams.get('room');
  const token  = url.searchParams.get('token');
  if (!role || !roomId) { ws.close(4000, 'missing role or room'); return; }

  ws.isAlive = true;
  ws.on('pong', () => { ws.isAlive = true; });
  const room = getRoom(roomId);

  if (role === 'pos') {
    // POS لازم يقدّم التوكن — هو من يحدّد سر الغرفة
    if (!token || token.length < 16) { ws.close(4001, 'missing token'); return; }
    room.token = token;          // سر لوحة المتابعة لهذه الغرفة
    room.pos = ws;
    console.log(`[POS] connected room=${roomId}`);
    ws.send(JSON.stringify({ type: 'status', msg: 'connected' }));
    ensureRoomRecord(roomId, token);
    pool.query(
      `UPDATE client_snapshots SET is_online = TRUE, last_seen = NOW(), token = $2 WHERE room_id = $1`, [roomId, token]
    ).catch(() => {});


    ws.on('message', raw => {
      const txt = raw.toString().trim();
      try {
        const msg = JSON.parse(txt);
        if (msg.type === 'ping') { ws.send(JSON.stringify({ type: 'pong' })); return; }
        if ((msg.type === 'dashboard_response' || msg.type === 'dashboard_full_response' || msg.type === 'dashboard_delta_response' || msg.type === 'api_response') && msg.reqId) {
          const pending = room.pendingReqs.get(msg.reqId);
          if (pending) {
            clearTimeout(pending.timer);
            room.pendingReqs.delete(msg.reqId);
            pending.resolve(msg.data);
            return;
          }
        }
      } catch (e) {}
      room.phones.forEach(p => { if (p.readyState === 1) p.send(txt); });
    });

    ws.on('close', () => {
      room.pos = null;
      pool.query(
        `UPDATE client_snapshots SET is_online = FALSE, last_seen = NOW() WHERE room_id = $1`, [roomId]
      ).catch(() => {});
      for (const [, pending] of room.pendingReqs) { clearTimeout(pending.timer); pending.reject(new Error('POS انقطع')); }
      room.pendingReqs.clear();
      console.log(`[POS] disconnected room=${roomId}`);
    });

  } else if (role === 'phone') {
    room.phones.push(ws);
    console.log(`[Phone] connected room=${roomId} total=${room.phones.length}`);
    sendToPos(room, { type: 'phone_connected', count: room.phones.length });
    ws.on('message', raw => {
      const txt = raw.toString().trim();
      if (!txt) return;
      try {
        const msg = JSON.parse(txt);
        if (msg.type === 'ping') { ws.send(JSON.stringify({ type: 'pong' })); return; }
      } catch (e) {}
      sendToPos(room, { type: 'barcode', value: txt });
    });
    ws.on('close', () => {
      room.phones = room.phones.filter(p => p !== ws);
      sendToPos(room, { type: 'phone_disconnected', count: room.phones.length });
    });
  }
});

// ═════════════════════════════════════════════
//  POS عبر HTTP Long-Polling — بديل مستقر عن WebSocket
//  (يستعملها تطبيق Vendix الحالي بدل الاتصال المباشر بالـ WS)
// ═════════════════════════════════════════════
app.get('/api/pos-poll/:roomId', rateLimit(600), async (req, res) => {
  const roomId = req.params.roomId;
  const token  = req.query.token;
  if (!token || token.length < 16) return res.status(400).json({ error: 'token مطلوب' });

  const room = getRoom(roomId);
  // أول طلب poll من هاذ الجهاز هو من يحدّد سر الغرفة (كيفما فـ WebSocket).
  // لو الغرفة خاملة (بلا poll ناجح من مدة POLL_ALIVE_MS) نعتبر الجهاز القديم
  // منقطعاً ونتبنّى التوكن الجديد تلقائياً — هذا يحل مشكلة توكن قديم عالق
  // في الذاكرة (مثلاً من جلسة "npx tauri dev" سابقة) يمنع النسخة المبنية
  // (exe) من الاتصال بنفس الغرفة لاحقاً.
  const roomIdle = (Date.now() - room.lastPollAt) >= POLL_ALIVE_MS;
  if (!room.token || roomIdle) {
    room.token = token;
  } else if (!safeEqual(token, room.token)) {
    return res.status(401).json({ error: 'توكن غير صالح' });
  }

  room.lastPollAt = Date.now();
  ensureRoomRecord(roomId, token);
  if (!room._lastDbSeenAt || Date.now() - room._lastDbSeenAt > 300000) { // كتابة خفيفة كل 5 دقائق فقط
    room._lastDbSeenAt = Date.now();
    pool.query(
      `UPDATE client_snapshots SET is_online = TRUE, last_seen = NOW(), token = $2 WHERE room_id = $1`, [roomId, token]
    ).catch(() => {});
  }


  // لو كاين رسائل بالانتظار، رجّعها فوراً بلا ما نستنى
  if (room.pollQueue.length) {
    return res.json({ messages: room.pollQueue.splice(0, room.pollQueue.length) });
  }

  // وإلا، Long-poll: نستنى حتى 25 ثانية لأي رسالة جديدة قبل ما نرجّع قائمة فارغة
  const messages = await new Promise(resolve => {
    const timer = setTimeout(() => {
      const idx = room.pollWaiters.indexOf(waiter);
      if (idx !== -1) room.pollWaiters.splice(idx, 1);
      resolve([]);
    }, 25000);
    const waiter = (msgs) => { clearTimeout(timer); resolve(msgs); };
    room.pollWaiters.push(waiter);
  });
  res.json({ messages });
});

app.post('/api/pos-respond/:roomId', rateLimit(600), (req, res) => {
  const roomId = req.params.roomId;
  const room = getRoom(roomId);
  const token = req.query.token;
  if (!checkDashToken(room, token)) return res.status(401).json({ error: 'توكن غير صالح' });

  room.lastPollAt = Date.now(); // أي رد يعتبر أيضاً دليل حياة
  const { reqId, data } = req.body || {};
  const cleanData = sanitizePosData(data); // احذف الصور الثقيلة قبل أي تخزين أو تمرير
  if (reqId) {
    const pending = room.pendingReqs.get(reqId);
    if (pending) {
      clearTimeout(pending.timer);
      room.pendingReqs.delete(reqId);
      pending.resolve(cleanData);
    }
  }
  res.json({ ok: true });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => console.log(`[Server] port=${PORT} — Relay + License API ✅ (secured)`));

// ─────────────────────────────────────────────
//  Heartbeat WebSocket — يكتشف الاتصالات الميتة
// ─────────────────────────────────────────────
const HEARTBEAT_INTERVAL = 30000;
setInterval(() => {
  wss.clients.forEach(ws => {
    if (ws.isAlive === false) return ws.terminate();
    ws.isAlive = false;
    ws.ping();
  });
}, HEARTBEAT_INTERVAL);

// ─────────────────────────────────────────────
//  KEEP-ALIVE — يمنع نوم السيرفر على Render المجاني
//  يرسل طلباً لنفسه كل 10 دقائق (< 15 دقيقة حد الخمول)
// ─────────────────────────────────────────────
const SELF_URL = process.env.RENDER_EXTERNAL_URL; // يضبطه Render تلقائياً
if (SELF_URL && typeof fetch === 'function') {
  const KEEP_ALIVE = 10 * 60 * 1000; // 10 دقائق
  setInterval(() => {
    fetch(SELF_URL + '/health')
      .then(() => console.log('[keep-alive] ping ✅', new Date().toISOString()))
      .catch(err => console.warn('[keep-alive] فشل:', err.message));
  }, KEEP_ALIVE);
  console.log('[keep-alive] مُفعّل — ping ذاتي كل 10 دقائق إلى', SELF_URL);
} else {
  console.warn('[keep-alive] RENDER_EXTERNAL_URL غير مضبوط — استخدم UptimeRobot كحل بديل.');
}

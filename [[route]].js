// ═══════════════════════════════════════════════════════
//  UNDETECTABLE BIOS — Cloudflare Worker API
//  Deploy as: functions/api/[[route]].js  (Cloudflare Pages Functions)
// ═══════════════════════════════════════════════════════

// Simple SHA-256 hash using Web Crypto API
async function hashPassword(password) {
  const encoder = new TextEncoder();
  const data = encoder.encode(password + 'ub_salt_2024');
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
}

// Generate secure random token
function genToken() {
  const arr = new Uint8Array(32);
  crypto.getRandomValues(arr);
  return Array.from(arr).map(b => b.toString(16).padStart(2, '0')).join('');
}

// Generate license key format: XXXX-XXXX-XXXX-XXXX
function genLicenseKey() {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  const seg = () => Array.from({length:4}, () => chars[Math.floor(Math.random()*chars.length)]).join('');
  return `${seg()}-${seg()}-${seg()}-${seg()}`;
}

// Verify JWT-like token (simple implementation)
async function verifyToken(db, tokenStr) {
  if (!tokenStr) return null;
  const tok = tokenStr.replace('Bearer ', '');
  const result = await db.prepare(
    'SELECT u.* FROM sessions s JOIN users u ON s.user_id = u.id WHERE s.token = ? AND s.expires_at > datetime("now")'
  ).bind(tok).first();
  return result;
}

// CORS headers
const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization',
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json', ...CORS }
  });
}

function err(msg, status = 400) {
  return json({ error: msg }, status);
}

// ── Main handler ──
export async function onRequest(context) {
  const { request, env } = context;
  const db = env.DB;

  // Handle CORS preflight
  if (request.method === 'OPTIONS') {
    return new Response(null, { headers: CORS });
  }

  const url = new URL(request.url);
  // Strip /api prefix: /api/login → /login
  const path = url.pathname.replace(/^\/api/, '') || '/';
  const method = request.method;

  try {
    // ── AUTH ROUTES ──────────────────────────────────────
    if (path === '/register' && method === 'POST') {
      const { username, email, password } = await request.json();
      if (!username || !email || !password) return err('All fields required');
      if (password.length < 6) return err('Password too short');

      const exists = await db.prepare('SELECT id FROM users WHERE username = ? OR email = ?').bind(username, email).first();
      if (exists) return err('Username or email already taken');

      const hash = await hashPassword(password);
      await db.prepare('INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, "client")')
        .bind(username, email, hash).run();
      return json({ success: true });
    }

    if (path === '/login' && method === 'POST') {
      const { username, password } = await request.json();
      if (!username || !password) return err('All fields required');

      const user = await db.prepare('SELECT * FROM users WHERE username = ?').bind(username).first();
      if (!user) return err('Invalid credentials', 401);

      const hash = await hashPassword(password);
      if (hash !== user.password_hash) return err('Invalid credentials', 401);

      const token = genToken();
      const expires = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString(); // 30 days
      await db.prepare('INSERT INTO sessions (user_id, token, expires_at) VALUES (?, ?, ?)').bind(user.id, token, expires).run();

      return json({
        token,
        user: { id: user.id, username: user.username, email: user.email, role: user.role }
      });
    }

    // ── CLIENT ROUTES ────────────────────────────────────
    if (path.startsWith('/client/')) {
      const user = await verifyToken(db, request.headers.get('Authorization'));
      if (!user) return err('Unauthorized', 401);
      if (user.role !== 'client') return err('Forbidden', 403);

      if (path === '/client/dashboard' && method === 'GET') {
        const key = await db.prepare(
          `SELECT k.*, u.username, r.provider_name 
           FROM license_keys k
           LEFT JOIN users u ON k.user_id = u.id
           LEFT JOIN users r ON k.reseller_id = r.id
           WHERE k.user_id = ?`
        ).bind(user.id).first();

        let provider = 'ELECTRON';
        if (key) {
          provider = key.provider_name || 'ELECTRON';
        }

        return json({ key: key || null, provider });
      }

      if (path === '/client/activate' && method === 'POST') {
        const { key } = await request.json();
        if (!key) return err('Key required');

        // Check if already has active key
        const existing = await db.prepare('SELECT id FROM license_keys WHERE user_id = ?').bind(user.id).first();
        if (existing) return err('You already have an active key');

        const keyRow = await db.prepare('SELECT * FROM license_keys WHERE key_value = ? AND user_id IS NULL AND banned = 0').bind(key.toUpperCase()).first();
        if (!keyRow) return err('Invalid or already used key');
        if (keyRow.expires_at && new Date(keyRow.expires_at) < new Date()) return err('Key expired');

        await db.prepare('UPDATE license_keys SET user_id = ?, activated_at = datetime("now") WHERE id = ?').bind(user.id, keyRow.id).run();
        return json({ success: true });
      }

      if (path === '/client/update-hwid' && method === 'POST') {
        const { hwid } = await request.json();
        if (!hwid) return err('HWID required');

        const keyRow = await db.prepare('SELECT * FROM license_keys WHERE user_id = ?').bind(user.id).first();
        if (!keyRow) return err('No active key');

        // Check cooldown
        if (keyRow.hwid_last_update) {
          const last = new Date(keyRow.hwid_last_update).getTime();
          const now = Date.now();
          if (now - last < 24 * 60 * 60 * 1000) {
            const rem = Math.ceil((24 * 60 * 60 * 1000 - (now - last)) / 3600000);
            return err(`Cooldown active. ${rem}h remaining`);
          }
        }

        await db.prepare('UPDATE license_keys SET hwid = ?, hwid_last_update = datetime("now") WHERE user_id = ?')
          .bind(hwid, user.id).run();
        return json({ success: true });
      }

      if (path === '/client/update-ip' && method === 'POST') {
        const { ip } = await request.json();
        if (!ip) return err('IP required');
        await db.prepare('UPDATE license_keys SET ip = ? WHERE user_id = ?').bind(ip, user.id).run();
        return json({ success: true });
      }
    }

    // ── ADMIN ROUTES ─────────────────────────────────────
    if (path.startsWith('/admin/')) {
      const user = await verifyToken(db, request.headers.get('Authorization'));
      if (!user) return err('Unauthorized', 401);
      if (user.role !== 'admin') return err('Forbidden', 403);

      if (path === '/admin/stats' && method === 'GET') {
        const total = await db.prepare('SELECT COUNT(*) as c FROM license_keys').first();
        const active = await db.prepare('SELECT COUNT(*) as c FROM license_keys WHERE banned=0 AND (expires_at IS NULL OR expires_at > datetime("now"))').first();
        const resellers = await db.prepare('SELECT COUNT(*) as c FROM users WHERE role="reseller"').first();
        const users = await db.prepare('SELECT COUNT(*) as c FROM users').first();
        return json({ total_keys: total.c, active_keys: active.c, resellers: resellers.c, users: users.c });
      }

      if (path === '/admin/keys' && method === 'GET') {
        const keys = await db.prepare(
          `SELECT k.*, u.username, res.username as reseller_name,
           COALESCE(res.provider_name, 'ELECTRON') as provider_name
           FROM license_keys k
           LEFT JOIN users u ON k.user_id = u.id
           LEFT JOIN users res ON k.reseller_id = res.id
           ORDER BY k.created_at DESC LIMIT 500`
        ).all();
        return json({ keys: keys.results });
      }

      if (path === '/admin/generate-key' && method === 'POST') {
        const { duration_type, days, quantity = 1 } = await request.json();
        const qty = Math.min(parseInt(quantity) || 1, 50);
        const keys = [];
        for (let i = 0; i < qty; i++) {
          const keyVal = genLicenseKey();
          const expiresAt = duration_type === 'days' && days
            ? new Date(Date.now() + parseInt(days) * 86400000).toISOString()
            : null;
          await db.prepare('INSERT INTO license_keys (key_value, expires_at, reseller_id) VALUES (?, ?, NULL)')
            .bind(keyVal, expiresAt).run();
          keys.push(keyVal);
        }
        return json({ keys });
      }

      if (path.match(/^\/admin\/key\/\d+\/ban$/) && method === 'POST') {
        const id = path.split('/')[3];
        const { banned } = await request.json();
        await db.prepare('UPDATE license_keys SET banned = ? WHERE id = ?').bind(banned ? 1 : 0, id).run();
        return json({ success: true });
      }

      if (path.match(/^\/admin\/key\/\d+$/) && method === 'DELETE') {
        const id = path.split('/')[3];
        await db.prepare('DELETE FROM license_keys WHERE id = ?').bind(id).run();
        return json({ success: true });
      }

      if (path === '/admin/resellers' && method === 'GET') {
        const resellers = await db.prepare(
          `SELECT u.id, u.username, u.email, u.provider_name, u.key_quota,
           COUNT(k.id) as keys_created
           FROM users u
           LEFT JOIN license_keys k ON k.reseller_id = u.id
           WHERE u.role = 'reseller'
           GROUP BY u.id ORDER BY u.created_at DESC`
        ).all();
        return json({ resellers: resellers.results });
      }

      if (path === '/admin/create-reseller' && method === 'POST') {
        const { username, email, password, provider_name, key_quota = -1 } = await request.json();
        if (!username || !email || !password || !provider_name) return err('All fields required');

        const exists = await db.prepare('SELECT id FROM users WHERE username = ? OR email = ?').bind(username, email).first();
        if (exists) return err('Username or email already taken');

        const hash = await hashPassword(password);
        await db.prepare('INSERT INTO users (username, email, password_hash, role, provider_name, key_quota) VALUES (?, ?, ?, "reseller", ?, ?)')
          .bind(username, email, hash, provider_name, key_quota).run();
        return json({ success: true });
      }

      if (path.match(/^\/admin\/reseller\/\d+$/) && method === 'PATCH') {
        const id = path.split('/')[3];
        const { provider_name, key_quota } = await request.json();
        await db.prepare('UPDATE users SET provider_name = ?, key_quota = ? WHERE id = ? AND role = "reseller"')
          .bind(provider_name, key_quota, id).run();
        return json({ success: true });
      }

      if (path === '/admin/users' && method === 'GET') {
        const users = await db.prepare('SELECT id, username, email, role, created_at FROM users ORDER BY created_at DESC').all();
        return json({ users: users.results });
      }

      if (path.match(/^\/admin\/user\/\d+$/) && method === 'DELETE') {
        const id = path.split('/')[3];
        await db.prepare('DELETE FROM sessions WHERE user_id = ?').bind(id).run();
        await db.prepare('UPDATE license_keys SET user_id = NULL WHERE user_id = ?').bind(id).run();
        await db.prepare('DELETE FROM license_keys WHERE reseller_id = ?').bind(id).run();
        await db.prepare('DELETE FROM users WHERE id = ? AND role != "admin"').bind(id).run();
        return json({ success: true });
      }
    }

    // ── RESELLER ROUTES ──────────────────────────────────
    if (path.startsWith('/reseller/')) {
      const user = await verifyToken(db, request.headers.get('Authorization'));
      if (!user) return err('Unauthorized', 401);
      if (user.role !== 'reseller') return err('Forbidden', 403);

      if (path === '/reseller/dashboard' && method === 'GET') {
        const me = await db.prepare('SELECT * FROM users WHERE id = ?').bind(user.id).first();
        const keys = await db.prepare(
          `SELECT k.*, u.username FROM license_keys k
           LEFT JOIN users u ON k.user_id = u.id
           WHERE k.reseller_id = ? ORDER BY k.created_at DESC`
        ).bind(user.id).all();

        const totalKeys = keys.results.length;
        const activeKeys = keys.results.filter(k => !k.banned && (!k.expires_at || new Date(k.expires_at) > new Date())).length;
        const quota = me.key_quota;
        const quotaRemaining = quota === -1 ? -1 : Math.max(0, quota - totalKeys);

        return json({
          provider_name: me.provider_name,
          quota_remaining: quotaRemaining,
          total_keys: totalKeys,
          active_keys: activeKeys,
          keys: keys.results
        });
      }

      if (path === '/reseller/generate-key' && method === 'POST') {
        const me = await db.prepare('SELECT * FROM users WHERE id = ?').bind(user.id).first();
        const { duration_type, days, quantity = 1 } = await request.json();
        const qty = Math.min(parseInt(quantity) || 1, 20);

        // Check quota
        if (me.key_quota !== -1) {
          const used = await db.prepare('SELECT COUNT(*) as c FROM license_keys WHERE reseller_id = ?').bind(user.id).first();
          if (used.c + qty > me.key_quota) return err(`Quota exceeded. Remaining: ${me.key_quota - used.c}`);
        }

        const keys = [];
        for (let i = 0; i < qty; i++) {
          const keyVal = genLicenseKey();
          const expiresAt = duration_type === 'days' && days
            ? new Date(Date.now() + parseInt(days) * 86400000).toISOString()
            : null;
          await db.prepare('INSERT INTO license_keys (key_value, expires_at, reseller_id) VALUES (?, ?, ?)')
            .bind(keyVal, expiresAt, user.id).run();
          keys.push(keyVal);
        }
        return json({ keys });
      }

      if (path.match(/^\/reseller\/key\/\d+\/ban$/) && method === 'POST') {
        const id = path.split('/')[3];
        const { banned } = await request.json();
        // Only own keys
        const key = await db.prepare('SELECT id FROM license_keys WHERE id = ? AND reseller_id = ?').bind(id, user.id).first();
        if (!key) return err('Not found', 404);
        await db.prepare('UPDATE license_keys SET banned = ? WHERE id = ?').bind(banned ? 1 : 0, id).run();
        return json({ success: true });
      }

      if (path.match(/^\/reseller\/key\/\d+$/) && method === 'DELETE') {
        const id = path.split('/')[3];
        const key = await db.prepare('SELECT id FROM license_keys WHERE id = ? AND reseller_id = ?').bind(id, user.id).first();
        if (!key) return err('Not found', 404);
        await db.prepare('DELETE FROM license_keys WHERE id = ?').bind(id).run();
        return json({ success: true });
      }
    }

    // ── C++ SILENT AUTH ENDPOINT ─────────────────────────
    // GET /verify?hwid=S-1-5-21-...
    if (path === '/verify' && method === 'GET') {
      const hwid = url.searchParams.get('hwid');
      if (!hwid) return json({ valid: false, reason: 'no_hwid' });

      const key = await db.prepare(
        `SELECT * FROM license_keys 
         WHERE hwid = ? AND banned = 0 
         AND (expires_at IS NULL OR expires_at > datetime("now"))`
      ).bind(hwid).first();

      if (!key) return json({ valid: false, reason: 'not_found' });
      return json({ valid: true, key_id: key.id });
    }

    return err('Not found', 404);

  } catch (e) {
    console.error(e);
    return err('Internal server error', 500);
  }
}

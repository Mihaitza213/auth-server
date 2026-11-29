require('dotenv').config();
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const rateLimit = require('express-rate-limit');
const { Pool } = require('pg');

const app = express();
app.set('trust proxy', 1); // pentru Render / reverse proxies
app.use(express.json({ limit: '16kb' }));

const JWT_SECRET = process.env.JWT_SECRET;              // pune-l în ENV!
const JWT_REFRESH_SECRET = process.env.JWT_REFRESH_SECRET;
if (!JWT_SECRET || !JWT_REFRESH_SECRET) {
    console.error('Missing JWT_SECRET / JWT_REFRESH_SECRET');
    process.exit(1);
}

const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: { rejectUnauthorized: false }   // necesar pentru Neon
});

// --- Rate limiting ---
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,   // 15 min
    max: 8,                      // 8 încercări / 15 min / IP
    standardHeaders: true,
    legacyHeaders: false,
    message: { success: false, message: 'Prea multe încercări. Reîncearcă mai târziu.' }
});

// --- Helper: sanitize ---
function cleanStr(s, max = 64) {
    if (typeof s !== 'string') return '';
    return s.trim().slice(0, max);
}

// --- REGISTER (opțional, dacă vinzi licențe manual poți să-l scoți) ---
app.post('/api/register', loginLimiter, async (req, res) => {
    const username = cleanStr(req.body.username, 32);
    const password = req.body.password;
    const licenseKey = cleanStr(req.body.license_key, 64);

    if (!username || !password || password.length < 6)
        return res.json({ success: false, message: 'Date invalide' });

    try {
        const lic = await pool.query(
            'SELECT * FROM licenses WHERE license_key = $1 AND used_by IS NULL',
            [licenseKey]
        );
        if (lic.rows.length === 0)
            return res.json({ success: false, message: 'Licență invalidă sau folosită' });

        const hash = await bcrypt.hash(password, 12);

        const expires = new Date();
        expires.setDate(expires.getDate() + lic.rows[0].duration_days);

        const insert = await pool.query(
            `INSERT INTO users (username, password_hash, subscription, expires_at)
             VALUES ($1, $2, $3, $4) RETURNING id`,
            [username, hash, 'basic', expires]
        );

        await pool.query(
            'UPDATE licenses SET used_by = $1, used_at = NOW() WHERE id = $2',
            [insert.rows[0].id, lic.rows[0].id]
        );

        res.json({ success: true, message: 'Cont creat. Te poți loga.' });
    } catch (e) {
        if (e.code === '23505') // unique violation
            return res.json({ success: false, message: 'Username deja folosit' });
        console.error(e);
        res.json({ success: false, message: 'Eroare server' });
    }
});

// --- LOGIN ---
app.post('/api/login', loginLimiter, async (req, res) => {
    const username = cleanStr(req.body.username, 32);
    const password = req.body.password;
    const hwid = cleanStr(req.body.hwid, 128);

    if (!username || !password || !hwid)
        return res.json({ success: false, message: 'Lipsește username/parolă/HWID' });

    try {
        const r = await pool.query('SELECT * FROM users WHERE username = $1', [username]);
        if (r.rows.length === 0)
            return res.json({ success: false, message: 'User sau parolă greșită' });

        const user = r.rows[0];

        const valid = await bcrypt.compare(password, user.password_hash);
        if (!valid)
            return res.json({ success: false, message: 'User sau parolă greșită' });

        if (user.banned)
            return res.json({ success: false, message: 'Cont banat' });

        if (user.expires_at && new Date(user.expires_at) < new Date())
            return res.json({ success: false, message: 'Licența a expirat' });

        // HWID bind: primul login îl leagă, apoi e strict
        if (!user.hwid) {
            await pool.query('UPDATE users SET hwid = $1 WHERE id = $2', [hwid, user.id]);
        } else if (user.hwid !== hwid) {
            return res.json({ success: false, message: 'HWID diferit. Contactează suportul.' });
        }

        // Șterge sesiunile vechi (un singur device activ)
        await pool.query('DELETE FROM sessions WHERE user_id = $1', [user.id]);

        const token = jwt.sign(
            { uid: user.id, u: user.username, hwid },
            JWT_SECRET,
            { expiresIn: '1h' }
        );
        const refresh = jwt.sign(
            { uid: user.id, type: 'refresh' },
            JWT_REFRESH_SECRET,
            { expiresIn: '7d' }
        );

        await pool.query(
            `INSERT INTO sessions (user_id, token, hwid, expires_at)
             VALUES ($1, $2, $3, NOW() + INTERVAL '1 hour')`,
            [user.id, token, hwid]
        );

        await pool.query('UPDATE users SET last_login = NOW() WHERE id = $1', [user.id]);

        res.json({
            success: true,
            message: 'Bine ai venit!',
            token,
            refresh,
            username: user.username,
            subscription: user.subscription,
            expires_at: user.expires_at ? user.expires_at.toISOString() : null
        });
    } catch (e) {
        console.error(e);
        res.json({ success: false, message: 'Eroare server' });
    }
});

// --- VERIFY / HEARTBEAT ---
app.post('/api/verify', async (req, res) => {
    const auth = req.headers.authorization || '';
    if (!auth.startsWith('Bearer '))
        return res.json({ success: false, message: 'No token' });

    const token = auth.slice(7);
    try {
        const payload = jwt.verify(token, JWT_SECRET);

        const s = await pool.query(
            'SELECT * FROM sessions WHERE token = $1 AND hwid = $2 AND expires_at > NOW()',
            [token, payload.hwid]
        );
        if (s.rows.length === 0)
            return res.json({ success: false, message: 'Sesiune invalidă' });

        // verificăm user
        const u = await pool.query('SELECT banned, expires_at FROM users WHERE id = $1', [payload.uid]);
        if (u.rows.length === 0) return res.json({ success: false });
        if (u.rows[0].banned)   return res.json({ success: false, message: 'Cont banat' });
        if (u.rows[0].expires_at && new Date(u.rows[0].expires_at) < new Date())
            return res.json({ success: false, message: 'Licență expirată' });

        res.json({ success: true, username: payload.u });
    } catch {
        res.json({ success: false, message: 'Token expirat' });
    }
});

// --- LOGOUT ---
app.post('/api/logout', async (req, res) => {
    const auth = req.headers.authorization || '';
    if (auth.startsWith('Bearer ')) {
        await pool.query('DELETE FROM sessions WHERE token = $1', [auth.slice(7)]);
    }
    res.json({ success: true });
});

// health check
app.get('/', (_, res) => res.json({ ok: true }));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log('Auth server on ' + PORT));
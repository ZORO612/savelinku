'use strict';

require('dotenv').config();

const express = require('express');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const Database = require('better-sqlite3');
const helmet = require('helmet');
const { rateLimit } = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const path = require('path');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';
const SESSION_SECRET = process.env.SESSION_SECRET;
const ADMIN_USERNAME = String(process.env.ADMIN_USERNAME || 'admin').trim().toLowerCase();
const ADMIN_PASSWORD = String(process.env.ADMIN_PASSWORD || '');

if (!SESSION_SECRET || SESSION_SECRET.length < 32) {
  console.error('ERROR: SESSION_SECRET wajib diisi dengan minimal 32 karakter.');
  process.exit(1);
}
if (ADMIN_PASSWORD.length < 12) {
  console.error('ERROR: ADMIN_PASSWORD wajib diisi dan minimal 12 karakter.');
  process.exit(1);
}

const db = new Database(path.join(__dirname, 'savelinku.sqlite'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user','admin')),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    code TEXT NOT NULL UNIQUE,
    destination TEXT NOT NULL,
    clicks INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
`);

// Migrate databases created by the first MVP, where links did not yet have an owner column.
const linkColumns = db.prepare('PRAGMA table_info(links)').all();
if (!linkColumns.some((column) => column.name === 'user_id')) {
  db.exec('ALTER TABLE links ADD COLUMN user_id INTEGER REFERENCES users(id) ON DELETE SET NULL');
}

// Bootstrap the owner account from environment settings. The password is stored as a hash.
const existingAdmin = db.prepare('SELECT id FROM users WHERE username = ?').get(ADMIN_USERNAME);
if (!existingAdmin) {
  const hash = bcrypt.hashSync(ADMIN_PASSWORD, 12);
  db.prepare("INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'admin')").run(ADMIN_USERNAME, hash);
}
const ownerAdmin = db.prepare('SELECT id FROM users WHERE username = ?').get(ADMIN_USERNAME);
// Keep links created in the previous admin-only MVP visible in the owner's dashboard.
db.prepare('UPDATE links SET user_id = ? WHERE user_id IS NULL').run(ownerAdmin.id);

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.disable('x-powered-by');
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", 'data:'],
      formAction: ["'self'"],
      frameAncestors: ["'none'"]
    }
  }
}));
app.use(express.urlencoded({ extended: false, limit: '10kb' }));
app.use(express.static(path.join(__dirname, 'public')));
app.use(session({
  store: new SQLiteStore({ db: 'sessions.sqlite', dir: __dirname }),
  name: 'savelinku.sid',
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: isProduction,
    maxAge: 1000 * 60 * 60 * 8
  }
}));

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 8,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: 'Terlalu banyak percobaan masuk. Coba lagi dalam 15 menit.'
});
const registerLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  limit: 5,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: 'Terlalu banyak pendaftaran dari jaringan ini. Coba lagi nanti.'
});

function csrfToken(req) {
  if (!req.session.csrfToken) req.session.csrfToken = crypto.randomBytes(24).toString('hex');
  return req.session.csrfToken;
}
function checkCsrf(req, res, next) {
  const sent = req.body && req.body._csrf;
  const saved = req.session.csrfToken;
  if (!sent || !saved || sent !== saved) {
    return res.status(403).send('Permintaan tidak valid. Muat ulang halaman lalu coba lagi.');
  }
  next();
}
function requireAuth(req, res, next) {
  if (!req.session.user) return res.redirect('/login');
  next();
}
function requireAdmin(req, res, next) {
  if (!req.session.user || req.session.user.role !== 'admin') return res.redirect('/login');
  next();
}
function validDestination(value) {
  try {
    const parsed = new URL(value);
    return (parsed.protocol === 'http:' || parsed.protocol === 'https:') && Boolean(parsed.hostname);
  } catch { return false; }
}
function makeCode() {
  return crypto.randomBytes(5).toString('base64url').slice(0, 7);
}
function safeUser(user) {
  return { id: user.id, username: user.username, role: user.role };
}
function createShortlink(userId, destination) {
  for (let i = 0; i < 8; i++) {
    const code = makeCode();
    try {
      db.prepare('INSERT INTO links (user_id, code, destination) VALUES (?, ?, ?)').run(userId, code, destination);
      return code;
    } catch (err) {
      if (!String(err.message).includes('UNIQUE')) throw err;
    }
  }
  throw new Error('Tidak bisa membuat kode unik. Coba lagi.');
}

app.get('/', (req, res) => {
  const user = req.session.user || null;
  const dashboardUrl = user ? (user.role === 'admin' ? '/admin' : '/dashboard') : '/login';
  res.render('home', { user, dashboardUrl });
});

app.get('/register', (req, res) => {
  if (req.session.user) return res.redirect(req.session.user.role === 'admin' ? '/admin' : '/dashboard');
  res.render('register', { csrf: csrfToken(req), error: null });
});
app.post('/register', registerLimiter, checkCsrf, (req, res) => {
  const username = String(req.body.username || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  if (!/^[a-z0-9_]{3,24}$/.test(username)) {
    return res.status(400).render('register', { csrf: csrfToken(req), error: 'Username harus 3–24 karakter, hanya huruf kecil, angka, atau garis bawah.' });
  }
  if (password.length < 10 || password.length > 72) {
    return res.status(400).render('register', { csrf: csrfToken(req), error: 'Kata sandi harus 10–72 karakter.' });
  }
  if (username === ADMIN_USERNAME) {
    return res.status(400).render('register', { csrf: csrfToken(req), error: 'Username tersebut tidak tersedia.' });
  }
  try {
    const hash = bcrypt.hashSync(password, 12);
    db.prepare("INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'user')").run(username, hash);
    return req.session.regenerate((err) => {
      if (err) return res.status(500).send('Gagal membuat sesi. Coba lagi.');
      const user = db.prepare('SELECT id, username, role FROM users WHERE username = ?').get(username);
      req.session.user = safeUser(user);
      req.session.csrfToken = crypto.randomBytes(24).toString('hex');
      res.redirect('/dashboard');
    });
  } catch (err) {
    if (String(err.message).includes('UNIQUE')) {
      return res.status(409).render('register', { csrf: csrfToken(req), error: 'Username sudah digunakan.' });
    }
    console.error(err);
    return res.status(500).send('Pendaftaran gagal. Coba lagi.');
  }
});

app.get('/login', (req, res) => {
  if (req.session.user) return res.redirect(req.session.user.role === 'admin' ? '/admin' : '/dashboard');
  res.render('login', { csrf: csrfToken(req), error: null });
});
app.post('/login', loginLimiter, checkCsrf, (req, res, next) => {
  const username = String(req.body.username || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  const user = db.prepare('SELECT id, username, password_hash, role FROM users WHERE username = ?').get(username);
  const valid = user ? bcrypt.compareSync(password, user.password_hash) : false;
  if (!valid) return res.status(401).render('login', { csrf: csrfToken(req), error: 'Username atau kata sandi salah.' });
  req.session.regenerate((err) => {
    if (err) return next(err);
    req.session.user = safeUser(user);
    req.session.csrfToken = crypto.randomBytes(24).toString('hex');
    res.redirect(user.role === 'admin' ? '/admin' : '/dashboard');
  });
});
app.post('/logout', requireAuth, checkCsrf, (req, res) => {
  req.session.destroy(() => res.redirect('/'));
});

function renderUserDashboard(req, res) {
  const links = db.prepare('SELECT code, destination, clicks, created_at FROM links WHERE user_id = ? ORDER BY id DESC').all(req.session.user.id);
  const totals = db.prepare('SELECT COUNT(*) AS linkCount, COALESCE(SUM(clicks), 0) AS totalClicks FROM links WHERE user_id = ?').get(req.session.user.id);
  res.render('dashboard', { user: req.session.user, links, totals, csrf: csrfToken(req), baseUrl: process.env.BASE_URL || '' });
}
app.get('/dashboard', requireAuth, (req, res) => {
  if (req.session.user.role === 'admin') return res.redirect('/admin');
  renderUserDashboard(req, res);
});
app.post('/dashboard/links', requireAuth, checkCsrf, (req, res) => {
  if (req.session.user.role !== 'user') return res.redirect('/admin');
  const destination = String(req.body.destination || '').trim();
  if (destination.length > 2048 || !validDestination(destination)) {
    return res.status(400).send('URL tujuan tidak valid. Gunakan alamat lengkap yang diawali http:// atau https://.');
  }
  try {
    createShortlink(req.session.user.id, destination);
    res.redirect('/dashboard');
  } catch (err) {
    console.error(err);
    res.status(500).send('Gagal membuat tautan. Silakan coba lagi.');
  }
});
app.post('/dashboard/links/:code/delete', requireAuth, checkCsrf, (req, res) => {
  if (req.session.user.role !== 'user') return res.redirect('/admin');
  db.prepare('DELETE FROM links WHERE code = ? AND user_id = ?').run(req.params.code, req.session.user.id);
  res.redirect('/dashboard');
});

app.get('/admin', requireAdmin, (req, res) => {
  const links = db.prepare(`SELECT links.code, links.destination, links.clicks, links.created_at, users.username
    FROM links LEFT JOIN users ON users.id = links.user_id ORDER BY links.id DESC`).all();
  const totals = db.prepare(`SELECT COUNT(*) AS linkCount, COALESCE(SUM(clicks), 0) AS totalClicks FROM links`).get();
  const userCount = db.prepare("SELECT COUNT(*) AS total FROM users WHERE role = 'user'").get().total;
  res.render('admin', { user: req.session.user, links, totals, userCount, csrf: csrfToken(req), baseUrl: process.env.BASE_URL || '' });
});
app.post('/admin/links/:code/delete', requireAdmin, checkCsrf, (req, res) => {
  db.prepare('DELETE FROM links WHERE code = ?').run(req.params.code);
  res.redirect('/admin');
});

app.get('/:code', (req, res, next) => {
  const code = String(req.params.code || '');
  if (!/^[A-Za-z0-9_-]{5,12}$/.test(code)) return next();
  const link = db.prepare('SELECT code, destination FROM links WHERE code = ?').get(code);
  if (!link) return res.status(404).render('not-found');
  db.prepare('UPDATE links SET clicks = clicks + 1 WHERE code = ?').run(code);
  res.render('interstitial', { destination: link.destination, code });
});

app.use((req, res) => res.status(404).render('not-found'));
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).send('Terjadi kesalahan pada server.');
});

app.listen(PORT, () => console.log(`Savelinku berjalan di port ${PORT}`));

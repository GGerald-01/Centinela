// Centinela — servidor web: login, cola de análisis, historial y API.
const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { scan } = require('./scanner');

const PORT = process.env.PORT || 3000;
const PASSWORD = process.env.APP_PASSWORD;
const SECRET = process.env.SESSION_SECRET || crypto.createHash('sha256').update('centinela:' + (PASSWORD || '')).digest('hex');
const DATA = process.env.DATA_DIR || path.join(__dirname, 'data');
fs.mkdirSync(path.join(DATA, 'scans'), { recursive: true });

if (!PASSWORD) {
  console.error('⚠️  Falta la variable APP_PASSWORD. Configúrala antes de publicar la herramienta.');
  if (process.env.NODE_ENV === 'production') process.exit(1);
}

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(express.json({ limit: '200kb' }));
app.use((req, res, next) => {
  res.set({
    'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'",
    'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer',
    'Strict-Transport-Security': 'max-age=31536000',
  });
  next();
});

// ---------- Sesión ----------
const sign = (v) => v + '.' + crypto.createHmac('sha256', SECRET).update(v).digest('hex');
const verify = (t) => { if (!t) return false; const i = t.lastIndexOf('.'); const v = t.slice(0, i); return sign(v) === t && Number(v) > Date.now(); };
const getCookie = (req, n) => (req.headers.cookie || '').split(';').map(s => s.trim()).find(s => s.startsWith(n + '='))?.slice(n.length + 1);
const authed = (req) => verify(decodeURIComponent(getCookie(req, 'cs') || ''));
const attempts = new Map();

app.post('/api/login', (req, res) => {
  const ip = req.ip; const a = attempts.get(ip) || { n: 0, t: Date.now() };
  if (Date.now() - a.t > 15 * 60000) { a.n = 0; a.t = Date.now(); }
  if (a.n >= 8) return res.status(429).json({ error: 'Demasiados intentos. Espera 15 minutos.' });
  const pw = String(req.body?.password || '');
  const expected = PASSWORD || 'admin';
  const okPw = pw.length === expected.length && crypto.timingSafeEqual(Buffer.from(pw), Buffer.from(expected));
  if (!okPw) { a.n++; attempts.set(ip, a); return res.status(401).json({ error: 'Contraseña incorrecta' }); }
  attempts.delete(ip);
  const token = sign(String(Date.now() + 7 * 86400000));
  res.setHeader('Set-Cookie', `cs=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${7 * 86400}${req.secure ? '; Secure' : ''}`);
  res.json({ ok: true });
});
app.post('/api/logout', (req, res) => { res.setHeader('Set-Cookie', 'cs=; Path=/; Max-Age=0'); res.json({ ok: true }); });
app.get('/api/me', (req, res) => res.json({ authed: authed(req) }));
app.use('/api', (req, res, next) => authed(req) ? next() : res.status(401).json({ error: 'No autorizado' }));

// ---------- Almacenamiento ----------
const file = (id) => path.join(DATA, 'scans', id.replace(/[^a-z0-9-]/gi, '') + '.json');
const load = (id) => { try { return JSON.parse(fs.readFileSync(file(id), 'utf8')); } catch { return null; } };
const save = (s) => fs.writeFileSync(file(s.id), JSON.stringify(s));

// ---------- Cola ----------
const queue = []; let running = 0; const MAX = 2;
function pump() {
  while (running < MAX && queue.length) {
    const s = queue.shift(); running++;
    s.status = 'running'; s.progress = ['Iniciando análisis']; save(s);
    scan(s.target, (msg) => { s.progress.push(msg); save(s); })
      .then(r => { Object.assign(s, { status: 'done', result: r }); })
      .catch(e => { Object.assign(s, { status: 'error', error: e.message }); })
      .finally(() => { s.finishedAt = new Date().toISOString(); save(s); running--; pump(); });
  }
}

app.post('/api/scans', (req, res) => {
  const target = String(req.body?.url || '').trim();
  if (!target || target.length > 500) return res.status(400).json({ error: 'Ingresa una URL válida' });
  try { new URL(/^https?:\/\//i.test(target) ? target : 'https://' + target); } catch { return res.status(400).json({ error: 'URL no válida' }); }
  const s = {
    id: Date.now().toString(36) + '-' + crypto.randomBytes(3).toString('hex'),
    target, client: String(req.body?.client || '').slice(0, 120), notes: String(req.body?.notes || '').slice(0, 2000),
    status: 'queued', createdAt: new Date().toISOString(), progress: ['En cola'], checklist: {},
  };
  save(s); queue.push(s); pump();
  res.json({ id: s.id });
});

app.get('/api/scans', (req, res) => {
  const items = fs.readdirSync(path.join(DATA, 'scans')).filter(f => f.endsWith('.json')).map(f => {
    try { const s = JSON.parse(fs.readFileSync(path.join(DATA, 'scans', f), 'utf8'));
      return { id: s.id, target: s.target, client: s.client, status: s.status, createdAt: s.createdAt, score: s.result?.score, grade: s.result?.grade, counts: s.result?.counts,
        fixed: Object.values(s.checklist || {}).filter(Boolean).length, toFix: s.result ? s.result.findings.filter(f => !['ok', 'info'].includes(f.sev)).length : 0 };
    } catch { return null; }
  }).filter(Boolean).sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  res.json(items);
});

app.get('/api/scans/:id', (req, res) => { const s = load(req.params.id); s ? res.json(s) : res.status(404).json({ error: 'No existe' }); });

app.patch('/api/scans/:id', (req, res) => {
  const s = load(req.params.id); if (!s) return res.status(404).json({ error: 'No existe' });
  if (req.body.checklist && typeof req.body.checklist === 'object') for (const [k, v] of Object.entries(req.body.checklist)) s.checklist[String(k).slice(0, 20)] = !!v;
  if (typeof req.body.notes === 'string') s.notes = req.body.notes.slice(0, 2000);
  if (typeof req.body.client === 'string') s.client = req.body.client.slice(0, 120);
  if (req.body.adminNotes && typeof req.body.adminNotes === 'object') { s.adminNotes = s.adminNotes || {}; for (const [k, v] of Object.entries(req.body.adminNotes)) s.adminNotes[String(k).slice(0, 20)] = String(v).slice(0, 1000); }
  save(s); res.json({ ok: true });
});

app.delete('/api/scans/:id', (req, res) => { try { fs.unlinkSync(file(req.params.id)); } catch {} res.json({ ok: true }); });

app.use(express.static(path.join(__dirname, 'public')));
app.get(/.*/, (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

// Reanudar análisis que quedaron a medias tras reinicio
for (const f of fs.readdirSync(path.join(DATA, 'scans'))) {
  try { const s = JSON.parse(fs.readFileSync(path.join(DATA, 'scans', f), 'utf8')); if (['queued', 'running'].includes(s.status)) { s.status = 'queued'; queue.push(s); } } catch {}
}
pump();
app.listen(PORT, () => console.log(`Centinela escuchando en http://localhost:${PORT}`));

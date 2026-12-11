// Vulnerabilidades conocidas por versión: WPScan (WordPress, requiere token gratis) y OSV (librerías JS)
const fs = require('fs');
const path = require('path');

const CACHE = path.join(process.env.DATA_DIR || path.join(__dirname, '..', 'data'), 'cache');
try { fs.mkdirSync(CACHE, { recursive: true }); } catch {}
const DAY = 86400000;

function cmpVer(a, b) {
  const pa = String(a).split(/[.\-]/).map(n => parseInt(n, 10) || 0), pb = String(b).split(/[.\-]/).map(n => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) { const d = (pa[i] || 0) - (pb[i] || 0); if (d) return d > 0 ? 1 : -1; }
  return 0;
}
const sevFromCvss = (s) => s >= 9 ? 'critica' : s >= 7 ? 'alta' : s >= 4 ? 'media' : 'baja';
const SEV_RANK = { critica: 4, alta: 3, media: 2, baja: 1 };

async function cached(key, fn) {
  const f = path.join(CACHE, key.replace(/[^a-z0-9._-]/gi, '_') + '.json');
  try { const c = JSON.parse(fs.readFileSync(f, 'utf8')); if (Date.now() - c.t < DAY) return c.v; } catch {}
  const v = await fn();
  if (v !== undefined) try { fs.writeFileSync(f, JSON.stringify({ t: Date.now(), v })); } catch {}
  return v;
}

// ---------- WPScan ----------
async function wpscanGet(p) {
  const token = process.env.WPSCAN_API_TOKEN;
  if (!token) return undefined;
  return cached('wpscan-' + p, async () => {
    const r = await fetch(`https://wpscan.com/api/v3/${p}`, { headers: { Authorization: `Token token=${token}` }, signal: AbortSignal.timeout(12000) });
    if (r.status === 404) return null;
    if (!r.ok) return undefined; // límite diario u otro error: no se guarda en caché
    return r.json();
  });
}
function affected(v, installed) {
  if (!installed) return true;
  if (v.fixed_in && cmpVer(installed, v.fixed_in) >= 0) return false;
  if (v.introduced_in && cmpVer(installed, v.introduced_in) < 0) return false;
  return true;
}
function fmtWp(label, installed, v) {
  const cve = v.references?.cve?.length ? ` (CVE-${v.references.cve[0]})` : '';
  const score = v.cvss?.score ? Number(v.cvss.score) : null;
  const sev = score ? sevFromCvss(score) : (/unauthenticated|sql injection|remote code|rce|arbitrary file upload|privilege escalation/i.test(v.title) ? 'alta' : 'media');
  return { sev, line: `${label} ${installed || '?'}: ${v.title}${cve}${score ? ` · CVSS ${score}` : ''}${v.fixed_in ? ` · corregido en ${v.fixed_in}` : ' · sin parche'}` };
}

async function checkWordPress({ core, plugins = [], theme }) {
  if (!process.env.WPSCAN_API_TOKEN) return { checked: false, items: [] };
  const items = []; let checked = false;
  if (core) {
    const d = await wpscanGet('wordpresses/' + core.replace(/\./g, '')).catch(() => undefined);
    if (d !== undefined) checked = true;
    const entry = d && Object.values(d)[0];
    for (const v of entry?.vulnerabilities || []) if (affected(v, core)) items.push(fmtWp('WordPress', core, v));
  }
  for (const p of plugins.slice(0, 12)) {
    const d = await wpscanGet('plugins/' + p.slug).catch(() => undefined);
    if (d !== undefined) checked = true;
    for (const v of d?.[p.slug]?.vulnerabilities || []) if (affected(v, p.version)) items.push(fmtWp(`Plugin ${p.slug}`, p.version, v));
  }
  if (theme?.slug) {
    const d = await wpscanGet('themes/' + theme.slug).catch(() => undefined);
    for (const v of d?.[theme.slug]?.vulnerabilities || []) if (affected(v, theme.version)) items.push(fmtWp(`Tema ${theme.slug}`, theme.version, v));
  }
  return { checked, items };
}

// ---------- OSV (librerías JavaScript) ----------
const LIBS = [
  ['jquery', /jquery[.-]?(\d+\.\d+\.\d+)(?:\.min)?\.js|\/jquery\/(\d+\.\d+\.\d+)\/|jquery@(\d+\.\d+\.\d+)/i],
  ['jquery-ui', /jquery-ui[.-]?(\d+\.\d+\.\d+)|\/jqueryui\/(\d+\.\d+\.\d+)\/|jquery-ui@(\d+\.\d+\.\d+)/i],
  ['jquery-migrate', /jquery-migrate[.-]?(\d+\.\d+\.\d+)/i],
  ['bootstrap', /bootstrap[@/.-]v?(\d+\.\d+\.\d+)/i],
  ['angular', /angular(?:js)?[@/.-](1\.\d+\.\d+)/i],
  ['lodash', /lodash[@/.-](\d+\.\d+\.\d+)/i],
  ['moment', /moment[@/.-](\d+\.\d+\.\d+)/i],
  ['vue', /vue[@/.-](\d+\.\d+\.\d+)/i],
  ['handlebars', /handlebars[@/.-]v?(\d+\.\d+\.\d+)/i],
  ['underscore', /underscore[@/.-](\d+\.\d+\.\d+)/i],
  ['axios', /axios[@/.-](\d+\.\d+\.\d+)/i],
  ['dompurify', /dompurify[@/.-](\d+\.\d+\.\d+)/i],
  ['select2', /select2[@/.-](\d+\.\d+\.\d+)/i],
  ['swiper', /swiper[@/.-](\d+\.\d+\.\d+)/i],
];
function detectLibs(srcs) {
  const found = new Map();
  for (const s of srcs) {
    for (const [name, re] of LIBS) {
      const m = s.match(re); let v = m && (m[1] || m[2] || m[3]);
      if (!v && name === 'jquery' && /\/jquery(\.min)?\.js/i.test(s)) v = s.match(/[?&]ver=(\d+\.\d+\.\d+)/)?.[1];
      if (!v && name === 'jquery-migrate' && /jquery-migrate(\.min)?\.js/i.test(s)) v = s.match(/[?&]ver=(\d+\.\d+\.\d+)/)?.[1];
      if (v && !found.has(name)) found.set(name, v);
    }
  }
  return [...found].map(([name, version]) => ({ name, version }));
}
async function checkLibs(libs) {
  const items = [];
  for (const { name, version } of libs.slice(0, 12)) {
    const res = await cached(`osv-${name}-${version}`, async () => {
      const r = await fetch('https://api.osv.dev/v1/query', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ package: { name, ecosystem: 'npm' }, version }), signal: AbortSignal.timeout(12000) });
      if (!r.ok) return undefined;
      const j = await r.json();
      return (j.vulns || []).map(v => ({
        id: v.id, cve: (v.aliases || []).find(a => a.startsWith('CVE-')), summary: v.summary || '',
        severity: v.database_specific?.severity || null,
        fixed: (v.affected || []).flatMap(a => (a.ranges || []).flatMap(rg => rg.events.filter(e => e.fixed).map(e => e.fixed)))[0] || null,
      }));
    }).catch(() => undefined);
    for (const v of res || []) {
      const sev = { CRITICAL: 'critica', HIGH: 'alta', MODERATE: 'media', MEDIUM: 'media', LOW: 'baja' }[String(v.severity).toUpperCase()] || 'media';
      items.push({ sev, line: `${name} ${version}: ${v.summary || v.id}${v.cve ? ` (${v.cve})` : ` (${v.id})`}${v.fixed ? ` · corregido en ${v.fixed}` : ''}` });
    }
  }
  return items;
}

function worst(items) { return items.reduce((w, i) => SEV_RANK[i.sev] > SEV_RANK[w] ? i.sev : w, 'baja'); }

module.exports = { checkWordPress, detectLibs, checkLibs, worst, cmpVer };

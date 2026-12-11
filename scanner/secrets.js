// Búsqueda de claves y secretos en JavaScript público. Nunca se muestra la clave completa.
const { safeFetch, pool } = require('./net');
const { hostOf, sameSite } = require('./content');

const mask = (s) => s.length <= 12 ? s.slice(0, 3) + '…' : `${s.slice(0, 8)}…${s.slice(-4)}`;

// [nombre, regex, severidad, explicación]
const PATTERNS = [
  ['Clave secreta de Stripe', /\b(sk_live_[0-9a-zA-Z]{20,})\b/g, 'critica', 'Permite cobrar, reembolsar y ver datos de pago de los clientes.'],
  ['Clave restringida de Stripe', /\b(rk_live_[0-9a-zA-Z]{20,})\b/g, 'alta', 'Da acceso parcial a la cuenta de Stripe.'],
  ['Token de Mercado Pago', /\b(APP_USR-\d{10,}-\d{6}-[0-9a-f]{32}-\d{6,})\b/g, 'critica', 'Token privado de Mercado Pago: permite operar la cuenta.'],
  ['Clave de acceso de AWS', /\b((?:AKIA|ASIA)[0-9A-Z]{16})\b/g, 'critica', 'Acceso a la cuenta de Amazon Web Services (servidores, archivos, facturación).'],
  ['Token de GitHub', /\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b/g, 'critica', 'Acceso a repositorios de código.'],
  ['Clave de OpenAI', /\b(sk-(?:proj-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{40,})\b/g, 'critica', 'Cualquiera puede usarla y la cuenta paga el consumo.'],
  ['Clave de Anthropic', /\b(sk-ant-[A-Za-z0-9_-]{40,})\b/g, 'critica', 'Cualquiera puede usarla y la cuenta paga el consumo.'],
  ['Clave de SendGrid', /\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b/g, 'critica', 'Permite enviar correos a nombre de la empresa (phishing).'],
  ['Clave de Mailgun', /\b(key-[0-9a-f]{32})\b/g, 'alta', 'Permite enviar correos a nombre de la empresa.'],
  ['Clave de Twilio', /\b(SK[0-9a-f]{32})\b/g, 'alta', 'Permite enviar SMS o llamadas con cargo a la cuenta.'],
  ['Webhook de Slack', /(https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+)/g, 'media', 'Permite publicar mensajes en el Slack de la empresa.'],
  ['Token de Slack', /\b(xox[baprs]-[A-Za-z0-9-]{10,})\b/g, 'alta', 'Acceso al Slack de la empresa.'],
  ['Clave privada', /(-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----)/g, 'critica', 'Una clave privada nunca debe estar en un archivo público.'],
  ['Webhook de Discord', /(https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]+)/g, 'media', 'Permite publicar mensajes en el Discord.'],
  ['Token de bot de Telegram', /\b(\d{8,10}:AA[A-Za-z0-9_-]{33})\b/g, 'alta', 'Permite controlar el bot de Telegram.'],
];

function jwtRole(tok) {
  try { const p = JSON.parse(Buffer.from(tok.split('.')[1].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString()); return p.role || null; } catch { return null; }
}

// pages: páginas analizadas (con .scripts y .inline). Devuelve hallazgos agrupados.
async function scanSecrets(pages, root, { insecure = false, maxFiles = 30 } = {}) {
  const texts = pages.map(p => ({ url: p.url + ' (código en la página)', text: p.inline }));
  const srcs = [...new Set(pages.flatMap(p => p.scripts.map(s => s.src)))].filter(s => sameSite(hostOf(s) || '', root)).slice(0, maxFiles);
  const maps = [];
  await pool(srcs, 5, async (src) => {
    try {
      const r = await safeFetch(src, { timeout: 12000, maxBytes: 3_000_000, insecure });
      if (r.status !== 200) return;
      const t = r.body.toString('utf8');
      texts.push({ url: src, text: t });
      const sm = t.slice(-400).match(/\/\/[#@]\s*sourceMappingURL=([^\s'"]+\.map)/);
      if (sm && !/^data:/.test(sm[1])) maps.push(new URL(sm[1], src).toString());
    } catch {}
  });

  const hits = {}; const google = new Set(); let firebase = null; const supabase = [];
  for (const { url, text } of texts) {
    if (!text) continue;
    for (const [name, re, sev, why] of PATTERNS) {
      for (const m of text.matchAll(re)) {
        (hits[name] = hits[name] || { name, sev, why, ev: new Set() }).ev.add(`${mask(m[1])}  en ${url.slice(0, 160)}`);
      }
    }
    for (const m of text.matchAll(/\b(AIza[0-9A-Za-z_-]{35})\b/g)) google.add(`${mask(m[1])}  en ${url.slice(0, 160)}`);
    if (!firebase) { const f = text.match(/projectId\s*:\s*["']([a-z0-9-]+)["'][\s\S]{0,400}?(?:firebaseio\.com|appspot\.com|firebaseapp\.com)/) || text.match(/["']([a-z0-9-]+)\.firebaseapp\.com["']/); if (f) firebase = { project: f[1], url }; }
    for (const m of text.matchAll(/\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g)) {
      if (jwtRole(m[1]) === 'service_role') supabase.push(`${mask(m[1])}  en ${url.slice(0, 160)}`);
    }
  }
  const exposedMaps = [];
  await pool([...new Set(maps)].slice(0, 10), 4, async (u) => {
    try { const r = await safeFetch(u, { timeout: 8000, maxBytes: 2000, headers: { Range: 'bytes=0-1023' }, insecure }); if ((r.status === 200 || r.status === 206) && /"(version|sources|mappings)"/.test(r.body.toString())) exposedMaps.push(u); } catch {}
  });
  return {
    filesScanned: texts.length,
    secrets: Object.values(hits).map(h => ({ ...h, ev: [...h.ev] })),
    supabase, google: [...google], firebase, exposedMaps,
  };
}

module.exports = { scanSecrets };

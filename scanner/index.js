// Motor de análisis pasivo de seguridad web.
const dns = require('dns').promises;
const cheerio = require('cheerio');
const { safeFetch, tlsInfo, pool } = require('./net');
const { catalog } = require('./catalog');
const { detectPlatform, applyPlatform, dnsProvider } = require('./platforms');
const { crawl } = require('./crawl');
const { scanSecrets } = require('./secrets');
const { checkWordPress, detectLibs, checkLibs, worst } = require('./vulns');
const { registrable, checkPorts, PORTS, INFO_PORTS, checkSpamLists, checkDomainExpiry, pageSpeed } = require('./extra');

const STEPS = [
  { id: 'conexion', label: 'Conexión con la página', desc: 'Que la página responda y qué tecnología usa' },
  { id: 'https', label: 'HTTPS y certificado', desc: 'Candado, validez y vencimiento del certificado' },
  { id: 'cabeceras', label: 'Cabeceras y cookies', desc: 'Protecciones que el servidor envía al navegador' },
  { id: 'rastreo', label: 'Recorrido del sitio', desc: 'Sigue los enlaces internos (hasta 40 páginas)' },
  { id: 'malware', label: 'Malware y formularios', desc: 'Iframes ocultos, código ofuscado, spam y formularios en todas las páginas' },
  { id: 'codigo', label: 'Claves en el código', desc: 'Claves de pago, nube o correo visibles en el JavaScript' },
  { id: 'archivos', label: 'Archivos sensibles', desc: 'Contraseñas, respaldos y registros expuestos' },
  { id: 'accesos', label: 'Logins y paneles', desc: 'Paneles de administración y protección de acceso' },
  { id: 'wordpress', label: 'WordPress, plugins y tema', desc: 'Versiones desactualizadas o abandonadas' },
  { id: 'vulns', label: 'Fallas conocidas por versión', desc: 'Vulnerabilidades públicas (WPScan y OSV)' },
  { id: 'correo', label: 'Correo del dominio', desc: 'SPF, DMARC, DKIM, MX y MTA-STS' },
  { id: 'dominio', label: 'Vencimiento del dominio', desc: 'Fecha de expiración (NIC Chile / RDAP)' },
  { id: 'spam', label: 'Listas de spam', desc: 'SURBL, SpamCop y PSBL' },
  { id: 'puertos', label: 'Puertos y servicios', desc: 'Servicios expuestos según Shodan (sin escanear)' },
  { id: 'subdominios', label: 'Subdominios', desc: 'Subdominios olvidados o secuestrables' },
  { id: 'listas', label: 'Listas negras', desc: 'Google Safe Browsing y antivirus' },
  { id: 'privacidad', label: 'Privacidad y datos', desc: 'Política de privacidad, cookies y rastreadores' },
  { id: 'velocidad', label: 'Velocidad y SEO', desc: 'Google PageSpeed (móvil) y SEO básico' },
  { id: 'extras', label: 'Revisiones finales', desc: 'security.txt, robots.txt y resumen' },
];
const ACTION = (f) => !['ok', 'info'].includes(f.sev);

const BROWSER_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36';
// Traduce el error técnico de conexión a una explicación clara
function explainConnError(errs, host) {
  const codes = errs.map(e => String(e?.cause?.code || e?.cause?.errors?.[0]?.code || e?.cause?.name || e?.code || e?.name || e?.message || '') + ' ' + String(e?.cause?.message || ''));
  const msgs = errs.map(e => String(e?.message || ''));
  const has = (re) => codes.some(c => re.test(c)) || msgs.some(m => re.test(m));
  const tail = ' Puede verificarlo abriendo la página desde su navegador.';
  if (has(/privado|interno/i)) return 'La dirección apunta a una red interna o privada; por seguridad no se analiza.';
  if (has(/ENOTFOUND|EAI_AGAIN|No resuelve/)) return `El dominio ${host} no existe o su DNS no responde (no se encontró la dirección del servidor).` + tail;
  if (has(/ECONNREFUSED/)) return 'El servidor rechazó la conexión: la página puede estar caída o el servidor apagado.' + tail;
  if (has(/ECONNRESET|UND_ERR_SOCKET|EPIPE|other side closed/i)) return 'El servidor cortó la conexión de inmediato. Lo más probable es que su firewall bloquee conexiones desde servidores en la nube o desde fuera de Chile (Centinela funciona en Railway, EE. UU.). Si la página abre bien desde su navegador, es eso: el hosting está filtrando el acceso.';
  if (has(/Timeout|ETIMEDOUT|UND_ERR_CONNECT_TIMEOUT|aborted/i)) return 'La página no respondió a tiempo (20 s). Puede estar caída, muy lenta, o su hosting puede estar ignorando conexiones desde servidores en la nube o desde fuera de Chile.' + tail;
  if (has(/redirecciones/i)) return 'La página entra en un ciclo de redirecciones sin fin (error de configuración del sitio).';
  if (has(/CERT|SSL|TLS|certificate/i)) return 'No se pudo establecer una conexión segura (problema con el certificado o el cifrado del servidor).';
  return `No se pudo conectar con la página ni por HTTPS ni por HTTP (${[...new Set(codes)].slice(0, 3).join(', ') || 'error desconocido'}).` + tail;
}

function summarize(findings) {
  findings.sort((a, b) => SEV_ORDER.indexOf(a.sev) - SEV_ORDER.indexOf(b.sev));
  const counts = Object.fromEntries(SEV_ORDER.map(s => [s, findings.filter(f => f.sev === s).length]));
  const penalty = findings.reduce((s, f) => s + (SEV_POINTS[f.sev] || 0), 0);
  const score = Math.max(0, 100 - penalty);
  let grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 55 ? 'C' : score >= 35 ? 'D' : 'F';
  if (counts.critica) grade = score >= 40 ? 'D' : 'F';
  else if (counts.alta && 'AB'.includes(grade)) grade = 'C';
  const seen = {};
  findings.forEach(f => { if (!f.key) { seen[f.id] = (seen[f.id] || 0) + 1; f.key = `${f.id}-${seen[f.id]}`; } else seen[f.id] = (seen[f.id] || 0) + 1; });
  return { score, grade, counts };
}

function mkFinding(id, extra = {}) {
  const base = catalog[id];
  if (!base) throw new Error('Hallazgo desconocido ' + id);
  const ev = extra.evidence ? [].concat(extra.evidence).filter(Boolean).slice(0, 25) : [];
  return { id, ...base, ...extra, evidence: ev };
}

// Revisión de correo (también se usa sola desde el botón "Verificar ahora")
async function checkEmail(root, add, findingsRef = []) {
  let fails = 0, prov = null;
  try { prov = dnsProvider(await dns.resolveNs(root)); } catch {}
  const provEv = prov ? `DNS administrado en: ${prov}` : null;
  try {
    const txt = (await dns.resolveTxt(root)).map(r => r.join(''));
    const spf = txt.find(t => /^v=spf1/i.test(t));
    if (!spf) { add('no_spf', { evidence: [`No hay registro TXT "v=spf1" en ${root}`, provEv] }); fails++; }
    else if (/[+?]all\b/i.test(spf) || !/all\b/i.test(spf)) { add('spf_weak', { sev: /\+all/i.test(spf) ? 'alta' : 'media', evidence: [spf, provEv] }); fails++; }
  } catch (e) { if (e.code === 'ENODATA' || e.code === 'ENOTFOUND') { add('no_spf', { evidence: [`No hay registros TXT en ${root}`, provEv] }); fails++; } }
  try {
    const d = (await dns.resolveTxt('_dmarc.' + root)).map(r => r.join('')).find(t => /^v=DMARC1/i.test(t));
    if (!d) { add('no_dmarc', { evidence: [`No hay registro en _dmarc.${root}`, provEv] }); fails++; }
    else if (/p\s*=\s*none/i.test(d)) { add('dmarc_none', { evidence: [d, provEv] }); fails++; }
  } catch (e) { if (e.code === 'ENODATA' || e.code === 'ENOTFOUND') { add('no_dmarc', { evidence: [`No hay registro en _dmarc.${root}`, provEv] }); fails++; } }
  // MX y proveedor de correo
  let mx = [];
  try { mx = (await dns.resolveMx(root)).sort((a, b) => a.priority - b.priority).map(m => m.exchange.toLowerCase()); } catch {}
  const mxs = mx.join(' ');
  const mail = /google\.com|googlemail/.test(mxs) ? ['Google Workspace', 'v=spf1 include:_spf.google.com ~all', 'google']
    : /outlook\.com|protection\.outlook/.test(mxs) ? ['Microsoft 365', 'v=spf1 include:spf.protection.outlook.com ~all', 'selector1']
    : /zoho/.test(mxs) ? ['Zoho Mail', 'v=spf1 include:zoho.com ~all', 'zmail']
    : /secureserver\.net/.test(mxs) ? ['GoDaddy', 'v=spf1 include:secureserver.net ~all', null]
    : /titan\.email/.test(mxs) ? ['Titan', 'v=spf1 include:spf.titan.email ~all', 'titan1']
    : /hostinger/.test(mxs) ? ['Hostinger', 'v=spf1 include:_spf.mail.hostinger.com ~all', 'hostingermail1']
    : mx.length ? ['Servidor propio / hosting (cPanel)', 'v=spf1 +a +mx ~all', 'default'] : null;
  if (!mx.length) add('no_mx', { evidence: `Sin registros MX en ${root}` });
  if (mail) {
    const f = findingsRef.find(x => x.id === 'no_spf');
    if (f) f.evidence.push(`Correo con ${mail[0]} → registro sugerido: ${mail[1]}`);
  }
  // DKIM (selectores comunes)
  if (mx.length) {
    const sels = [...new Set([mail?.[2], 'google', 'default', 'selector1', 'selector2', 'k1', 'k2', 's1', 's2', 'mail', 'dkim', 'zmail', 'hs1', 'resend', 'mxvault', 'titan1', 'hostingermail1', 'smtp', 'everlytickey1', 'mandrill', 'sendgrid'].filter(Boolean))];
    let found = null;
    for (const sel of sels) { try { const t = (await dns.resolveTxt(`${sel}._domainkey.${root}`)).map(r => r.join('')).join(''); if (/v=DKIM1|k=rsa|p=/i.test(t)) { found = sel; break; } } catch {} }
    if (!found) { add('dkim_missing', { evidence: [`Selectores revisados: ${sels.slice(0, 8).join(', ')}…`, mail && `Correo con ${mail[0]}`] }); fails++; }
    let sts = false;
    try { sts = (await dns.resolveTxt('_mta-sts.' + root)).some(r => /v=STSv1/i.test(r.join(''))); } catch {}
    if (!sts) add('no_mta_sts');
  }
  if (!fails) add('email_ok', { evidence: [provEv, mail && `Correo con ${mail[0]}`].filter(Boolean) });
  return prov;
}


const SEV_POINTS = { critica: 25, alta: 12, media: 5, baja: 2, info: 0, ok: 0 };
const SEV_ORDER = ['critica', 'alta', 'media', 'baja', 'info', 'ok'];

function cmpVer(a, b) {
  const pa = String(a).split(/[.\-]/).map(n => parseInt(n, 10) || 0);
  const pb = String(b).split(/[.\-]/).map(n => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] || 0) - (pb[i] || 0);
    if (d) return d > 0 ? 1 : -1;
  }
  return 0;
}
const isHtml = (r) => /text\/html/i.test(r?.headers?.get('content-type') || '') || /^\s*<(!doctype|html)/i.test(r?.body?.toString('utf8', 0, 200) || '');
const text = (r, n = 20000) => (r?.body ? r.body.toString('utf8', 0, n) : '');
const hostOf = (u) => { try { return new URL(u).hostname.toLowerCase(); } catch { return null; } };
const abs = (u, b) => { try { return new URL(u, b).toString(); } catch { return null; } };
const sameSite = (h, root) => h === root || h.endsWith('.' + root);

async function scan(inputUrl, onEvent = () => {}) {
  const started = Date.now();
  let raw = String(inputUrl || '').trim();
  if (!/^https?:\/\//i.test(raw)) raw = 'https://' + raw;
  const u0 = new URL(raw);
  const host = u0.hostname.toLowerCase();
  const root = require('net').isIP(host) ? host : registrable(host);
  const port = u0.port ? ':' + u0.port : '';

  const isIpHost = require('net').isIP(host) > 0;
  let dnsWorks = true;
  try { await dns.lookup('www.google.com'); } catch { dnsWorks = false; }
  const findings = [];
  const tech = new Set();
  const steps = STEPS.map(s => ({ ...s, status: 'pending' }));
  let cur = null, curStart = 0;
  const emit = () => { try { onEvent({ steps, findings }); } catch {} };
  const add = (id, extra = {}) => { findings.push(mkFinding(id, extra)); emit(); };
  const closeStep = () => {
    if (!cur) return;
    const mine = findings.slice(curStart).filter(ACTION);
    Object.assign(cur, { status: 'done', endedAt: Date.now(), found: mine.length, worst: mine.map(f => f.sev).sort((a, b) => SEV_ORDER.indexOf(a) - SEV_ORDER.indexOf(b))[0] || null });
    cur = null;
  };
  const step = (id) => {
    closeStep();
    cur = steps.find(s => s.id === id); cur.status = 'running'; cur.startedAt = Date.now(); curStart = findings.length;
    emit();
  };
  const skip = (id, why) => { closeStep(); Object.assign(steps.find(s => s.id === id), { status: 'skipped', note: why }); emit(); };

  // ---------- 1. Conexión ----------
  step('conexion');
  let main = null, scheme = 'https', certBad = false;
  const httpsUrl = `https://${host}${port}${u0.pathname}${u0.search}`;
  const httpUrl = `http://${host}${port}${u0.pathname}${u0.search}`;
  const errs = [];
  const attempt = async (url, opts = {}) => {
    for (const ua of [undefined, BROWSER_UA]) {
      try { return await safeFetch(url, { timeout: 20000, ...opts, ...(ua ? { headers: { 'User-Agent': ua } } : {}) }); }
      catch (e) { errs.push(e); }
    }
    return null;
  };
  main = await attempt(httpsUrl);
  if (!main) {
    const t = await tlsInfo(host, u0.port || 443);
    if (!t.error) { certBad = true; main = await attempt(httpsUrl, { insecure: true }); }
    if (!main) { main = await attempt(httpUrl); if (main) scheme = 'http'; }
  }
  if (!main) throw new Error(explainConnError(errs, host));
  if (main.url.startsWith('http://')) scheme = 'http';
  const finalUrl = main.url;
  const finalHost = hostOf(finalUrl);
  const base = `${scheme}://${finalHost}${port}`;
  const insecure = certBad;
  const html = text(main, 1_500_000);
  const $ = cheerio.load(html);
  const H = main.headers;
  const platform = detectPlatform(H, html);
  const psPromise = isIpHost ? Promise.resolve({ error: 'No aplica para direcciones IP' }) : pageSpeed(finalUrl);
  if (platform.label) tech.add(`Plataforma: ${platform.all.map(p => require('./platforms').LABELS[p]).join(' + ')}`);

  // ---------- 2. HTTPS / TLS ----------
  step('https');
  if (scheme === 'http') {
    const t = await tlsInfo(host, 443);
    if (t.error) add('no_https', { evidence: `Sin respuesta HTTPS en el puerto 443 (${t.error})` });
    else if (t.authError) add('cert_invalid', { evidence: `Error: ${t.authError}` });
    else add('http_no_redirect', { evidence: 'HTTPS existe, pero la página termina cargando en http://' });
  } else {
    try {
      const r = await safeFetch(`http://${host}/`, { follow: false, timeout: 8000, maxBytes: 2000 });
      if (r.status >= 200 && r.status < 300) add('http_no_redirect', { evidence: `http://${host}/ responde ${r.status} sin redirigir` });
      else if (r.status >= 300 && r.status < 400 && r.location && !/^https:/i.test(abs(r.location, `http://${host}/`) || ''))
        add('http_no_redirect', { evidence: `Redirige a ${r.location}` });
    } catch {}
    const t = await tlsInfo(finalHost, u0.port || 443);
    if (!t.error) {
      const days = t.validTo ? Math.floor((new Date(t.validTo) - Date.now()) / 86400000) : null;
      const certEv = [`Emisor: ${t.issuer || '?'}`, `Vence: ${t.validTo} (${days} días)`, `Protocolo: ${t.protocol}`];
      if (days !== null && days < 0) add('cert_expired', { evidence: certEv });
      else if (t.authError) add('cert_invalid', { evidence: [`Error: ${t.authError}`, ...certEv] });
      else if (days !== null && days < 14) add('cert_expiring', { sev: 'alta', evidence: certEv });
      else if (days !== null && days < 30) add('cert_expiring', { evidence: certEv });
      else add('https_ok', { evidence: certEv });
      const old = await tlsInfo(finalHost, u0.port || 443, { minVersion: 'TLSv1', maxVersion: 'TLSv1.1', ciphers: 'DEFAULT@SECLEVEL=0' });
      if (!old.error && old.protocol && /TLSv1(\.1)?$/.test(old.protocol)) add('tls_old', { evidence: `Acepta ${old.protocol}` });
    }
  }

  // ---------- 3. Cabeceras ----------
  step('cabeceras');
  const hv = (n) => H.get(n);
  const csp = hv('content-security-policy') || '';
  let headerFails = 0;
  if (scheme === 'https' && !hv('strict-transport-security')) { add('no_hsts'); headerFails++; }
  if (!csp) { add('no_csp'); headerFails++; }
  if (!hv('x-frame-options') && !/frame-ancestors/i.test(csp)) { add('no_xfo'); headerFails++; }
  if (!/nosniff/i.test(hv('x-content-type-options') || '')) { add('no_xcto'); headerFails++; }
  if (!hv('referrer-policy')) add('no_referrer');
  if (!hv('permissions-policy')) add('no_permissions');
  if (headerFails === 0) add('headers_ok');
  const server = hv('server'), powered = hv('x-powered-by');
  if (server) tech.add(`Servidor: ${server}`);
  if (powered) tech.add(`X-Powered-By: ${powered}`);
  if (hv('cf-ray')) tech.add('CDN/Proxy: Cloudflare');
  const disclosure = [];
  if (server && /\d/.test(server)) disclosure.push(`Server: ${server}`);
  if (powered) disclosure.push(`X-Powered-By: ${powered}`);
  ['x-aspnet-version', 'x-generator'].forEach(k => hv(k) && disclosure.push(`${k}: ${hv(k)}`));
  if (disclosure.length) add('server_disclosure', { evidence: disclosure });
  const php = (powered || '').match(/PHP\/(\d+\.\d+)(\.\d+)?/i);
  if (php && cmpVer(php[1], '8.2') < 0) add('php_eol', { evidence: `PHP ${php[1]}${php[2] || ''} (sin soporte de seguridad)` });
  if (hv('access-control-allow-origin') === '*' && /true/i.test(hv('access-control-allow-credentials') || '')) add('cors_wildcard_creds');

  // ---------- 4. Cookies ----------
  const cookies = typeof H.getSetCookie === 'function' ? H.getSetCookie() : [];
  const noSecure = [], noHttp = [], noSame = [];
  for (const c of cookies) {
    const name = c.split('=')[0].trim();
    if (scheme === 'https' && !/;\s*secure/i.test(c)) noSecure.push(name);
    if (/sess|sid|token|auth|login|wordpress_|laravel|jsession|asp\.net/i.test(name) && !/;\s*httponly/i.test(c)) noHttp.push(name);
    if (!/;\s*samesite/i.test(c)) noSame.push(name);
  }
  if (noSecure.length) add('cookie_no_secure', { evidence: noSecure });
  if (noHttp.length) add('cookie_no_httponly', { evidence: noHttp });
  if (noSame.length) add('cookie_no_samesite', { evidence: noSame });

  // ---------- 5. Recorrido del sitio ----------
  step('rastreo');
  const pages = await crawl(finalUrl, html, root, { max: Number(process.env.CRAWL_MAX_PAGES || 40), insecure, onPage: (n) => { const st = steps.find(x => x.id === 'rastreo'); st.note = `${n} páginas`; emit(); } });
  const pageList = (fn) => pages.flatMap(p => fn(p) ? [p.url] : []);
  const evPages = (arr, n = 25) => [...new Set(arr)].slice(0, n);
  add('crawl_info', { evidence: [`${pages.length} páginas revisadas`, ...pages.slice(0, 24).map(p => p.url)] });

  // ---------- 6. Malware y contenido (todas las páginas) ----------
  step('malware');
  let malwareHits = 0;
  const miners = pages.filter(p => p.miner);
  if (miners.length) { add('cryptominer', { evidence: miners.map(p => `${p.url}: ${p.miner}`) }); malwareHits++; }
  const hiddenIf = pages.flatMap(p => p.hiddenIframes.map(x => `${p.url} → ${x}`));
  if (hiddenIf.length) { add('hidden_iframe', { evidence: evPages(hiddenIf) }); malwareHits++; }
  const obf = pages.flatMap(p => p.obf.map(x => `${p.url}: ${x}`));
  if (obf.length) { add('obfuscated_js', { evidence: evPages(obf) }); malwareHits++; }
  const hiddenSpam = pages.flatMap(p => p.hiddenSpam.map(x => `${p.url}: ${x}`));
  const visibleSpam = pages.flatMap(p => p.visibleSpam.map(x => `${p.url}: ${x}`));
  if (hiddenSpam.length) { add('seo_spam', { evidence: evPages(hiddenSpam) }); malwareHits++; }
  else if (visibleSpam.length >= 3) { add('seo_spam', { sev: 'media', evidence: evPages(visibleSpam) }); malwareHits++; }
  const redirects = pages.flatMap(p => p.redirects.map(x => `${p.url}: ${x}`));
  if (redirects.length) { add('external_redirect', { evidence: evPages(redirects) }); malwareHits++; }
  const phpPages = pageList(p => p.phpLeak);
  if (phpPages.length) add('php_leak', { evidence: phpPages });

  const scriptSrcs = [...new Map(pages.flatMap(p => p.scripts).map(s => [s.src, s])).values()];
  const extHosts = [...new Set(scriptSrcs.map(s => hostOf(s.src)).filter(h => h && !sameSite(h, root)))].slice(0, 40);
  const dead = [];
  if (dnsWorks) await pool(extHosts, 8, async (h) => { try { await dns.lookup(h); } catch (e) { if (e.code === 'ENOTFOUND') dead.push(h); } });
  if (dead.length) { add('dead_script_domain', { evidence: dead }); malwareHits++; }
  const cdnRe = /cdnjs|jsdelivr|unpkg|code\.jquery\.com|stackpath|maxcdn|bootstrapcdn|cdn\.rawgit|ajax\.googleapis/i;
  const noSri = scriptSrcs.filter(s => cdnRe.test(s.src) && !s.integrity).map(s => s.src.slice(0, 150));
  if (noSri.length) add('no_sri', { evidence: noSri });
  if (malwareHits === 0) add('malware_ok', { evidence: `Revisadas ${pages.length} páginas: iframes, scripts, enlaces y redirecciones` });

  const mixed = pages.flatMap(p => p.mixed.map(x => `${p.url}: ${x}`));
  if (mixed.length) add('mixed_content', { evidence: evPages(mixed) });
  const pwForms = pages.flatMap(p => p.pwForms);
  if (pwForms.length) add('login_http', { evidence: evPages(pwForms) });

  // Formularios
  const forms = pages.flatMap(p => p.forms).filter(f => !f.search);
  const formsHttp = forms.filter(f => f.personal && (f.insecure || f.page.startsWith('http:'))).map(f => `${f.page} → ${f.action}`);
  if (formsHttp.length) add('form_http', { evidence: evPages(formsHttp) });
  const formsExt = forms.filter(f => f.external && !/google\.com|mailchimp|list-manage|hubspot|hsforms|paypal|mercadopago|webpay|transbank|flow\.cl|khipu|stripe|typeform|jotform|formspree|netlify|getform|brevo|sendinblue|activehosted|zoho/i.test(f.external)).map(f => `${f.page} → envía a ${f.external}`);
  if (formsExt.length) add('form_external', { evidence: evPages(formsExt) });
  const formsNoCap = forms.filter(f => f.personal && !f.hasPw && !f.captcha && f.method === 'post').map(f => f.page);
  if (formsNoCap.length) add('form_no_captcha', { evidence: evPages(formsNoCap) });
  const payPages = pageList(p => p.isPay);
  if (payPages.length) tech.add(`Páginas de pago/carrito: ${payPages.length}`);

  // librerías JS (para el resumen; las fallas exactas se consultan en OSV más adelante)
  const libsFound = detectLibs(scriptSrcs.map(s => s.src));
  libsFound.forEach(l => tech.add(`${l.name} ${l.version}`));
  const libs = [];
  for (const { name, version } of libsFound) {
    if (name === 'jquery' && cmpVer(version, '3.5.0') < 0) libs.push(`jQuery ${version} (vulnerable a XSS, CVE-2020-11022/11023)`);
    if (name === 'bootstrap' && ((version.startsWith('3.') && cmpVer(version, '3.4.1') < 0) || (version.startsWith('4.') && cmpVer(version, '4.3.1') < 0))) libs.push(`Bootstrap ${version} (XSS, CVE-2019-8331)`);
    if (name === 'angular') libs.push(`AngularJS ${version} (sin soporte desde 2022)`);
  }
  if (libs.length) add('js_outdated', { evidence: libs });

  // ---------- 7. Claves y código expuesto ----------
  step('codigo');
  const secr = await scanSecrets(pages, root, { insecure });
  for (const h of secr.secrets) add('exposed_secret', { sev: h.sev, title: `${h.name} visible en el código público`, evidence: [h.why, ...h.ev] });
  if (secr.supabase.length) add('supabase_service_key', { evidence: secr.supabase });
  if (secr.google.length) add('google_api_key', { evidence: secr.google });
  if (secr.firebase) add('firebase_config', { evidence: `Proyecto: ${secr.firebase.project}` });
  if (secr.exposedMaps.length) add('source_maps', { evidence: secr.exposedMaps });
  if (!secr.secrets.length && !secr.supabase.length && !secr.exposedMaps.length) add('secrets_ok', { evidence: `${secr.filesScanned} archivos y bloques de código revisados` });

  // ---------- 6. Archivos expuestos ----------
  step('archivos');
  const probe = (path, n = 4096) => safeFetch(base + path, { headers: { Range: `bytes=0-${n - 1}` }, maxBytes: n * 2, timeout: 9000, follow: false, insecure }).catch(() => null);
  const ok = (r) => r && (r.status === 200 || r.status === 206);
  const notHtml = (r) => ok(r) && !isHtml(r);
  const fileChecks = [
    ['/.env', 'exposed_env', r => notHtml(r) && /^[A-Z][A-Z0-9_]{2,}\s*=.*/m.test(text(r))],
    ['/.git/HEAD', 'exposed_git', r => notHtml(r) && /^ref:\s*refs\//.test(text(r))],
    ['/.git/config', 'exposed_git', r => notHtml(r) && /\[core\]/.test(text(r))],
    ['/wp-config.php.bak', 'exposed_wpconfig', r => ok(r) && /DB_PASSWORD/.test(text(r))],
    ['/wp-config.php~', 'exposed_wpconfig', r => ok(r) && /DB_PASSWORD/.test(text(r))],
    ['/wp-config.old', 'exposed_wpconfig', r => ok(r) && /DB_PASSWORD/.test(text(r))],
    ['/wp-config.txt', 'exposed_wpconfig', r => ok(r) && /DB_PASSWORD/.test(text(r))],
    ['/wp-config.php.save', 'exposed_wpconfig', r => ok(r) && /DB_PASSWORD/.test(text(r))],
    ['/.htpasswd', 'exposed_htpasswd', r => notHtml(r) && /^[^:\s]+:\$?[\w./$]{10,}/m.test(text(r))],
    ['/.vscode/sftp.json', 'exposed_sftp', r => notHtml(r) && /"host"|"password"/i.test(text(r))],
    ['/sftp-config.json', 'exposed_sftp', r => notHtml(r) && /"host"|"password"/i.test(text(r))],
    ['/backup.zip', 'exposed_backup', r => notHtml(r) && r.body.slice(0, 2).toString() === 'PK'],
    ['/backup.tar.gz', 'exposed_backup', r => notHtml(r) && r.body[0] === 0x1f && r.body[1] === 0x8b],
    ['/site.zip', 'exposed_backup', r => notHtml(r) && r.body.slice(0, 2).toString() === 'PK'],
    ['/www.zip', 'exposed_backup', r => notHtml(r) && r.body.slice(0, 2).toString() === 'PK'],
    [`/${root.split('.')[0]}.zip`, 'exposed_backup', r => notHtml(r) && r.body.slice(0, 2).toString() === 'PK'],
    ['/backup.sql', 'exposed_backup', r => notHtml(r) && /CREATE TABLE|INSERT INTO|MySQL dump|-- Dump/i.test(text(r))],
    ['/db.sql', 'exposed_backup', r => notHtml(r) && /CREATE TABLE|INSERT INTO|MySQL dump|-- Dump/i.test(text(r))],
    ['/dump.sql', 'exposed_backup', r => notHtml(r) && /CREATE TABLE|INSERT INTO|MySQL dump|-- Dump/i.test(text(r))],
    ['/database.sql', 'exposed_backup', r => notHtml(r) && /CREATE TABLE|INSERT INTO|MySQL dump|-- Dump/i.test(text(r))],
    ['/phpinfo.php', 'exposed_phpinfo', r => ok(r) && /phpinfo\(\)|PHP Version/i.test(text(r, 8000))],
    ['/info.php', 'exposed_phpinfo', r => ok(r) && /phpinfo\(\)|PHP Version/i.test(text(r, 8000))],
    ['/wp-content/debug.log', 'exposed_log', r => notHtml(r) && /PHP (Warning|Notice|Fatal|Deprecated)/i.test(text(r))],
    ['/error_log', 'exposed_log', r => notHtml(r) && /PHP (Warning|Notice|Fatal|Deprecated)|\[error\]/i.test(text(r))],
    ['/error.log', 'exposed_log', r => notHtml(r) && /PHP (Warning|Notice|Fatal|Deprecated)|\[error\]/i.test(text(r))],
    ['/server-status', 'exposed_server_status', r => ok(r) && /Apache Server Status/i.test(text(r))],
    ['/.DS_Store', 'exposed_dsstore', r => notHtml(r) && r.body.length > 8 && r.body.slice(4, 8).toString() === 'Bud1'],
  ];
  const fileResults = await pool(fileChecks, 6, async ([p, id, v]) => { const r = await probe(p, p.endsWith('.sql') || p.includes('phpinfo') || p.includes('info.php') ? 8192 : 4096); return v(r) ? { p, id } : null; });
  const byId = {};
  for (const r of fileResults) if (r && r.p) (byId[r.id] = byId[r.id] || []).push(base + r.p + '  (accesible públicamente; el contenido no se descarga ni se muestra)');
  for (const [id, ev] of Object.entries(byId)) add(id, { evidence: ev });

  const dirs = ['/wp-content/uploads/', '/wp-content/plugins/', '/uploads/', '/images/', '/backup/', '/files/', '/assets/'];
  const listing = (await pool(dirs, 4, async (d) => { const r = await probe(d, 4096); return ok(r) && /<title>\s*Index of \/|Directory listing for/i.test(text(r)) ? base + d : null; })).filter(x => typeof x === 'string');
  if (listing.length) add('dir_listing', { evidence: listing });
  if (!Object.keys(byId).length && !listing.length) add('files_ok', { evidence: `${fileChecks.length + dirs.length} rutas revisadas` });

  // ---------- 7. CMS y accesos ----------
  step('accesos');
  const gen = $('meta[name=generator]').map((_, el) => $(el).attr('content')).get();
  gen.forEach(g => tech.add(`Generador: ${g}`));
  const wpComp = { core: null, plugins: [], theme: null };
  const isWP = gen.some(g => /wordpress/i.test(g)) || /\/wp-content\/|\/wp-includes\//.test(html);
  let accessFails = 0;

  const dbPanels = (await pool(['/phpmyadmin/', '/phpMyAdmin/', '/pma/', '/adminer.php', '/adminer/'], 3, async (p) => {
    const r = await safeFetch(base + p, { timeout: 8000, maxBytes: 30000, insecure }).catch(() => null);
    return ok(r) && (/phpMyAdmin/.test(text(r)) && /pma_username|input_username|pma_password/i.test(text(r)) || /<title>[^<]*Adminer/i.test(text(r))) ? base + p : null;
  })).filter(x => typeof x === 'string');
  if (dbPanels.length) { add('admin_panel_db', { evidence: dbPanels }); accessFails++; }

  if (isWP) {
    tech.add('CMS: WordPress');
    let wpVer = (gen.find(g => /wordpress/i.test(g)) || '').match(/(\d+\.\d+(\.\d+)?)/)?.[1];
    if (!wpVer) wpVer = html.match(/wp-includes\/[^"']+\?ver=(\d+\.\d+(\.\d+)?)/)?.[1];
    const wpEv = [];
    if (wpVer) wpEv.push(`Versión visible: ${wpVer}`);
    const readme = await probe('/readme.html', 4096);
    if (ok(readme) && /WordPress/i.test(text(readme))) wpEv.push(`${base}/readme.html accesible`);
    if (wpEv.length) add('wp_version_exposed', { evidence: wpEv });

    const [coreApi, login, xmlrpc, users, author] = await Promise.all([
      safeFetch('https://api.wordpress.org/core/version-check/1.7/', { timeout: 10000 }).then(r => JSON.parse(text(r, 200000))).catch(() => null),
      safeFetch(base + '/wp-login.php', { timeout: 10000, maxBytes: 200000, insecure }).catch(() => null),
      safeFetch(base + '/xmlrpc.php', { timeout: 8000, maxBytes: 4000, insecure }).catch(() => null),
      safeFetch(base + '/wp-json/wp/v2/users', { timeout: 10000, maxBytes: 200000, insecure }).catch(() => null),
      safeFetch(base + '/?author=1', { follow: false, timeout: 8000, maxBytes: 2000, insecure }).catch(() => null),
    ]);
    const latest = coreApi?.offers?.[0]?.current;
    if (wpVer && latest && cmpVer(wpVer, latest) < 0) {
      const sameBranch = wpVer.split('.').slice(0, 2).join('.') === latest.split('.').slice(0, 2).join('.');
      add('wp_outdated', { sev: sameBranch ? 'media' : 'alta', evidence: `Instalada: ${wpVer} · Última: ${latest}` });
    }
    if (ok(login) && /user_login/.test(text(login, 200000))) {
      add('admin_exposed', { evidence: base + '/wp-login.php' });
      if (!/recaptcha|hcaptcha|turnstile|captcha|wfls|wordfence|loginizer|limit-login|two-factor|2fa/i.test(text(login, 200000))) { add('login_no_captcha', { evidence: base + '/wp-login.php' }); accessFails++; }
    }
    if (xmlrpc && /XML-RPC server accepts POST requests only/i.test(text(xmlrpc))) { add('xmlrpc', { evidence: base + '/xmlrpc.php' }); accessFails++; }
    const ue = [];
    try { const arr = JSON.parse(text(users, 200000)); if (Array.isArray(arr) && arr.length && arr[0].slug) ue.push(`${base}/wp-json/wp/v2/users muestra ${arr.length} usuario(s)`); } catch {}
    if (author && author.status >= 300 && author.status < 400 && /\/author\//i.test(author.location || '')) ue.push(`${base}/?author=1 redirige a la página del autor (revela el usuario)`);
    if (ue.length) { add('user_enum', { evidence: ue }); accessFails++; }

    // plugins
    step('wordpress');
    const allHtmlRefs = html + ' ' + scriptSrcs.map(x => x.src).join(' ');
    const pluginSlugs = [...new Set([...allHtmlRefs.matchAll(/\/wp-content\/plugins\/([a-z0-9_-]+)\//gi)].map(m => m[1].toLowerCase()))].slice(0, 20);
    const outdated = [], abandoned = [];
    wpComp.core = wpVer;
    await pool(pluginSlugs, 5, async (slug) => {
      tech.add(`Plugin: ${slug}`);
      const [rd, api] = await Promise.all([
        probe(`/wp-content/plugins/${slug}/readme.txt`, 8192),
        safeFetch(`https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&request[slug]=${encodeURIComponent(slug)}&request[fields][sections]=0`, { timeout: 10000, maxBytes: 300000 }).then(r => JSON.parse(text(r, 300000))).catch(() => null),
      ]);
      let ver = ok(rd) && !isHtml(rd) ? text(rd).match(/Stable tag:\s*([\d.]+)/i)?.[1] : null;
      if (!ver) {
        const vs = [...html.matchAll(new RegExp(`/wp-content/plugins/${slug}/[^"'\\s]*\\?ver=([\\d.]+)`, 'gi'))].map(m => m[1]).filter(v => v !== wpVer);
        ver = vs[0] || null;
      }
      wpComp.plugins.push({ slug, version: ver });
      if (api?.error === 'closed' || (api?.error && /closed/i.test(JSON.stringify(api)))) abandoned.push(`${slug} — cerrado en wordpress.org`);
      else if (api?.version) {
        if (ver && cmpVer(ver, api.version) < 0) outdated.push(`${slug}: instalado ${ver} → disponible ${api.version}  · revisar fallas: https://wpscan.com/plugin/${slug}`);
        const last = api.last_updated && new Date(String(api.last_updated).slice(0, 10));
        if (last && !isNaN(last) && Date.now() - last > 2 * 365 * 86400000) abandoned.push(`${slug} — sin actualizaciones desde ${api.last_updated.slice(0, 10)}`);
      }
    });
    if (outdated.length) add('plugin_outdated', { evidence: outdated });
    if (abandoned.length) add('plugin_abandoned', { evidence: abandoned });

    const theme = html.match(/\/wp-content\/themes\/([a-z0-9_-]+)\//i)?.[1];
    if (theme) {
      tech.add(`Tema: ${theme}`);
      const [css, api] = await Promise.all([
        probe(`/wp-content/themes/${theme}/style.css`, 4096),
        safeFetch(`https://api.wordpress.org/themes/info/1.2/?action=theme_information&request[slug]=${encodeURIComponent(theme)}`, { timeout: 10000 }).then(r => JSON.parse(text(r, 200000))).catch(() => null),
      ]);
      const tv = ok(css) ? text(css).match(/Version:\s*([\d.]+)/i)?.[1] : null;
      wpComp.theme = { slug: theme, version: tv };
      if (tv && api?.version && cmpVer(tv, api.version) < 0) add('theme_outdated', { evidence: `${theme}: instalado ${tv} → disponible ${api.version}` });
    }
  } else {
    // otros CMS / logins genéricos
    const others = await pool([['/administrator/', /Joomla|mod-login/i], ['/user/login', /Drupal|user-login-form/i], ['/admin/login', /type=["']?password/i], ['/login', /type=["']?password/i]], 3, async ([p, re]) => {
      const r = await safeFetch(base + p, { timeout: 8000, maxBytes: 100000, insecure }).catch(() => null);
      return ok(r) && re.test(text(r, 100000)) ? { p, body: text(r, 100000) } : null;
    });
    for (const o of others.filter(x => x && x.p)) {
      add('admin_exposed', { evidence: base + o.p });
      if (!/recaptcha|hcaptcha|turnstile|captcha/i.test(o.body)) { add('login_no_captcha', { sev: 'baja', evidence: base + o.p }); }
    }
  }
  if (!isWP) skip('wordpress', 'No usa WordPress');
  if (accessFails === 0 && !dbPanels.length) add('access_ok');

  // ---------- Fallas conocidas por versión ----------
  step('vulns');
  const vulnItems = [];
  if (isWP) {
    const wr = await checkWordPress(wpComp);
    if (!wr.checked) add('wpscan_unchecked');
    vulnItems.push(...wr.items);
  }
  vulnItems.push(...await checkLibs(libsFound));
  if (vulnItems.length) {
    const order = { critica: 0, alta: 1, media: 2, baja: 3 };
    vulnItems.sort((a, b) => order[a.sev] - order[b.sev]);
    const crit = vulnItems.filter(v => v.sev === 'critica').length, high = vulnItems.filter(v => v.sev === 'alta').length;
    add('known_vulns', { sev: worst(vulnItems), title: `${vulnItems.length} vulnerabilidad${vulnItems.length > 1 ? 'es' : ''} pública${vulnItems.length > 1 ? 's' : ''} conocida${vulnItems.length > 1 ? 's' : ''}${crit ? ` (${crit} crítica${crit > 1 ? 's' : ''})` : high ? ` (${high} alta${high > 1 ? 's' : ''})` : ''}`, evidence: vulnItems.map(v => `[${v.sev.toUpperCase()}] ${v.line}`) });
  }

  // ---------- 8. Correo y DNS ----------
  step('correo');
  let dnsProv = null;
  if (!isIpHost && dnsWorks) dnsProv = await checkEmail(root, add, findings);
  else skip('correo', 'No se pudo consultar el DNS');

  // ---------- Vencimiento del dominio ----------
  step('dominio');
  if (isIpHost) skip('dominio', 'No aplica para direcciones IP');
  else {
    const dx = await checkDomainExpiry(root).catch(() => null);
    if (!dx) skip('dominio', 'El registro no entregó la fecha');
    else {
      const ev = [`Vence: ${dx.expires} (${dx.days} días)`, dx.registrar && `Registrador: ${dx.registrar}`, `Fuente: ${dx.source}`];
      if (dx.days < 0) add('domain_expired', { evidence: ev });
      else if (dx.days < 30) add('domain_expiring', { sev: 'alta', evidence: ev });
      else if (dx.days < 60) add('domain_expiring', { evidence: ev });
      else add('domain_ok', { evidence: ev });
    }
  }

  // ---------- Listas de spam ----------
  step('spam');
  let webIp = null;
  try { webIp = isIpHost ? host : (await dns.lookup(finalHost)).address; } catch {}
  if (isIpHost || !dnsWorks) skip('spam', 'No se pudo consultar el DNS');
  else {
    const sp = await checkSpamLists(root, webIp);
    if (sp.listed.length) add('spam_listed', { evidence: sp.listed });
    else if (!sp.errors.length) add('spam_ok', { evidence: `Dominio y ${sp.checkedIps} IP(s) revisadas` });
    if (sp.errors.length) add('spam_unchecked', { evidence: `Sin respuesta de: ${sp.errors.join(', ')}` });
  }

  // ---------- Puertos (Shodan InternetDB) ----------
  step('puertos');
  const pr = await checkPorts(finalHost, platform);
  if (pr.skipped) skip('puertos', pr.skipped);
  else {
    const risky = pr.ports.filter(p => PORTS[p]);
    if (risky.length) {
      const order = { critica: 0, alta: 1, media: 2 };
      const sev = risky.map(p => PORTS[p][1]).sort((a, b) => order[a] - order[b])[0];
      add('open_ports_risky', { sev, evidence: [`IP ${pr.ip} (puede ser compartida por el hosting)`, ...risky.map(p => `Puerto ${p} — ${PORTS[p][0]}: ${PORTS[p][2]}`)] });
    }
    if (pr.vulns.length) add('shodan_cves', { evidence: [`IP ${pr.ip}: ${pr.vulns.length} CVE posibles`, ...pr.vulns.slice(0, 15)] });
    if (pr.ports.length) add('ports_info', { evidence: [`IP ${pr.ip}`, ...pr.ports.map(p => `${p} — ${PORTS[p]?.[0] || INFO_PORTS[p] || 'otro servicio'}`)] });
    if (!risky.length && !pr.vulns.length) add('ports_ok', { evidence: pr.ports.length ? `Puertos abiertos: ${pr.ports.join(', ')}` : `Shodan no tiene registros de la IP ${pr.ip}` });
  }

  // ---------- 9. Subdominios ----------
  step('subdominios');
  if (isIpHost || !dnsWorks) skip('subdominios', 'No se pudo consultar el DNS');
  else try {
    const r = await safeFetch(`https://crt.sh/?q=%25.${encodeURIComponent(root)}&output=json`, { timeout: 25000, maxBytes: 8_000_000 });
    const list = JSON.parse(text(r, 8_000_000));
    const subs = [...new Set(list.flatMap(x => String(x.name_value).split('\n')).map(s => s.trim().toLowerCase().replace(/^\*\./, '')).filter(s => s.endsWith('.' + root) && s !== host))].slice(0, 60);
    if (subs.length) {
      const fp = [
        [/github\.io$/, /There isn't a GitHub Pages site here/i, 'GitHub Pages'],
        [/herokuapp\.com$|herokudns\.com$/, /No such app|herokucdn\.com\/error-pages\/no-such-app/i, 'Heroku'],
        [/s3[.-].*amazonaws\.com$|s3\.amazonaws\.com$/, /NoSuchBucket/i, 'Amazon S3'],
        [/myshopify\.com$/, /Sorry, this shop is currently unavailable/i, 'Shopify'],
        [/wordpress\.com$/, /Do you want to register/i, 'WordPress.com'],
        [/surge\.sh$/, /project not found/i, 'Surge'],
        [/bitbucket\.io$/, /Repository not found/i, 'Bitbucket'],
        [/ghost\.io$/, /The thing you were looking for is no longer here/i, 'Ghost'],
        [/fastly\.net$/, /Fastly error: unknown domain/i, 'Fastly'],
        [/pantheonsite\.io$/, /404 error unknown site/i, 'Pantheon'],
        [/zendesk\.com$/, /Help Center Closed/i, 'Zendesk'],
        [/readme\.io$/, /Project doesnt exist/i, 'Readme'],
        [/azurewebsites\.net$|cloudapp\.net$|trafficmanager\.net$|blob\.core\.windows\.net$/, null, 'Azure'],
      ];
      const take = [], dangling = [], staging = [], live = [];
      await pool(subs, 8, async (s) => {
        let cname = null;
        try { cname = (await dns.resolveCname(s))[0]?.toLowerCase(); } catch {}
        let resolves = true;
        try { await dns.lookup(s); } catch { resolves = false; }
        if (cname) {
          let cnameResolves = true;
          try { await dns.lookup(cname); } catch { cnameResolves = false; }
          const f = fp.find(([re]) => re.test(cname));
          if (!cnameResolves) { (f ? take : dangling).push(`${s} → ${cname}${f ? ` (${f[2]}, destino no existe)` : ' (no existe)'}`); return; }
          if (f && f[1]) {
            const pr = await safeFetch(`http://${s}/`, { timeout: 8000, maxBytes: 50000 }).catch(() => null);
            if (pr && f[1].test(text(pr, 50000))) { take.push(`${s} → ${cname} (${f[2]}: recurso no reclamado)`); return; }
          }
        }
        if (resolves) {
          live.push(s);
          if (/^(dev|staging|stage|test|testing|qa|uat|old|beta|demo|preprod|backup|temp|tmp|new|antiguo|prueba|pruebas)[\d-]*\./.test(s)) staging.push(s);
        }
      });
      if (take.length) add('subdomain_takeover', { evidence: take });
      if (dangling.length) add('dangling_cname', { evidence: dangling });
      if (staging.length) add('staging_exposed', { evidence: staging });
      add('subdomains_info', { evidence: [`${subs.length} subdominios en registros públicos, ${live.length} activos`, ...live.sort().slice(0, 24)] });
    }
  } catch { /* crt.sh caído o lento: se omite */ }

  // ---------- 10. Listas negras ----------
  step('listas');
  let blChecked = false, blListed = false;
  if (process.env.GSB_API_KEY) {
    try {
      const r = await fetch(`https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${process.env.GSB_API_KEY}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, signal: AbortSignal.timeout(10000),
        body: JSON.stringify({ client: { clientId: 'centinela', clientVersion: '1.0' }, threatInfo: { threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'], platformTypes: ['ANY_PLATFORM'], threatEntryTypes: ['URL'], threatEntries: [{ url: finalUrl }, { url: `${base}/` }] } }),
      });
      const j = await r.json();
      if (r.ok) { blChecked = true; if (j.matches?.length) { blListed = true; add('gsb_listed', { evidence: [...new Set(j.matches.map(m => m.threatType))] }); } }
    } catch {}
  }
  if (process.env.VT_API_KEY) {
    try {
      const r = await fetch(`https://www.virustotal.com/api/v3/domains/${root}`, { headers: { 'x-apikey': process.env.VT_API_KEY }, signal: AbortSignal.timeout(12000) });
      if (r.ok) {
        blChecked = true;
        const s = (await r.json())?.data?.attributes?.last_analysis_stats || {};
        if ((s.malicious || 0) + (s.suspicious || 0) > 0) { blListed = true; add('vt_listed', { sev: s.malicious >= 3 ? 'alta' : 'media', evidence: `${s.malicious || 0} motores lo marcan como malicioso, ${s.suspicious || 0} como sospechoso` }); }
      }
    } catch {}
  }
  if (!blChecked) add('blacklist_unchecked');
  else if (!blListed) add('blacklist_ok', { evidence: [process.env.GSB_API_KEY && 'Google Safe Browsing', process.env.VT_API_KEY && 'VirusTotal'].filter(Boolean) });

  // ---------- Privacidad ----------
  step('privacidad');
  const trackers = [...new Set(pages.flatMap(p => p.trackers))];
  const hasPolicy = pages.some(p => p.privacyLink);
  const hasCmp = pages.some(p => p.cmp);
  const collects = forms.some(f => f.personal) || trackers.length > 0;
  if (collects && !hasPolicy) add('no_privacy_policy', { evidence: [forms.some(f => f.personal) && 'Hay formularios que piden datos personales', trackers.length && `Rastreadores: ${trackers.join(', ')}`].filter(Boolean) });
  if (trackers.length && !hasCmp) add('trackers_no_consent', { evidence: trackers });
  if (trackers.length) add('trackers_info', { evidence: trackers });
  if ((hasPolicy || !collects) && (hasCmp || !trackers.length)) add('privacy_ok', { evidence: [hasPolicy && 'Enlace a política de privacidad encontrado', hasCmp && 'Gestor de cookies detectado'].filter(Boolean) });

  // ---------- Velocidad y SEO ----------
  step('velocidad');
  const ps = await psPromise;
  const seoMain = pages[0]?.seo || null;
  let sitemap = false;
  try { const sm = await safeFetch(base + '/sitemap.xml', { timeout: 8000, maxBytes: 3000, insecure }); sitemap = sm.status === 200 && /<(urlset|sitemapindex)/i.test(text(sm)); } catch {}
  if (!sitemap) { try { const sm = await safeFetch(base + '/sitemap_index.xml', { timeout: 8000, maxBytes: 3000, insecure }); sitemap = sm.status === 200 && /<(urlset|sitemapindex)/i.test(text(sm)); } catch {} }
  const perf = { pagespeed: ps, seo: seoMain ? { ...seoMain, sitemap } : null };
  if (ps.error) { const st = steps.find(x => x.id === 'velocidad'); st.note = ps.error; }

  // ---------- 11. Extras ----------
  step('extras');
  const [sec, robots] = await Promise.all([probe('/.well-known/security.txt', 4096), probe('/robots.txt', 16384)]);
  if (!(ok(sec) && /Contact:/i.test(text(sec)))) add('no_securitytxt');
  if (ok(robots) && !isHtml(robots)) {
    const sens = text(robots).split('\n').filter(l => /^\s*disallow:.*(admin|backup|bak|private|privado|secret|config|db|sql|old|test|staging|panel|intranet)/i.test(l)).map(l => l.trim());
    if (sens.length) add('robots_sensitive', { evidence: sens });
  }
  if (tech.size) add('tech_detected', { evidence: [...tech] });

  // ---------- Resultado ----------
  closeStep();
  const bundle = applyPlatform(findings, platform, dnsProv);
  const sum = summarize(findings);
  emit();
  return { input: inputUrl, url: finalUrl, host: finalHost, root, scheme, ...sum, platform, dnsProvider: dnsProv, bundle, perf, pagesScanned: pages.length, findings, steps, durationMs: Date.now() - started, scannedAt: new Date().toISOString() };
}

module.exports = { scan, checkEmail, summarize, mkFinding, STEPS };

// Revisiones adicionales: puertos (Shodan InternetDB), listas de spam, vencimiento del dominio, correo completo, PageSpeed
const dns = require('dns').promises;
const net = require('net');
const { safeFetch } = require('./net');

// ---------- Dominio registrable (aprox. sin lista pública de sufijos) ----------
function registrable(host) {
  const parts = host.toLowerCase().split('.');
  if (parts.length <= 2) return host.toLowerCase();
  const sld = parts[parts.length - 2];
  const second = ['com', 'co', 'org', 'net', 'gob', 'gov', 'edu', 'ac', 'mil', 'nom'];
  return (second.includes(sld) && parts[parts.length - 1].length === 2 ? parts.slice(-3) : parts.slice(-2)).join('.');
}

// ---------- Puertos expuestos (Shodan InternetDB: datos ya recolectados, no escanea) ----------
const PORTS = {
  21: ['FTP', 'media', 'Transferencia de archivos, normalmente sin cifrar.'],
  23: ['Telnet', 'alta', 'Acceso remoto sin cifrar: obsoleto.'],
  445: ['SMB (archivos de Windows)', 'alta', 'Compartición de archivos de Windows expuesta a internet.'],
  1433: ['SQL Server', 'alta', 'Base de datos accesible desde internet.'],
  3306: ['MySQL / MariaDB', 'alta', 'Base de datos accesible desde internet.'],
  5432: ['PostgreSQL', 'alta', 'Base de datos accesible desde internet.'],
  27017: ['MongoDB', 'critica', 'Base de datos accesible desde internet; muchas veces sin contraseña.'],
  6379: ['Redis', 'critica', 'Base de datos en memoria; suele no tener contraseña.'],
  9200: ['Elasticsearch', 'critica', 'Motor de datos accesible; suele exponer información completa.'],
  11211: ['Memcached', 'alta', 'Caché accesible desde internet; se usa en ataques.'],
  3389: ['Escritorio remoto (RDP)', 'alta', 'Blanco frecuente de ransomware.'],
  5900: ['VNC (escritorio remoto)', 'alta', 'Control remoto del equipo accesible desde internet.'],
  2375: ['Docker API', 'critica', 'Control total del servidor.'],
  5984: ['CouchDB', 'alta', 'Base de datos accesible desde internet.'],
  8086: ['InfluxDB', 'alta', 'Base de datos accesible desde internet.'],
  10000: ['Webmin', 'media', 'Panel de administración del servidor.'],
};
const INFO_PORTS = { 80: 'Web (HTTP)', 443: 'Web (HTTPS)', 22: 'SSH', 25: 'SMTP (correo)', 110: 'POP3', 143: 'IMAP', 465: 'SMTP seguro', 587: 'SMTP envío', 993: 'IMAP seguro', 995: 'POP3 seguro', 2082: 'cPanel', 2083: 'cPanel (SSL)', 2086: 'WHM', 2087: 'WHM (SSL)', 2095: 'Webmail', 2096: 'Webmail (SSL)', 8080: 'Web alternativo', 8443: 'Web alternativo (SSL)', 53: 'DNS' };

async function checkPorts(host, platform) {
  let ip;
  try { ip = net.isIP(host) ? host : (await dns.lookup(host)).address; } catch { return { skipped: 'No se pudo resolver la IP' }; }
  const proxied = platform?.all?.some(p => ['cloudflare', 'vercel', 'netlify', 'wix', 'shopify', 'squarespace', 'webflow'].includes(p));
  if (proxied) return { ip, skipped: 'La IP es de la plataforma/CDN (el servidor real está oculto)' };
  try {
    const r = await fetch(`https://internetdb.shodan.io/${ip}`, { signal: AbortSignal.timeout(10000) });
    if (r.status === 404) return { ip, ports: [], vulns: [], hostnames: [] };
    if (!r.ok) return { ip, skipped: 'Shodan no respondió' };
    const j = await r.json();
    return { ip, ports: j.ports || [], vulns: j.vulns || [], hostnames: j.hostnames || [], cpes: j.cpes || [], tags: j.tags || [] };
  } catch { return { ip, skipped: 'Shodan no respondió' }; }
}

// ---------- Listas de spam (DNSBL) ----------
const rev = (ip) => ip.split('.').reverse().join('.');
async function dnsbl(q) {
  try { const a = await dns.resolve4(q); return a[0]; } catch (e) { return e.code === 'ENOTFOUND' || e.code === 'ENODATA' ? null : 'error'; }
}
async function checkSpamLists(root, webIp) {
  const key = process.env.SPAMHAUS_DQS_KEY;
  const zen = key ? `${key}.zen.dq.spamhaus.net` : 'zen.spamhaus.org';
  const dbl = key ? `${key}.dbl.dq.spamhaus.net` : 'dbl.spamhaus.org';
  const listed = [], errors = [];
  // Dominio
  for (const [zone, name] of [...(key ? [[dbl, 'Spamhaus DBL']] : []), ['multi.surbl.org', 'SURBL']]) {
    const a = await dnsbl(`${root}.${zone}`);
    if (a === 'error' || (a && a.startsWith('127.255.255'))) errors.push(name);
    else if (a && a.startsWith('127.')) listed.push(`Dominio ${root} listado en ${name} (${a})`);
  }
  // IPs del servidor de correo (MX) y de la web
  const ips = new Set(); const mxNames = [];
  try { for (const mx of (await dns.resolveMx(root)).sort((a, b) => a.priority - b.priority).slice(0, 2)) { mxNames.push(mx.exchange); try { (await dns.resolve4(mx.exchange)).slice(0, 2).forEach(i => ips.add(`${i}|${mx.exchange}`)); } catch {} } } catch {}
  if (webIp && net.isIPv4(webIp)) ips.add(`${webIp}|servidor web`);
  for (const entry of ips) {
    const [ip, who] = entry.split('|');
    const isMail = who !== 'servidor web';
    for (const [zone, name] of [...(key ? [[zen, 'Spamhaus ZEN']] : []), ['bl.spamcop.net', 'SpamCop'], ['psbl.surriel.com', 'PSBL']]) {
      const a = await dnsbl(`${rev(ip)}.${zone}`);
      if (a === 'error' || (a && a.startsWith('127.255.255'))) { if (!errors.includes(name)) errors.push(name); continue; }
      if (!a) continue;
      if (name === 'Spamhaus ZEN' && /^127\.0\.0\.1[01]$/.test(a) && !isMail) continue; // PBL en IP web: normal
      listed.push(`${ip} (${who}) listado en ${name} (${a})`);
    }
  }
  return { listed, errors, checkedIps: ips.size, mx: mxNames };
}

// ---------- Vencimiento del dominio ----------
function whois(server, query) {
  return new Promise((resolve) => {
    let data = ''; const s = net.connect({ host: server, port: 43, timeout: 10000 }, () => s.write(query + '\r\n'));
    s.on('data', d => { data += d; if (data.length > 100000) s.destroy(); });
    s.on('end', () => resolve(data)); s.on('close', () => resolve(data));
    s.on('error', () => resolve('')); s.on('timeout', () => { s.destroy(); resolve(data); });
  });
}
async function checkDomainExpiry(root) {
  let exp = null, registrar = null, source = null;
  if (root.endsWith('.cl')) {
    const w = await whois('whois.nic.cl', root);
    const m = w.match(/Fecha de expiraci[oó]n:\s*(\d{4}-\d{2}-\d{2})/i) || w.match(/Expir\w* date:\s*(\d{4}-\d{2}-\d{2})/i);
    if (m) { exp = m[1].trim(); source = 'NIC Chile'; }
    registrar = w.match(/Agente Registrador:\s*(.+)/i)?.[1]?.trim() || null;
  }
  if (!exp) {
    try {
      const r = await safeFetch(`https://rdap.org/domain/${root}`, { timeout: 12000, maxBytes: 300000, headers: { Accept: 'application/rdap+json' } });
      const j = JSON.parse(r.body.toString());
      exp = j.events?.find(e => e.eventAction === 'expiration')?.eventDate || null;
      registrar = registrar || j.entities?.find(e => e.roles?.includes('registrar'))?.vcardArray?.[1]?.find(v => v[0] === 'fn')?.[3] || null;
      if (exp) source = 'RDAP';
    } catch {}
  }
  if (!exp) return null;
  const d = new Date(/^\d{4}-\d{2}-\d{2}$/.test(exp) ? exp + 'T12:00:00Z' : exp);
  if (isNaN(d)) return null;
  return { expires: d.toISOString().slice(0, 10), days: Math.floor((d - Date.now()) / 86400000), registrar, source };
}

// ---------- PageSpeed (velocidad y SEO de Google) ----------
async function pageSpeed(url) {
  const key = process.env.PAGESPEED_API_KEY;
  const q = new URLSearchParams({ url, strategy: 'mobile', locale: 'es' });
  ['PERFORMANCE', 'SEO', 'ACCESSIBILITY', 'BEST_PRACTICES'].forEach(c => q.append('category', c));
  if (key) q.set('key', key);
  try {
    const r = await fetch(`https://www.googleapis.com/pagespeedonline/v5/runPagespeed?${q}`, { signal: AbortSignal.timeout(80000) });
    if (!r.ok) return { error: r.status === 429 ? 'Google limitó las consultas sin clave: configura PAGESPEED_API_KEY (gratis).' : `PageSpeed respondió ${r.status}` };
    const j = await r.json(); const L = j.lighthouseResult; const A = L?.audits || {};
    const sc = (c) => L?.categories?.[c]?.score != null ? Math.round(L.categories[c].score * 100) : null;
    const metric = (k) => A[k] ? { value: A[k].displayValue || '', score: A[k].score } : null;
    const opps = Object.values(A).filter(a => a.details?.type === 'opportunity' && a.score !== null && a.score < 0.9 && (a.details.overallSavingsMs || 0) > 100)
      .sort((a, b) => (b.details.overallSavingsMs || 0) - (a.details.overallSavingsMs || 0)).slice(0, 6)
      .map(a => ({ title: a.title, saving: a.displayValue || `${Math.round(a.details.overallSavingsMs)} ms` }));
    const seoFails = Object.values(A).filter(a => (L.categories?.seo?.auditRefs || []).some(r => r.id === a.id) && a.score === 0 && a.scoreDisplayMode === 'binary').map(a => a.title).slice(0, 8);
    return {
      scores: { performance: sc('performance'), seo: sc('seo'), accessibility: sc('accessibility'), bestPractices: sc('best-practices') },
      metrics: { lcp: metric('largest-contentful-paint'), fcp: metric('first-contentful-paint'), tbt: metric('total-blocking-time'), cls: metric('cumulative-layout-shift'), si: metric('speed-index') },
      field: j.loadingExperience?.overall_category || null, opportunities: opps, seoFails,
    };
  } catch (e) { return { error: e.name === 'TimeoutError' ? 'PageSpeed tardó demasiado' : 'No se pudo consultar PageSpeed' }; }
}

module.exports = { registrable, checkPorts, PORTS, INFO_PORTS, checkSpamLists, checkDomainExpiry, pageSpeed };

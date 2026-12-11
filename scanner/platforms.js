// Detección de plataforma y soluciones específicas por plataforma.

const HDR = {
  no_hsts: ['Strict-Transport-Security', 'max-age=31536000; includeSubDomains'],
  no_csp: ['Content-Security-Policy', "frame-ancestors 'self'; upgrade-insecure-requests"],
  no_xfo: ['X-Frame-Options', 'SAMEORIGIN'],
  no_xcto: ['X-Content-Type-Options', 'nosniff'],
  no_referrer: ['Referrer-Policy', 'strict-origin-when-cross-origin'],
  no_permissions: ['Permissions-Policy', 'camera=(), microphone=(), geolocation=()'],
};

const LABELS = {
  nextjs: 'Next.js', vercel: 'Vercel', netlify: 'Netlify', cloudflare: 'Cloudflare', apache: 'Apache / cPanel',
  nginx: 'Nginx', litespeed: 'LiteSpeed', iis: 'IIS (Windows)', wix: 'Wix', shopify: 'Shopify', squarespace: 'Squarespace', webflow: 'Webflow',
};
const HOSTED = ['wix', 'shopify', 'squarespace', 'webflow'];

function detectPlatform(H, html) {
  const g = (k) => (H.get(k) || '').toLowerCase();
  const server = g('server'), pw = g('x-powered-by');
  const found = [];
  if (H.get('x-wix-request-id') || /static\.wixstatic\.com|wix-bolt/i.test(html)) found.push('wix');
  if (H.get('x-shopid') || H.get('x-shopify-stage') || /cdn\.shopify\.com/i.test(html)) found.push('shopify');
  if (/squarespace/i.test(server) || /static1\.squarespace\.com/i.test(html)) found.push('squarespace');
  if (/webflow/i.test(html.slice(0, 5000)) && /data-wf-site/i.test(html)) found.push('webflow');
  if (/next\.js/i.test(pw) || /\/_next\/static\//.test(html) || /__NEXT_DATA__/.test(html)) found.push('nextjs');
  if (/vercel/i.test(server) || H.get('x-vercel-id')) found.push('vercel');
  if (/netlify/i.test(server) || H.get('x-nf-request-id')) found.push('netlify');
  if (/litespeed/i.test(server)) found.push('litespeed');
  else if (/apache/i.test(server)) found.push('apache');
  else if (/nginx/i.test(server)) found.push('nginx');
  else if (/microsoft-iis/i.test(server)) found.push('iis');
  if (H.get('cf-ray')) found.push('cloudflare');
  // WordPress sin servidor visible: casi siempre Apache/LiteSpeed con .htaccess
  if (/\/wp-content\//.test(html) && !found.some(p => ['apache', 'nginx', 'litespeed', 'iis'].includes(p))) found.push('apache');
  const primary = found.find(p => p !== 'cloudflare') || found[0] || null;
  return { primary, all: found, hosted: HOSTED.includes(primary), label: primary ? LABELS[primary] : null };
}

// Formatos de configuración de cabeceras por plataforma
const fmt = {
  nextjs: (list, extra = {}) => 'En `next.config.js` (o `.mjs`):\n```js\nmodule.exports = {\n' + (extra.poweredBy ? '  poweredByHeader: false,\n' : '') +
    (list.length ? '  async headers() {\n    return [{\n      source: \'/(.*)\',\n      headers: [\n' + list.map(([k, v]) => `        { key: '${k}', value: "${v}" },`).join('\n') + '\n      ],\n    }];\n  },\n' : '') +
    '};\n```\nSi ya tienes un `headers()`, agrega solo las líneas nuevas. Luego vuelve a desplegar.',
  vercel: (list) => 'En `vercel.json`, en la raíz del proyecto:\n```json\n{\n  "headers": [{\n    "source": "/(.*)",\n    "headers": [\n' + list.map(([k, v]) => `      { "key": "${k}", "value": "${v.replace(/"/g, '\\"')}" }`).join(',\n') + '\n    ]\n  }]\n}\n```',
  netlify: (list) => 'Crea o edita el archivo `_headers` en la carpeta que se publica (por ejemplo `public/`):\n```\n/*\n' + list.map(([k, v]) => `  ${k}: ${v}`).join('\n') + '\n```',
  apache: (list) => 'En el archivo `.htaccess` de la raíz del sitio (en cPanel: Administrador de archivos → public_html → mostrar ocultos):\n```apache\n<IfModule mod_headers.c>\n' + list.map(([k, v]) => `  Header always set ${k} "${v}"`).join('\n') + '\n</IfModule>\n```',
  nginx: (list) => 'Dentro del bloque `server { }` del sitio:\n```nginx\n' + list.map(([k, v]) => `add_header ${k} "${v}" always;`).join('\n') + '\n```\nLuego: `nginx -t && systemctl reload nginx`',
  iis: (list) => 'En `web.config`, dentro de `<system.webServer>`:\n```xml\n<httpProtocol><customHeaders>\n' + list.map(([k, v]) => `  <add name="${k}" value="${v.replace(/"/g, '&quot;')}" />`).join('\n') + '\n</customHeaders></httpProtocol>\n```',
  cloudflare: (list) => 'Desde el panel de Cloudflare, sin tocar el servidor: **Rules → Transform Rules → Modify Response Header → Create rule** → "All incoming requests" → agregar con "Set static":\n' + list.map(([k, v]) => `• ${k} = ${v}`).join('\n') + (list.some(([k]) => k === 'Strict-Transport-Security') ? '\nPara HSTS también puedes usar SSL/TLS → Edge Certificates → HTTP Strict Transport Security.' : ''),
};
fmt.litespeed = fmt.apache;

const HOSTED_NOTE = (label) => `Este sitio está en **${label}**, una plataforma administrada que no permite cambiar estas cabeceras. El riesgo lo gestiona la plataforma: no conviene cobrarlo como trabajo ni presentarlo como falla grave al cliente.`;

const SERVER_HIDE = {
  nextjs: 'En `next.config.js`: `poweredByHeader: false` y volver a desplegar.',
  apache: 'En cPanel → "Select PHP Version" → Options → desactivar `expose_php`. En la configuración de Apache: `ServerTokens Prod` y `ServerSignature Off`.',
  nginx: 'En `nginx.conf`: `server_tokens off;` y en php.ini `expose_php = Off`.',
  cloudflare: 'Rules → Transform Rules → Modify Response Header → "Remove" la cabecera `X-Powered-By`.',
};
SERVER_HIDE.litespeed = SERVER_HIDE.apache;

const DNS_STEPS = {
  Cloudflare: 'En Cloudflare: **DNS → Records → Add record**.',
  GoDaddy: 'En GoDaddy: **Mis productos → Dominio → DNS → Agregar nuevo registro**.',
  Vercel: 'En Vercel: **Domains → (tu dominio) → DNS Records → Add**.',
  Netlify: 'En Netlify: **Domains → (tu dominio) → DNS settings → Add new record**.',
  Wix: 'En Wix: **Dominios → ⋯ → Administrar registros DNS → Agregar registro (TXT)**.',
  'Google Cloud DNS': 'En Google Cloud: **Network services → Cloud DNS → zona → Add standard**.',
  'AWS Route 53': 'En AWS: **Route 53 → Hosted zones → zona → Create record**.',
  Hostinger: 'En Hostinger: **Dominios → DNS / Nameservers → Agregar registro**.',
  'cPanel / hosting': 'En cPanel: **Zone Editor (Editor de zonas) → Administrar → Agregar registro**.',
};

function dnsProvider(ns = []) {
  const s = ns.join(' ').toLowerCase();
  if (!s) return null;
  if (s.includes('cloudflare')) return 'Cloudflare';
  if (s.includes('domaincontrol')) return 'GoDaddy';
  if (s.includes('vercel-dns')) return 'Vercel';
  if (s.includes('nsone') || s.includes('netlify')) return 'Netlify';
  if (s.includes('wixdns')) return 'Wix';
  if (s.includes('googledomains') || s.includes('ns-cloud')) return 'Google Cloud DNS';
  if (s.includes('awsdns')) return 'AWS Route 53';
  if (s.includes('hostinger') || s.includes('dns-parking')) return 'Hostinger';
  return 'cPanel / hosting';
}

// Agrega a cada hallazgo la solución para su plataforma y arma el "arreglo combinado"
function applyPlatform(findings, platform, dnsProv) {
  const p = platform?.primary;
  const alt = platform?.all?.includes('cloudflare') && p !== 'cloudflare' ? 'cloudflare' : null;
  for (const f of findings) {
    const blocks = [];
    if (HDR[f.id]) {
      if (platform?.hosted) { f.sev = 'info'; f.managed = true; blocks.push({ label: platform.label, text: HOSTED_NOTE(platform.label) }); }
      else {
        if (p && fmt[p]) blocks.push({ label: LABELS[p], text: fmt[p]([HDR[f.id]]) });
        if (alt) blocks.push({ label: 'Cloudflare', text: fmt.cloudflare([HDR[f.id]]) });
      }
    }
    if (f.id === 'server_disclosure') {
      if (p && SERVER_HIDE[p]) blocks.push({ label: LABELS[p], text: SERVER_HIDE[p] });
      if (alt) blocks.push({ label: 'Cloudflare', text: SERVER_HIDE.cloudflare });
    }
    if (['no_spf', 'spf_weak', 'no_dmarc', 'dmarc_none'].includes(f.id) && dnsProv && DNS_STEPS[dnsProv]) {
      blocks.push({ label: `DNS en ${dnsProv}`, text: DNS_STEPS[dnsProv] + '\nTipo **TXT**. Para SPF el nombre es `@`; para DMARC el nombre es `_dmarc`. El valor es el que aparece abajo en la solución general.' });
    }
    if (blocks.length) f.platformFix = blocks;
  }
  // Arreglo combinado: todas las cabeceras faltantes en un solo bloque
  const missing = findings.filter(f => HDR[f.id] && !f.managed);
  const poweredBy = findings.some(f => f.id === 'server_disclosure' && f.evidence.some(e => /x-powered-by:\s*next/i.test(e)));
  const target = p && fmt[p] ? p : alt;
  if (target && (missing.length >= 2 || (target === 'nextjs' && missing.length + (poweredBy ? 1 : 0) >= 2))) {
    const covers = missing.map(f => f.id);
    if (target === 'nextjs' && poweredBy) covers.push('server_disclosure');
    return { platform: LABELS[target], covers, text: target === 'nextjs' ? fmt.nextjs(missing.map(f => HDR[f.id]), { poweredBy }) : fmt[target](missing.map(f => HDR[f.id])) };
  }
  return null;
}

module.exports = { detectPlatform, applyPlatform, dnsProvider, LABELS };

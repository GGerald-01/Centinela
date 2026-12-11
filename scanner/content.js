// Análisis de contenido de una página (se aplica a cada página recorrida)
const cheerio = require('cheerio');

const hostOf = (u) => { try { return new URL(u).hostname.toLowerCase(); } catch { return null; } };
const abs = (u, b) => { try { return new URL(u, b).toString(); } catch { return null; } };
const sameSite = (h, root) => h === root || h.endsWith('.' + root);

const MINER = /coinhive|coin-hive|cryptoloot|crypto-loot|webminepool|coinimp|jsecoin|deepminer|authedmine|miner\.start\s*\(/i;
const IFRAME_OK = /googletagmanager\.com|google\.com\/recaptcha|facebook\.com|doubleclick\.net|hotjar|bing\.com|youtube|vimeo|google\.com\/maps|stripe\.com|paypal|mercadopago|webpay|transbank|calendly|typeform|spotify|instagram|tiktok/i;
const SPAM = /\b(viagra|cialis|levitra|casino|poker|slot\s?gacor|judi|togel|sbobet|payday\s?loan|porn|xxx|escort|replica\s?watch|bandar|situs\s?slot|apuestas\s?online)\b/i;
const OBF = [
  [/eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e/i, 'eval(function(p,a,c,k,e…) — empaquetador típico de malware'],
  [/eval\s*\(\s*(atob|unescape|decodeURIComponent)\s*\(/i, 'eval(atob/unescape(…)) — ejecuta código codificado'],
  [/document\.write\s*\(\s*unescape\s*\(/i, 'document.write(unescape(…))'],
  [/String\.fromCharCode\s*\((\s*\d+\s*,){25,}/i, 'String.fromCharCode con decenas de números'],
  [/(\\x[0-9a-f]{2}){60,}/i, 'Cadena larga de caracteres hexadecimales escapados'],
  [/var\s+_0x[a-f0-9]{4,}\s*=\s*\[/i, 'Variables _0x… (ofuscador JavaScript)'],
];
const CAPTCHA = /recaptcha|hcaptcha|turnstile|captcha|friendlycaptcha|honeypot|akismet|wpcf7-quiz/i;
const PAY = /checkout|carrito|cart|pago|payment|pagar|webpay|mercadopago|flow\.cl|khipu|transbank|stripe|paypal/i;

// Rastreadores de terceros (privacidad)
const TRACKERS = [
  ['Google Analytics / Tag Manager', /googletagmanager\.com\/gtag|google-analytics\.com|googletagmanager\.com\/gtm\.js|gtag\(['"]config/i],
  ['Meta (Facebook) Pixel', /connect\.facebook\.net\/[^"']*fbevents\.js|fbq\(['"]init/i],
  ['TikTok Pixel', /analytics\.tiktok\.com|ttq\.load\(/i],
  ['Google Ads', /googleadservices\.com|googlesyndication\.com|doubleclick\.net/i],
  ['Hotjar', /static\.hotjar\.com|hotjar\.com\/c\/hotjar/i],
  ['Microsoft Clarity', /clarity\.ms\/tag/i],
  ['LinkedIn Insight', /snap\.licdn\.com/i],
  ['Pinterest Tag', /s\.pinimg\.com\/ct\/core\.js|pintrk\(/i],
  ['X (Twitter) Ads', /static\.ads-twitter\.com|twq\(/i],
  ['Yandex Metrica', /mc\.yandex\.ru/i],
  ['Mixpanel', /cdn\.mxpnl\.com|mixpanel\.init/i],
  ['Segment', /cdn\.segment\.com/i],
];
const CMP = /cookiebot|onetrust|cookieyes|complianz|iubenda|usercentrics|borlabs|cookie-law-info|cookie-notice|osano|termly|consentmanager|cookiefirst|didomi|quantcast|klaro|tarteaucitron|cmplz|gdpr-cookie|cookie-consent|cookieconsent|moove_gdpr|real-cookie-banner/i;
const PRIVACY_LINK = /pol[ií]tica\s+de\s+privacidad|privacidad|privacy|protecci[oó]n\s+de\s+datos|tratamiento\s+de\s+datos|datos\s+personales/i;

function analyzePage(html, url, root, isMain) {
  const $ = cheerio.load(html);
  const out = { url, miner: null, hiddenIframes: [], obf: [], hiddenSpam: [], visibleSpam: [], redirects: [], phpLeak: false, mixed: [], pwForms: [], forms: [], scripts: [], inline: '', links: [], trackers: [], cmp: false, privacyLink: false, isPay: false, seo: null };
  const page = new URL(url);
  const m = html.match(new RegExp(`.{0,60}(${MINER.source}).{0,60}`, 'i')); if (m) out.miner = m[0];

  $('iframe').each((_, el) => {
    const src = $(el).attr('src') || '';
    const w = $(el).attr('width'), h = $(el).attr('height'), st = ($(el).attr('style') || '').replace(/\s/g, '');
    const hidden = (w !== undefined && parseInt(w) <= 1) || (h !== undefined && parseInt(h) <= 1) || /display:none|visibility:hidden|width:[01]px|height:[01]px/i.test(st);
    const h2 = src ? hostOf(abs(src, url)) : null;
    if (hidden && h2 && !sameSite(h2, root) && !IFRAME_OK.test(src)) out.hiddenIframes.push(src.slice(0, 200));
  });

  out.inline = $('script:not([src])').map((_, el) => $(el).html() || '').get().join('\n');
  for (const [re, label] of OBF) if (re.test(out.inline)) out.obf.push(label);

  $('a[href]').each((_, el) => {
    const a = $(el); const href = a.attr('href') || '';
    const t = (a.text() + ' ' + href).slice(0, 300);
    const full = abs(href, url);
    if (full && /^https?:/.test(full)) { const h = hostOf(full); if (h && sameSite(h, root)) out.links.push(full.split('#')[0]); }
    if (PRIVACY_LINK.test(a.text()) || /privacidad|privacy|datos-personales/i.test(href)) out.privacyLink = true;
    if (!SPAM.test(t)) return;
    const chain = [a, ...a.parents().toArray().slice(0, 6).map(p => $(p))];
    const hid = chain.some(n => /display\s*:\s*none|visibility\s*:\s*hidden|left\s*:\s*-\d{3,}px|font-size\s*:\s*0|height\s*:\s*0/i.test(n.attr('style') || ''));
    (hid ? out.hiddenSpam : out.visibleSpam).push(`${a.text().trim().slice(0, 50)} → ${href.slice(0, 120)}`);
  });

  $('meta[http-equiv]').each((_, el) => {
    if (/refresh/i.test($(el).attr('http-equiv'))) {
      const mm = ($(el).attr('content') || '').match(/url\s*=\s*['"]?([^'";]+)/i);
      const h2 = mm && hostOf(abs(mm[1], url));
      if (h2 && !sameSite(h2, root)) out.redirects.push(`meta refresh → ${mm[1]}`);
    }
  });
  for (const mm of out.inline.matchAll(/(?:window\.|document\.)?location(?:\.href)?\s*=\s*['"](https?:\/\/[^'"]+)['"]/gi)) {
    const h2 = hostOf(mm[1]); if (h2 && !sameSite(h2, root)) out.redirects.push(`script → ${mm[1].slice(0, 120)}`);
  }
  out.phpLeak = /<\?php/i.test(html);

  out.scripts = $('script[src]').map((_, el) => ({ src: abs($(el).attr('src'), url), integrity: $(el).attr('integrity') })).get().filter(s => s.src);

  if (page.protocol === 'https:') {
    $('script[src],img[src],iframe[src],link[rel=stylesheet][href],source[src],video[src],audio[src]').each((_, el) => {
      const v = $(el).attr('src') || $(el).attr('href'); if (/^http:\/\//i.test(v)) out.mixed.push(v.slice(0, 150));
    });
  }

  // Formularios
  $('form').each((_, el) => {
    const f = $(el);
    const action = f.attr('action') || '';
    const full = abs(action || url, url) || url;
    const hasPw = f.find('input[type=password]').length > 0;
    const personal = f.find('input[type=email],input[type=tel],input[name*=rut i],input[name*=telefono i],input[name*=phone i],input[name*=email i],input[name*=correo i],textarea').length > 0;
    const captcha = CAPTCHA.test(f.html() || '') || CAPTCHA.test(html.slice(0, 200000));
    const extHost = hostOf(full);
    out.forms.push({ page: url, action: full, method: (f.attr('method') || 'get').toLowerCase(), hasPw, personal, captcha, insecure: /^http:/.test(full), external: extHost && !sameSite(extHost, root) ? extHost : null, search: f.find('input[type=search],input[name=s],input[name=q]').length > 0 && !personal });
    if (hasPw && (page.protocol === 'http:' || /^http:\/\//i.test(action))) out.pwForms.push(`${url} → ${action || '(misma página)'}`);
  });

  // Privacidad
  const allScripts = out.scripts.map(s => s.src).join(' ') + ' ' + out.inline;
  out.trackers = TRACKERS.filter(([, re]) => re.test(allScripts) || re.test(html.slice(0, 400000))).map(([n]) => n);
  out.cmp = CMP.test(html);
  out.isPay = PAY.test(page.pathname);

  if (isMain) {
    const imgs = $('img'); const noAlt = imgs.filter((_, el) => !($(el).attr('alt') || '').trim()).length;
    out.seo = {
      title: $('title').first().text().trim(), description: $('meta[name=description]').attr('content') || '',
      h1: $('h1').length, canonical: $('link[rel=canonical]').attr('href') || '', lang: $('html').attr('lang') || '',
      viewport: !!$('meta[name=viewport]').length, og: !!$('meta[property="og:title"]').length, images: imgs.length, noAlt,
      noindex: /noindex/i.test($('meta[name=robots]').attr('content') || ''),
    };
  }
  return out;
}

module.exports = { analyzePage, hostOf, abs, sameSite };

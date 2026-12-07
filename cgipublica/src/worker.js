// Web externa de la CGI (v3.5.3). No guarda nada: reenvía a la CGI principal solo estas rutas, con la clave compartida EXT_KEY.
// Para comprobar la conexión con la CGI abre  /api/estado  en esta web.
// Todo lo demás (la página) lo sirve Cloudflare desde /public.
const ROUTES = [
  ['GET', /^\/api\/s\/config$/, () => '/api/ext/susp/config'],
  ['POST', /^\/api\/s\/check$/, () => '/api/ext/susp/check'],
  ['POST', /^\/api\/s\/enviar$/, () => '/api/ext/susp/new'],
  ['POST', /^\/api\/s\/borrador$/, () => '/api/ext/susp/draft'],
  ['POST', /^\/api\/s\/estado$/, () => '/api/ext/susp/status'],
  ['POST', /^\/api\/s\/aportar$/, () => '/api/ext/susp/add'],
  ['POST', /^\/api\/a\/login$/, () => '/api/ext/a/login'],
  ['POST', /^\/api\/a\/login2fa$/, () => '/api/ext/a/login/2fa'], // v3.3: código de verificación en dos pasos
  ['GET', /^\/api\/a\/me$/, () => '/api/me'],
  ['PUT', /^\/api\/a\/me$/, () => '/api/me'],
  ['POST', /^\/api\/a\/logout$/, () => '/api/logout'],
  ['GET', /^\/api\/a\/notes$/, () => '/api/aspirantes/notes'],
  ['POST', /^\/api\/a\/notes$/, () => '/api/aspirantes/notes'],
  ['GET', /^\/api\/a\/notes\/(\d{1,9})$/, (m) => '/api/aspirantes/notes/' + m[1]],
  ['PUT', /^\/api\/a\/notes\/(\d{1,9})$/, (m) => '/api/aspirantes/notes/' + m[1]], // v3.5.2: editar la nota si el mando lo ha permitido
  // v3.5 · avisos, dudas (conversación con el mando), tablón, guía y «Mi cuenta» (sesiones, historial y verificación en dos pasos)
  ['GET', /^\/api\/a\/resumen$/, () => '/api/aspirantes/resumen'],
  ['GET', /^\/api\/a\/dudas$/, () => '/api/aspirantes/dudas'],
  ['POST', /^\/api\/a\/dudas$/, () => '/api/aspirantes/dudas'],
  ['GET', /^\/api\/a\/dudas\/(\d{1,9})$/, (m) => '/api/aspirantes/dudas/' + m[1]],
  ['POST', /^\/api\/a\/dudas\/(\d{1,9})\/msg$/, (m) => '/api/aspirantes/dudas/' + m[1] + '/msg'],
  ['POST', /^\/api\/a\/dudas\/(\d{1,9})\/cerrar$/, (m) => '/api/aspirantes/dudas/' + m[1] + '/close'],
  ['GET', /^\/api\/a\/tablon$/, () => '/api/aspirantes/tablon'],
  ['GET', /^\/api\/a\/guia$/, () => '/api/aspirantes/guia'],
  ['GET', /^\/api\/a\/sesiones$/, () => '/api/sessions'],
  ['DELETE', /^\/api\/a\/sesiones\/otras$/, () => '/api/sessions/others'],
  ['DELETE', /^\/api\/a\/sesiones\/([0-9a-f]{12})$/, (m) => '/api/sessions/' + m[1]],
  ['GET', /^\/api\/a\/historial$/, () => '/api/me/history'],
  ['GET', /^\/api\/a\/2fa$/, () => '/api/me/2fa'],
  ['POST', /^\/api\/a\/2fa\/(setup|enable|disable|codes|renew)$/, (m) => '/api/me/2fa/' + m[1]],
];
const MAXB = 14e6;
const RLW = new Map();
// Clave de red para el límite: IPv4 tal cual; IPv6 por su bloque /64 (cambiar de dirección dentro del bloque no salta el límite)
const netKey = (a) => { a = String(a || ''); if (!a.includes(':')) return a || 'anon'; const [h, t] = a.split('::'), H = h ? h.split(':') : [], T = t ? t.split(':') : []; const f = a.includes('::') ? [...H, ...Array(Math.max(0, 8 - H.length - T.length)).fill('0'), ...T] : H; return f.slice(0, 4).join(':').toLowerCase(); };
// v3.3 · Cabeceras de seguridad en todas las respuestas (las de la página van también en public/_headers)
const SEC_H = {
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
  'cross-origin-resource-policy': 'same-origin',
  'cross-origin-opener-policy': 'same-origin',
  'permissions-policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
  'x-robots-tag': 'noindex, nofollow',
};
const API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; sandbox";
const PAGE_CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; worker-src 'self' blob:; frame-src 'self' blob:; object-src 'self' blob:; media-src 'self' blob: data:; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
// v3.4.1 · La clave se limpia (espacios, saltos de línea o comillas al pegarla en el panel) y se acepta aunque el nombre lleve otra forma (ext_key, EXT-KEY…)
const nkey = (v) => { let x = String(v ?? '').trim(); if (x.length > 1 && /^(["'`]).*\1$/s.test(x)) x = x.slice(1, -1).trim(); return x; };
const getKey = (env) => {
  if (typeof env.EXT_KEY === 'string' && env.EXT_KEY.trim()) return nkey(env.EXT_KEY);
  for (const k of Object.keys(env || {})) if (typeof env[k] === 'string' && k.replace(/[^A-Za-z0-9]/g, '').toUpperCase() === 'EXTKEY') return nkey(env[k]);
  return '';
};
// Huella de la clave (6 caracteres, la misma fórmula que la CGI): permite comparar las dos webs sin enseñar la clave
const kfp = async (v) => v ? [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode('cgi-fp|' + v)))].slice(0, 3).map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase() : '';
const toCGI = (env, path, init) => env.CGI ? env.CGI.fetch(new Request('https://cgi.interno' + path, init)) : fetch(env.CGI_URL.replace(/\/+$/, '') + path, init);
// v3.4.1 · Comprobación de la conexión con la CGI: /api/estado dice exactamente qué falla (sin enseñar ninguna clave)
let DIAG = null;
async function diag(env) {
  if (DIAG && Date.now() < DIAG.until) return DIAG.r;
  const key = getKey(env), fp = await kfp(key);
  let r = null;
  if (!key) r = { ok: false, why: 'ext-key', msg: 'Falta el secreto EXT_KEY en esta web (el Worker de la web externa).' };
  else if (!env.CGI && !env.CGI_URL) r = { ok: false, why: 'binding', msg: 'Esta web no tiene la conexión con la CGI: falta «services» en su wrangler.jsonc.', fp };
  else {
    let x = null, st = 0;
    try { const res = await toCGI(env, '/api/ext/ping', { method: 'GET', headers: { 'x-ext-key': key } }); st = res.status; x = await res.json().catch(() => null); }
    catch (e) { r = { ok: false, why: 'unreach', msg: 'No se puede contactar con el Worker de la CGI. En el wrangler.jsonc de esta web, «service» tiene que ser el nombre exacto del Worker de la CGI tal como sale en el panel (portal-cgi), y la CGI tiene que estar desplegada.', fp }; }
    if (!r) {
      if (!x || typeof x.key !== 'boolean') r = { ok: false, why: 'old', msg: `El Worker de la CGI no responde a la comprobación (código ${st}): actualiza la CGI a la última versión o revisa que «service» apunte al Worker de la CGI.`, fp };
      else if (!x.key) r = { ok: false, why: 'cgi-key', msg: 'Falta el secreto EXT_KEY en la CGI (el Worker de la CGI).', fp };
      else if (!x.ok) r = { ok: false, why: 'mismatch', msg: `Las claves EXT_KEY de las dos webs no coinciden (huella aquí: ${fp} · en la CGI: ${String(x.fp || '').slice(0, 8)}).`, fp, cgiFp: String(x.fp || '').slice(0, 8) };
      else r = { ok: true, why: 'ok', msg: 'Conectada con la CGI.', fp, cgi: String(x.cgi || '').slice(0, 12) };
    }
  }
  DIAG = { r, until: Date.now() + (r.ok ? 60e3 : 10e3) };
  return r;
}
const J = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'content-security-policy': API_CSP, ...SEC_H } });

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith('/api/')) {
      const a = await env.ASSETS.fetch(request), res = new Response(a.body, a);
      for (const [k, v] of Object.entries(SEC_H)) res.headers.set(k, v);
      if ((res.headers.get('content-type') || '').includes('text/html')) res.headers.set('content-security-policy', PAGE_CSP);
      return res;
    }
    // Una petición que modifica datos enviada desde OTRA web se rechaza
    const origin = request.headers.get('origin');
    if (origin && request.method !== 'GET' && origin !== url.origin) return J({ e: 'Origen no permitido' }, 403);
    // v3.3.1 · Primera barrera: máximo 300 peticiones por minuto y red en este servidor de Cloudflare (la CGI aplica además sus propios límites)
    { const k = netKey(request.headers.get('cf-connecting-ip')), w = Math.floor(Date.now() / 6e4), e = RLW.get(k);
      if (!e || e.w !== w) { if (RLW.size > 10000) RLW.clear(); RLW.set(k, { w, n: 1 }); } else if (++e.n > 300) return J({ e: 'Demasiadas peticiones seguidas. Espera un minuto.' }, 429); }
    if (url.pathname === '/api/estado' && request.method === 'GET') { if (url.searchParams.has('f')) DIAG = null; return J(await diag(env)); }
    // Solo se aceptan datos en JSON (un formulario de otra web no puede colar peticiones)
    if (request.method !== 'GET' && !/^application\/json\b/i.test(request.headers.get('content-type') || '')) return J({ e: 'Formato no permitido' }, 415);
    let target = null;
    for (const [m, re, fn] of ROUTES) { const x = re.exec(url.pathname); if (x && m === request.method) { target = fn(x); break; } }
    if (!target) return J({ e: 'No existe' }, 404);
    const KEY = getKey(env);
    if (!KEY) return J({ e: 'La web externa no está conectada: falta el secreto EXT_KEY en este Worker. Avisa a la CGI.' }, 503);
    if (!env.CGI && !env.CGI_URL) return J({ e: 'La web externa no está conectada con la CGI (falta «services» en el wrangler.jsonc). Avisa a la CGI.' }, 503);
    const h = new Headers();
    h.set('x-ext-key', KEY);
    h.set('x-client-ip', request.headers.get('cf-connecting-ip') || '');
    for (const k of ['content-type', 'user-agent']) { const v = request.headers.get(k); if (v) h.set(k, v.slice(0, 300)); }
    if (url.pathname.startsWith('/api/a/')) { const a = request.headers.get('authorization'); if (a) h.set('authorization', a.slice(0, 200)); }
    let body;
    if (request.method !== 'GET') {
      if (+(request.headers.get('content-length') || 0) > MAXB) return J({ e: 'Lo que envías ocupa demasiado (máx. 14 MB). Quita alguna foto.' }, 413);
      body = await request.arrayBuffer();
      if (body.byteLength > MAXB) return J({ e: 'Lo que envías ocupa demasiado (máx. 14 MB). Quita alguna foto.' }, 413);
    }
    const qs = /^\/api\/aspirantes\/(notes|dudas)$/.test(target) && request.method === 'GET' ? url.search.slice(0, 300) : '';
    const init = { method: request.method, headers: h, body };
    let r;
    try {
      r = await toCGI(env, target + qs, init);
    } catch (e) {
      return J({ e: 'No se ha podido conectar con la CGI. Inténtalo de nuevo en unos minutos.' }, 502);
    }
    const out = new Headers({ 'content-type': r.headers.get('content-type') || 'application/json; charset=utf-8', 'cache-control': 'no-store', 'content-security-policy': API_CSP, ...SEC_H });
    return new Response(r.body, { status: r.status, headers: out });
  },
};

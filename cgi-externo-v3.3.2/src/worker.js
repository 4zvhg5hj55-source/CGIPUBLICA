// Web externa de la CGI. No guarda nada: reenvía a la CGI principal solo estas rutas, con la clave compartida EXT_KEY.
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
    // Solo se aceptan datos en JSON (un formulario de otra web no puede colar peticiones)
    if (request.method !== 'GET' && !/^application\/json\b/i.test(request.headers.get('content-type') || '')) return J({ e: 'Formato no permitido' }, 415);
    let target = null;
    for (const [m, re, fn] of ROUTES) { const x = re.exec(url.pathname); if (x && m === request.method) { target = fn(x); break; } }
    if (!target) return J({ e: 'No existe' }, 404);
    if (!env.EXT_KEY) return J({ e: 'La web externa no está configurada todavía (falta EXT_KEY). Avisa a la CGI.' }, 503);
    if (!env.CGI && !env.CGI_URL) return J({ e: 'La web externa no está conectada con la CGI. Avisa a la CGI.' }, 503);
    const h = new Headers();
    h.set('x-ext-key', env.EXT_KEY);
    h.set('x-client-ip', request.headers.get('cf-connecting-ip') || '');
    for (const k of ['content-type', 'user-agent']) { const v = request.headers.get(k); if (v) h.set(k, v.slice(0, 300)); }
    if (url.pathname.startsWith('/api/a/')) { const a = request.headers.get('authorization'); if (a) h.set('authorization', a.slice(0, 200)); }
    let body;
    if (request.method !== 'GET') {
      if (+(request.headers.get('content-length') || 0) > MAXB) return J({ e: 'Lo que envías ocupa demasiado (máx. 14 MB). Quita alguna foto.' }, 413);
      body = await request.arrayBuffer();
      if (body.byteLength > MAXB) return J({ e: 'Lo que envías ocupa demasiado (máx. 14 MB). Quita alguna foto.' }, 413);
    }
    const qs = target.startsWith('/api/aspirantes/notes') && request.method === 'GET' ? url.search.slice(0, 300) : '';
    const init = { method: request.method, headers: h, body };
    let r;
    try {
      r = env.CGI ? await env.CGI.fetch(new Request('https://cgi.interno' + target + qs, init)) : await fetch(env.CGI_URL.replace(/\/+$/, '') + target + qs, init);
    } catch (e) {
      return J({ e: 'No se ha podido conectar con la CGI. Inténtalo de nuevo en unos minutos.' }, 502);
    }
    const out = new Headers({ 'content-type': r.headers.get('content-type') || 'application/json; charset=utf-8', 'cache-control': 'no-store', 'content-security-policy': API_CSP, ...SEC_H });
    return new Response(r.body, { status: r.status, headers: out });
  },
};

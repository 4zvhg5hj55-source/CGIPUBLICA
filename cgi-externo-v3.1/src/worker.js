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
  ['GET', /^\/api\/a\/me$/, () => '/api/me'],
  ['PUT', /^\/api\/a\/me$/, () => '/api/me'],
  ['POST', /^\/api\/a\/logout$/, () => '/api/logout'],
  ['GET', /^\/api\/a\/notes$/, () => '/api/aspirantes/notes'],
  ['POST', /^\/api\/a\/notes$/, () => '/api/aspirantes/notes'],
  ['GET', /^\/api\/a\/notes\/(\d{1,9})$/, (m) => '/api/aspirantes/notes/' + m[1]],
];
const MAXB = 14e6;
const J = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' } });

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith('/api/')) return env.ASSETS.fetch(request);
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
    const out = new Headers({ 'content-type': r.headers.get('content-type') || 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
    return new Response(r.body, { status: r.status, headers: out });
  },
};

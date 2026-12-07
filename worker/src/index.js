import { Hono } from 'hono';
import { loadEnv } from './config.js';
import { api } from './routes.js';
import { survey } from './survey.js';
import { admin } from './admin.js';
import { runBackup } from './backup.js';

const app = new Hono();
app.route('/', admin);
app.route('/v1/survey', survey);
app.route('/v1', api);
app.notFound((c) => c.json({ error: 'not_found' }, 404));
app.onError((err, c) => {
  console.error(err);
  return c.json({ error: 'server_error' }, 500);
});

/** Files on the CDN hostname that anyone may open (the Play Store reviewers watch this video). */
const PUBLIC_FILES = { '/seeli_prominent_disclosure.mp4': 'video/mp4' };

/** cdn.seeli.cam: signed photo URLs and the public files above, nothing else (no admin, no API). */
async function cdn(request, env, ctx) {
  const { pathname } = new URL(request.url);
  if (request.method !== 'GET' && request.method !== 'HEAD') return new Response('Method not allowed', { status: 405 });
  if (/^\/v1\/photos\/[^/]+$/.test(pathname)) return app.fetch(request, env, ctx);
  const type = PUBLIC_FILES[pathname];
  if (!type) return new Response('Not found', { status: 404 });
  // Range requests, so video players can seek.
  const obj = await env.PHOTOS.get(pathname.slice(1), { range: request.headers, onlyIf: request.headers });
  if (!obj) return new Response('Not found', { status: 404 });
  const headers = new Headers({
    'content-type': type,
    'accept-ranges': 'bytes',
    etag: obj.httpEtag,
    'cache-control': 'public, max-age=86400',
  });
  if (!('body' in obj)) return new Response(null, { status: 304, headers });
  const r = obj.range;
  if (r && request.headers.has('range')) {
    const start = r.offset ?? (r.suffix != null ? obj.size - r.suffix : 0);
    const length = r.length ?? (r.suffix != null ? r.suffix : obj.size - start);
    headers.set('content-range', `bytes ${start}-${start + length - 1}/${obj.size}`);
    headers.set('content-length', String(length));
    return new Response(request.method === 'HEAD' ? null : obj.body, { status: 206, headers });
  }
  headers.set('content-length', String(obj.size));
  return new Response(request.method === 'HEAD' ? null : obj.body, { headers });
}

export default {
  fetch(request, env, ctx) {
    loadEnv(env, ctx);
    if (new URL(request.url).hostname === 'cdn.seeli.cam') return cdn(request, env, ctx);
    return app.fetch(request, env, ctx);
  },
  // Cron trigger (wrangler.jsonc): 02:00 Vietnam time every day.
  async scheduled(event, env, ctx) {
    loadEnv(env, ctx);
    await runBackup(env);
  },
};

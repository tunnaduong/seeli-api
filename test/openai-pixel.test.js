import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

Object.assign(process.env, {
  DATA_DIR: mkdtempSync(join(tmpdir(), 'seeli-pixel-')),
  AUTH_RATE_LIMIT: '1000',
  GOOGLE_CLIENT_IDS: 'test-ios.apps.googleusercontent.com',
  OPENAI_PIXEL_ID: '7tqcMEtmC7nckP2Z7PPime',
  OPENAI_PIXEL_API_KEY: 'sk-test-capi-key',
  OPENAI_PIXEL_VALIDATE_ONLY: 'false',
});

const { buildApp } = await import('../src/server.js');
const { _setKeysForTest } = await import('../src/oidc.js');
const { _setOpenAIPixelSenderForTest } = await import('../src/openai-pixel.js');
const workerConfig = await import('../worker/src/config.js');
const workerPixel = await import('../worker/src/openai-pixel.js');

const app = buildApp({ logger: false });
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
_setKeysForTest('apple', new Map([['k1', publicKey]]));
_setKeysForTest('google', new Map([['k1', publicKey]]));

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = (claims) => {
  const head = b64({ alg: 'RS256', kid: 'k1' });
  const body = b64({ iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 600, ...claims });
  return `${head}.${body}.${sign('RSA-SHA256', Buffer.from(`${head}.${body}`), privateKey).toString('base64url')}`;
};
const apple = (claims) => jwt({ iss: 'https://appleid.apple.com', aud: 'com.tunnaduong.seeli', ...claims });
const google = (claims) => jwt({ iss: 'https://accounts.google.com', aud: 'test-ios.apps.googleusercontent.com', ...claims });
const sha256 = (s) => createHash('sha256').update(s.trim().toLowerCase()).digest('hex');
const tick = () => new Promise((r) => setTimeout(r, 30));

const sent = [];
let nextResponse = () => ({ ok: true, status: 200, text: async () => '{}' });
_setOpenAIPixelSenderForTest(async (url, opts) => {
  sent.push({ url, headers: opts.headers, payload: JSON.parse(opts.body) });
  return nextResponse();
});

test('Node API sends OpenAI Pixel app_installed only on new mobile accounts', async () => {
  sent.length = 0;

  // 1. New email signup from iOS app -> fires app_installed
  const s1 = await app.inject({
    method: 'POST',
    url: '/v1/auth/signup',
    payload: { name: 'An', handle: 'an', email: 'An@Seeli.Test', password: 'password123' },
    headers: {
      'user-agent': 'SEELI/1.0 CFNetwork/1498 Darwin/23.6.0',
      'x-forwarded-for': '203.0.113.42',
    },
  });
  assert.equal(s1.statusCode, 201);
  await tick();
  assert.equal(sent.length, 1);

  const req1 = sent[0];
  assert.equal(req1.url, 'https://bzr.openai.com/v1/events?pid=7tqcMEtmC7nckP2Z7PPime');
  assert.equal(req1.headers.Authorization, 'Bearer sk-test-capi-key');
  assert.equal(req1.headers['Content-Type'], 'application/json');
  assert.equal(req1.payload.validate_only, false);
  assert.equal(req1.payload.events.length, 1);

  const ev1 = req1.payload.events[0];
  const user1 = s1.json().user;
  assert.equal(ev1.id, `app_installed_${user1.id}`);
  assert.equal(ev1.type, 'app_installed');
  assert.equal(ev1.action_source, 'mobile_app');
  assert.deepEqual(ev1.data, { type: 'customer_action' });
  assert.equal(typeof ev1.timestamp_ms, 'number');
  assert.deepEqual(ev1.user.emails_sha256, [sha256('an@seeli.test')]);
  assert.deepEqual(ev1.user.external_ids_sha256, [sha256(user1.id)]);
  assert.equal(ev1.user.ip_address, '203.0.113.42');
  assert.equal(ev1.user.user_agent, 'SEELI/1.0 CFNetwork/1498 Darwin/23.6.0');

  // 2. Login of existing account -> does NOT fire
  const login = await app.inject({
    method: 'POST',
    url: '/v1/auth/login',
    payload: { email: 'an@seeli.test', password: 'password123' },
    headers: { 'user-agent': 'SEELI/1.0 CFNetwork/1498 Darwin/23.6.0' },
  });
  assert.equal(login.statusCode, 200);
  await tick();
  assert.equal(sent.length, 1);

  // 3. Google login linking to existing verified email -> does NOT fire
  const linked = await app.inject({
    method: 'POST',
    url: '/v1/auth/google',
    payload: { idToken: google({ sub: 'g-existing', email: 'an@seeli.test', email_verified: true }) },
    headers: { 'user-agent': 'okhttp/4.12.0' },
  });
  assert.equal(linked.statusCode, 200);
  await tick();
  assert.equal(sent.length, 1);

  // 4. First-time Apple sign-in without email -> fires once, omits synthetic .invalid email
  const a1 = await app.inject({
    method: 'POST',
    url: '/v1/auth/apple',
    payload: { idToken: apple({ sub: 'apple-no-email-01' }), name: 'Minh' },
    headers: { 'x-client-platform': 'ios' },
  });
  assert.equal(a1.statusCode, 201);
  await tick();
  assert.equal(sent.length, 2);
  assert.equal(sent[1].payload.events[0].id, `app_installed_${a1.json().user.id}`);
  assert.equal(sent[1].payload.events[0].user.emails_sha256, undefined);
  assert.deepEqual(sent[1].payload.events[0].user.external_ids_sha256, [sha256(a1.json().user.id)]);

  // 5. Returning Apple sign-in -> does NOT fire again
  const a2 = await app.inject({
    method: 'POST',
    url: '/v1/auth/apple',
    payload: { idToken: apple({ sub: 'apple-no-email-01' }) },
    headers: { 'x-client-platform': 'ios' },
  });
  assert.equal(a2.statusCode, 200);
  await tick();
  assert.equal(sent.length, 2);

  // 6. Web browser signup -> skipped
  const web = await app.inject({
    method: 'POST',
    url: '/v1/auth/signup',
    payload: { name: 'Web', handle: 'webuser', email: 'web@seeli.test', password: 'password123' },
    headers: { 'user-agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)' },
  });
  assert.equal(web.statusCode, 201);
  await tick();
  assert.equal(sent.length, 2);

  // 7. OpenAI Pixel failure must never fail signup
  nextResponse = () => ({ ok: false, status: 500, text: async () => 'upstream error' });
  const sErr = await app.inject({
    method: 'POST',
    url: '/v1/auth/signup',
    payload: { name: 'Resilient', handle: 'resilient', email: 'resilient@seeli.test', password: 'password123' },
    headers: { 'user-agent': 'okhttp/4.12.0' },
  });
  assert.equal(sErr.statusCode, 201);
  await tick();
  assert.equal(sent.length, 3);
  nextResponse = () => ({ ok: true, status: 200, text: async () => '{}' });
});

test('Worker OpenAI Pixel module uses ctx.waitUntil and respects config', async () => {
  const waited = [];
  const workerSent = [];
  workerPixel._setOpenAIPixelSenderForTest(async (url, opts) => {
    workerSent.push({ url, headers: opts.headers, payload: JSON.parse(opts.body) });
    return { ok: true, status: 200, text: async () => '{}' };
  });

  // Enabled with validate_only = true
  workerConfig.loadEnv(
    {
      OPENAI_PIXEL_ID: '7tqcMEtmC7nckP2Z7PPime',
      OPENAI_PIXEL_API_KEY: 'worker-secret-key',
      OPENAI_PIXEL_VALIDATE_ONLY: 'true',
    },
    { waitUntil: (p) => waited.push(p) },
  );

  const ok = await workerPixel.trackAppInstalled(
    { id: 'u-worker-1', email: 'User@Example.com', created_at: 1764300000000 },
    { platform: 'android', ip: '198.51.100.7', userAgent: 'okhttp/4.12.0' },
  );
  assert.equal(ok, true);
  assert.equal(waited.length, 1);
  assert.equal(workerSent.length, 1);
  assert.equal(workerSent[0].url, 'https://bzr.openai.com/v1/events?pid=7tqcMEtmC7nckP2Z7PPime');
  assert.equal(workerSent[0].headers.Authorization, 'Bearer worker-secret-key');
  assert.equal(workerSent[0].payload.validate_only, true);
  assert.deepEqual(workerSent[0].payload.events[0], {
    id: 'app_installed_u-worker-1',
    type: 'app_installed',
    timestamp_ms: 1764300000000,
    action_source: 'mobile_app',
    data: { type: 'customer_action' },
    user: {
      emails_sha256: [sha256('user@example.com')],
      external_ids_sha256: [sha256('u-worker-1')],
      ip_address: '198.51.100.7',
      user_agent: 'okhttp/4.12.0',
    },
  });

  // Web platform skipped
  const webRes = await workerPixel.trackAppInstalled(
    { id: 'u-worker-2', email: 'w@example.com', created_at: 1764300000000 },
    { platform: 'web' },
  );
  assert.equal(webRes, false);
  assert.equal(workerSent.length, 1);

  // Disabled when API key is missing
  workerConfig.loadEnv(
    { OPENAI_PIXEL_ID: '7tqcMEtmC7nckP2Z7PPime', OPENAI_PIXEL_API_KEY: '' },
    { waitUntil: (p) => waited.push(p) },
  );
  const offRes = await workerPixel.trackAppInstalled(
    { id: 'u-worker-3', email: 'off@example.com', created_at: 1764300000000 },
    { platform: 'ios' },
  );
  assert.equal(offRes, false);
  assert.equal(workerSent.length, 1);

  workerPixel._setOpenAIPixelSenderForTest(null);
});

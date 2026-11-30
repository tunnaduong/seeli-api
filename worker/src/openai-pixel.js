import { createHash } from 'node:crypto';
import { config, background } from './config.js';

const DEFAULT_ENDPOINT = 'https://bzr.openai.com/v1/events';

let senderForTest = null;
export function _setOpenAIPixelSenderForTest(fn) { senderForTest = fn; }

const sha256 = (value) =>
  createHash('sha256').update(String(value).trim().toLowerCase()).digest('hex');

const isRealEmail = (email) =>
  typeof email === 'string' && email.includes('@') && !email.trim().toLowerCase().endsWith('.invalid');

const isPublicIp = (ip) => {
  const clean = typeof ip === 'string' ? ip.trim() : '';
  return !!clean && clean !== '0.0.0.0' && clean !== '127.0.0.1' && clean !== '::1' && clean !== '::';
};

/**
 * Builds the OpenAI Conversions API payload for an `app_installed` conversion.
 * Matches https://bzr.openai.com/v1/events?pid=<PIXEL-ID>.
 */
export function buildAppInstalledPayload(user, { ip = '', userAgent = '', validateOnly = false } = {}) {
  const matchUser = {};
  if (isRealEmail(user.email)) matchUser.emails_sha256 = [sha256(user.email)];
  if (user.id) matchUser.external_ids_sha256 = [sha256(user.id)];
  if (isPublicIp(ip)) matchUser.ip_address = ip.trim();
  const ua = typeof userAgent === 'string' ? userAgent.trim() : '';
  if (ua) matchUser.user_agent = ua;

  const event = {
    id: `app_installed_${user.id}`,
    type: 'app_installed',
    timestamp_ms: Number(user.created_at) || Date.now(),
    action_source: 'mobile_app',
    data: {
      type: 'customer_action',
    },
  };
  if (Object.keys(matchUser).length > 0) event.user = matchUser;

  return {
    validate_only: Boolean(validateOnly),
    events: [event],
  };
}

/**
 * Sends an `app_installed` conversion event to the OpenAI Conversions API.
 * Runs in the background (ctx.waitUntil) and never throws into the request.
 * Skipped when OPENAI_PIXEL_ID / OPENAI_PIXEL_API_KEY is unset or client is web.
 */
export function trackAppInstalled(user, { platform = 'unknown', ip = '', userAgent = '' } = {}) {
  if (!config.openaiPixelId || !config.openaiPixelApiKey || platform === 'web') {
    return Promise.resolve(false);
  }

  const endpoint = config.openaiPixelEndpoint || DEFAULT_ENDPOINT;
  const url = `${endpoint}?pid=${encodeURIComponent(config.openaiPixelId)}`;
  const headers = {
    Authorization: `Bearer ${config.openaiPixelApiKey}`,
    'Content-Type': 'application/json',
  };
  const payload = buildAppInstalledPayload(user, {
    ip,
    userAgent,
    validateOnly: config.openaiPixelValidateOnly,
  });

  const job = (async () => {
    const res = senderForTest
      ? await senderForTest(url, { method: 'POST', headers, body: JSON.stringify(payload), payload })
      : await fetch(url, {
        method: 'POST',
        headers,
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(10_000),
      });

    if (!res.ok) {
      const text = typeof res.text === 'function' ? await res.text().catch(() => '') : String(res.body || '');
      console.warn('openai_pixel_failed', res.status, text.slice(0, 300));
      return false;
    }
    console.log('openai_pixel_sent', payload.events[0].id, res.status);
    return true;
  })();

  return background(job);
}

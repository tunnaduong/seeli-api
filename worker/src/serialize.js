import { config } from './config.js';
import { photoSignature } from './auth.js';

export const iso = (ms) => (ms == null ? null : new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z'));

export const publicUser = (u) => ({ id: u.id, name: u.name, handle: u.handle });

export const me = (u, providers = []) => ({
  ...publicUser(u),
  hasPassword: !!u.password_hash,
  providers,
  email: u.email,
  bio: u.bio,
  inviteCode: u.invite_code,
  createdAt: iso(u.created_at),
});

/** A photo URL exists only once the reveal date has passed. */
export function photoUrl(m, baseUrl) {
  if (m.reveal_at > Date.now()) return null;
  // Rounded to the hour, so the URL stays the same for a while and caches (edge, phone) can reuse it.
  // Valid for 1 to 2 hours.
  const ttl = config.photoUrlTtlSec;
  const exp = (Math.floor(Date.now() / 1000 / ttl) + 2) * ttl;
  return `${baseUrl}/v1/photos/${m.id}?exp=${exp}&sig=${photoSignature(m.id, exp)}`;
}

/** The short video of a Live Photo, on the same signed URL as the photo. */
export const liveUrl = (m, baseUrl) => {
  const url = m.live_path ? photoUrl(m, baseUrl) : null;
  return url ? `${url}&live=1` : null;
};

/** Older apps only know onlyMe / circle: anything shared with friends reads as circle to them. */
const legacyAudience = (a) => (a === 'onlyMe' ? 'onlyMe' : 'circle');

const parseIds = (json) => {
  try {
    const ids = JSON.parse(json || '[]');
    return Array.isArray(ids) ? ids.filter(Boolean) : [];
  } catch {
    return [];
  }
};

export const myMoment = (m, baseUrl) => ({
  id: m.id,
  note: m.note,
  placeName: m.place_name,
  audience: legacyAudience(m.audience),
  share: { audience: m.audience, recipientIds: parseIds(m.recipient_ids) },
  pendingCount: m.pending_count ?? 0,
  lastCommentAt: iso(m.last_comment_at),
  createdAt: iso(m.created_at),
  revealAt: iso(m.reveal_at),
  reunitedAt: iso(m.reunited_at),
  reflection: m.reflection,
  futureNote: m.future_note ?? null,
  commentCount: m.comment_count ?? 0,
  photoUrl: photoUrl(m, baseUrl),
  hasLive: !!m.live_path,
  liveUrl: liveUrl(m, baseUrl),
});

/**
 * What a friend sees: never the place, and never a photo URL in the feed.
 * The photo is fetched through POST /moments/:id/view, which works only once.
 */
export const feedMoment = (m) => ({
  id: m.id,
  author: { id: m.user_id, name: m.author_name, handle: m.author_handle },
  note: m.note,
  // Who the author shared it with: circle | closeFriends | selected.
  shareAudience: m.audience,
  hasLive: !!m.live_path,
  createdAt: iso(m.created_at),
  revealed: m.reveal_at <= Date.now(),
  photoUrl: null,
  viewedAt: iso(m.viewed_at),
  myComment: m.my_comment ?? null,
  myCommentReply: m.my_comment_reply ?? null,
  myCommentRepliedAt: iso(m.my_comment_replied_at),
  commentCount: m.comment_count ?? 0,
  myCommentCount: m.my_comment_count ?? 0,
  repliesToMe: m.replies_to_me ?? 0,
  lastActivityAt: iso(m.last_activity_at),
  scene: parseInt(m.id.slice(0, 6), 16) % 3,
});

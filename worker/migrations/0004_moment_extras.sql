-- 2026-11-30: mute a friend's new-moment notifications, a private note to your future self,
-- and the short video of a Live Photo.
ALTER TABLE friendships ADD COLUMN muted INTEGER NOT NULL DEFAULT 0;
ALTER TABLE moments ADD COLUMN future_note TEXT;
ALTER TABLE moments ADD COLUMN live_path TEXT;

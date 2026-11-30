-- 2026-11-30: in-app experiment survey at day 3, 14 and 30 after sign-up.
-- One row per user and milestone. answers = JSON object keyed by question id.
CREATE TABLE IF NOT EXISTS survey_responses (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  milestone INTEGER NOT NULL,
  answers TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, milestone)
);

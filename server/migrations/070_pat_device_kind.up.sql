-- Tag PATs by device_kind so the handoff-issued tokens (desktop / cli) can
-- be grouped in /settings/tokens and revoked en masse. NULL = user-created
-- via the web settings page; 'desktop' / 'cli' = issued via /api/handoff/issue.

ALTER TABLE personal_access_token ADD COLUMN device_kind TEXT;
CREATE INDEX idx_pat_user_device ON personal_access_token(user_id, device_kind);

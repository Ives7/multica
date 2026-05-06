DROP INDEX IF EXISTS idx_pat_user_device;
ALTER TABLE personal_access_token DROP COLUMN IF EXISTS device_kind;

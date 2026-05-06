-- Migrate user authentication from email/Resend/Google to Lark OAuth.
--
-- Schema changes:
--   - Drop UNIQUE+NOT NULL on user.email (Lark accounts may have no email,
--     and the email column becomes informational only — no longer the
--     login identifier).
--   - Add union_id / open_id / tenant_key columns; union_id is the new
--     stable identity across the Lark application, with a UNIQUE index
--     so UpsertUserByUnionID can ON CONFLICT on it.
--   - Drop verification_code table (Resend 6-digit code flow is removed
--     in the same change set).
--
-- This is a destructive migration with no backfill. The change description
-- explicitly states there are no production users; pre-existing rows in
-- "user" without a union_id will become unable to log in but will not be
-- removed (preserving authored content via FK references).

ALTER TABLE "user" DROP CONSTRAINT IF EXISTS user_email_key;
ALTER TABLE "user" ALTER COLUMN email DROP NOT NULL;

ALTER TABLE "user" ADD COLUMN union_id   TEXT;
ALTER TABLE "user" ADD COLUMN open_id    TEXT;
ALTER TABLE "user" ADD COLUMN tenant_key TEXT;

CREATE UNIQUE INDEX user_union_id_key ON "user"(union_id);

DROP TABLE IF EXISTS verification_code;

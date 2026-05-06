-- Reverse of 069: restore email-based auth schema. Empty verification_code
-- without seed data and no backfill of email — rolling back will not
-- restore prior login functionality, but the schema shape is recovered.

CREATE TABLE IF NOT EXISTS verification_code (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email TEXT NOT NULL,
    code TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    used BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_verification_code_email ON verification_code(email);

DROP INDEX IF EXISTS user_union_id_key;
ALTER TABLE "user" DROP COLUMN IF EXISTS tenant_key;
ALTER TABLE "user" DROP COLUMN IF EXISTS open_id;
ALTER TABLE "user" DROP COLUMN IF EXISTS union_id;

ALTER TABLE "user" ALTER COLUMN email SET NOT NULL;
ALTER TABLE "user" ADD CONSTRAINT user_email_key UNIQUE (email);

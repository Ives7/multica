-- name: GetUser :one
SELECT * FROM "user"
WHERE id = $1;

-- name: UpsertUserByUnionID :one
-- Lark OAuth pipeline calls this once per callback. ON CONFLICT (union_id)
-- updates name/avatar/email/tenant_key from the latest user_info — these
-- can change in the Lark directory and we don't want stale copies. open_id
-- is also refreshed because it can rotate when a user is moved between
-- tenants. created_at is preserved by leaving it out of DO UPDATE.
INSERT INTO "user" (name, email, avatar_url, union_id, open_id, tenant_key)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (union_id) DO UPDATE SET
    name       = EXCLUDED.name,
    email      = EXCLUDED.email,
    avatar_url = EXCLUDED.avatar_url,
    open_id    = EXCLUDED.open_id,
    tenant_key = EXCLUDED.tenant_key,
    updated_at = now()
RETURNING *;

-- name: UpdateUser :one
UPDATE "user" SET
    name = COALESCE($2, name),
    avatar_url = COALESCE($3, avatar_url),
    language = COALESCE($4, language),
    updated_at = now()
WHERE id = $1
RETURNING *;

-- name: MarkUserOnboarded :one
UPDATE "user" SET
    onboarded_at = COALESCE(onboarded_at, now()),
    updated_at = now()
WHERE id = $1
RETURNING *;

-- name: PatchUserOnboarding :one
UPDATE "user" SET
    onboarding_questionnaire = COALESCE(sqlc.narg('questionnaire'), onboarding_questionnaire),
    updated_at = now()
WHERE id = sqlc.arg('id')
RETURNING *;

-- name: JoinCloudWaitlist :one
-- Records interest in cloud runtimes. Does NOT mark onboarding
-- complete — the user still has to pick a real path (CLI / Skip)
-- in Step 3. Repeating the call overwrites email + reason.
UPDATE "user" SET
    cloud_waitlist_email = $2,
    cloud_waitlist_reason = $3,
    updated_at = now()
WHERE id = $1
RETURNING *;

-- name: SetStarterContentState :one
-- Atomically transition starter_content_state. The handler is
-- responsible for checking the current value first (to decide between
-- "transition NULL -> imported and run the seeding" vs "already
-- decided, short-circuit"). Using COALESCE here would swallow the
-- transition, so this is a straight assignment.
UPDATE "user" SET
    starter_content_state = $2,
    updated_at = now()
WHERE id = $1
RETURNING *;

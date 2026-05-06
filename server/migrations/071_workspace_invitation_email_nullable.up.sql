-- Invitations no longer have a delivery channel coupled to the platform
-- (Resend SendInvitationEmail removed in this change). The invitee_email
-- column stays as informational metadata, but the inviter may also create
-- a link-only invitation and forward it manually via Lark — so the column
-- goes nullable. The "one pending invitation per workspace + email"
-- uniqueness constraint is also dropped: when the email is NULL we can't
-- enforce uniqueness on it, and link-only invites should always be free
-- to issue.

DROP INDEX IF EXISTS idx_invitation_unique_pending;
ALTER TABLE workspace_invitation ALTER COLUMN invitee_email DROP NOT NULL;

-- Re-create the uniqueness constraint scoped to non-NULL emails. Two
-- link-only invites (email IS NULL) can coexist; two pending email
-- invites with the same address still cannot.
CREATE UNIQUE INDEX idx_invitation_unique_pending_email
    ON workspace_invitation(workspace_id, invitee_email)
    WHERE status = 'pending' AND invitee_email IS NOT NULL;

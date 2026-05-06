DROP INDEX IF EXISTS idx_invitation_unique_pending_email;

-- Will fail if any pending row has NULL invitee_email. That is correct —
-- the operator must clean up link-only invitations before rolling back.
ALTER TABLE workspace_invitation ALTER COLUMN invitee_email SET NOT NULL;

CREATE UNIQUE INDEX idx_invitation_unique_pending
    ON workspace_invitation(workspace_id, invitee_email) WHERE status = 'pending';

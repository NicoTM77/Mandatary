-- +goose Up
-- Display labels for TOTP authenticators (pre-Phase-2 correction pass, finding 2). A label is a person's own name for
-- one of their registrations ("Phone", "Work laptop"); it is NOT part of the credential: it is not covered by any
-- verifier, envelope or assurance decision, authenticates nothing and is never read by an authentication path.
-- Security keys already keep theirs in webauthn_credentials.label. A TOTP authenticator without a row is unnamed and
-- shown under its default name. The row follows its authenticator's lifetime (a purged pending enrollment takes its
-- label with it), and a revoked authenticator keeps it as history.
CREATE TABLE totp_labels (
 authenticator_id TEXT PRIMARY KEY REFERENCES authenticators(id) ON DELETE CASCADE,
 label TEXT NOT NULL CHECK(length(label) BETWEEN 1 AND 80)
) STRICT;

-- +goose Down
DROP TABLE totp_labels;

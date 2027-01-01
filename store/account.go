package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

type privilege struct{ table, privileges string }

var (
	databaseName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
	accountName  = regexp.MustCompile(`^'[a-z][a-z0-9_]{0,31}'@'[0-9a-z./%:]{1,60}'$`)
)

// relayPrivileges is everything the separate relay process may do. It can check an
// item's revision but cannot read item ciphertext, wrapped keys, identities or email.
// A row lock on a device needs one column's UPDATE privilege: last_seen_at.
var relayPrivileges = []privilege{
	{"schema_migrations", "SELECT"},
	{"session_scopes", "SELECT, INSERT, UPDATE, DELETE"},
	{"users", "SELECT (id, state)"},
	{"native_sessions", "SELECT (session_digest, user_id, organization_id, client, device_id, revoked_at, expires_at)"},
	{"devices", "SELECT (id, organization_id, kind, trust_state, signing_public_key, hybrid_mldsa65_public_key), UPDATE (last_seen_at)"},
	{"action_requests", "SELECT, INSERT, UPDATE (state, decision_device_id, decision_nonce_digest, decision_payload_digest, decision_signature, decided_at)"},
	{"one_time_grants", "SELECT, INSERT, UPDATE (consumed_at, result_set, expires_at)"},
	{"vault_items", "SELECT (id, organization_id, revision, deleted)"},
	{"team_item_revisions", "SELECT"},
	{"device_push_tokens", "SELECT (device_id, organization_id, environment, token_ciphertext, token_digest)"},
	{"push_notification_outbox", "INSERT"},
	{"activity_chain_heads", "SELECT, INSERT, UPDATE (sequence, head_hash, updated_at)"},
	{"activity_events", "INSERT"},
}

// Grants returns the statements that an administrator runs once for the relay's
// account, written as 'name'@'host'.
func Grants(database, account string) (string, error) {
	if !databaseName.MatchString(database) || !accountName.MatchString(account) {
		return "", fmt.Errorf("database or account name is invalid")
	}
	var text strings.Builder
	for _, grant := range relayPrivileges {
		fmt.Fprintf(&text, "GRANT %s ON %s.%s TO %s;\n", grant.privileges, database, grant.table, account)
	}
	return text.String(), nil
}

// VerifyAccount refuses an account that can read what the relay must never see.
func VerifyAccount(ctx context.Context, pool *sql.DB) error {
	for _, query := range []string{`SELECT secret_envelope FROM vault_items LIMIT 0`, `SELECT wrapped_vault_key FROM vault_device_keys LIMIT 0`} {
		rows, err := pool.QueryContext(ctx, query)
		if err == nil {
			_ = rows.Close()
			return errors.New("relay database account has more access than the relay needs")
		}
		if number := errorNumber(err); number != 1142 && number != 1143 {
			return errors.New("check relay database account")
		}
	}
	return nil
}

// schemaVersion is the oldest c6s schema that this code can use.
const schemaVersion = 9

// VerifySchema refuses a database that lacks the tables and views used here.
func VerifySchema(ctx context.Context, pool *sql.DB) error {
	var version int
	if err := pool.QueryRowContext(ctx, `SELECT COALESCE(MAX(CAST(version AS UNSIGNED)), 0) FROM schema_migrations`).Scan(&version); err != nil {
		return errors.New("read database schema version")
	}
	if version < schemaVersion {
		return fmt.Errorf("database schema %d is older than the required %d", version, schemaVersion)
	}
	return nil
}

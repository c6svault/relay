package store

import (
	"bytes"
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"time"

	relay "github.com/c6svault/relay"
)

// Store keeps requests and grants, scoped to the principal's organization.
type Store struct{ pool *sql.DB }

// New uses a pool that the caller configured as Open does and still owns.
func New(pool *sql.DB) *Store { return &Store{pool: pool} }

func (s *Store) principalTransaction(ctx context.Context, principal relay.Principal) (*tx, error) {
	transaction, err := begin(ctx, s.pool)
	if err != nil {
		return nil, fmt.Errorf("begin principal transaction: %w", err)
	}
	if err := transaction.scope(ctx, scopes{userScope: principal.UserID, organizationScope: principal.OrganizationID}); err != nil {
		_ = transaction.Rollback(ctx)
		return nil, fmt.Errorf("scope principal transaction: %w", err)
	}
	return transaction, nil
}

func (s *Store) trustedDeviceTransaction(ctx context.Context, principal relay.Principal) (*tx, error) {
	if principal.DeviceID == "" || principal.NativeClient == "" {
		return nil, relay.ErrForbidden
	}
	transaction, err := s.principalTransaction(ctx, principal)
	if err != nil {
		return nil, err
	}
	var state string
	err = transaction.QueryRow(ctx, `SELECT trust_state FROM devices WHERE organization_id = $1 AND id = $2`,
		principal.OrganizationID, principal.DeviceID).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && state != "trusted") {
		_ = transaction.Rollback(ctx)
		return nil, relay.ErrForbidden
	}
	if err != nil {
		_ = transaction.Rollback(ctx)
		return nil, fmt.Errorf("verify trusted bound device: %w", err)
	}
	return transaction, nil
}

// AuthenticateNative resolves an unexpired native session of an active user.
func (s *Store) AuthenticateNative(ctx context.Context, digest [32]byte) (relay.Principal, error) {
	transaction, err := begin(ctx, s.pool)
	if err != nil {
		return relay.Principal{}, fmt.Errorf("begin native session lookup: %w", err)
	}
	defer transaction.Rollback(ctx)
	if err := transaction.scope(ctx, scopes{nativeSessionScope: digest[:]}); err != nil {
		return relay.Principal{}, fmt.Errorf("scope native session lookup: %w", err)
	}
	var principal relay.Principal
	err = transaction.QueryRow(ctx, `SELECT user_id, organization_id, client, coalesce(device_id, '') FROM native_sessions
        WHERE session_digest = $1 AND revoked_at IS NULL AND expires_at > SYSDATE(6)`, digest[:]).
		Scan(&principal.UserID, &principal.OrganizationID, &principal.NativeClient, &principal.DeviceID)
	if errors.Is(err, sql.ErrNoRows) {
		return relay.Principal{}, relay.ErrUnauthenticated
	}
	if err != nil {
		return relay.Principal{}, fmt.Errorf("look up native session: %w", err)
	}
	if err := transaction.scope(ctx, scopes{userScope: principal.UserID}); err != nil {
		return relay.Principal{}, fmt.Errorf("scope native session user: %w", err)
	}
	var state string
	if err := transaction.QueryRow(ctx, `SELECT state FROM users WHERE id = $1`, principal.UserID).Scan(&state); err != nil {
		return relay.Principal{}, fmt.Errorf("load native principal: %w", err)
	}
	if state != "active" {
		return relay.Principal{}, relay.ErrUnauthenticated
	}
	return principal, nil
}

const requestColumns = `id, organization_id, source_device_id, intent_envelope, intent_digest, state,
       issued_at, expires_at, decision_device_id, decided_at, created_at,
       idempotency_digest, payload_digest, execution_ttl_seconds`

const qualifiedRequestColumns = `a.id, a.organization_id, a.source_device_id, a.intent_envelope, a.intent_digest, a.state,
       a.issued_at, a.expires_at, a.decision_device_id, a.decided_at, a.created_at,
       a.idempotency_digest, a.payload_digest, a.execution_ttl_seconds`

func (s *Store) Create(ctx context.Context, principal relay.Principal, input relay.Request) (relay.Request, bool, error) {
	transaction, err := s.trustedDeviceTransaction(ctx, principal)
	if err != nil {
		return relay.Request{}, false, err
	}
	defer transaction.Rollback(ctx)
	// Serialize creates for one source device so concurrent requests cannot race
	// past either idempotency lookup or the bounded creation checks below.
	if err := transaction.QueryRow(ctx, `SELECT id FROM devices WHERE organization_id = $1 AND id = $2 FOR UPDATE`,
		principal.OrganizationID, principal.DeviceID).Scan(new(string)); err != nil {
		return relay.Request{}, false, fmt.Errorf("lock action request source: %w", err)
	}
	var existing relay.Request
	err = scanRequest(transaction.QueryRow(ctx, `SELECT `+requestColumns+` FROM action_requests
        WHERE organization_id = $1 AND idempotency_digest = $2`, principal.OrganizationID, input.IdempotencyDigest[:]), &existing)
	if err == nil {
		if subtle.ConstantTimeCompare(existing.PayloadDigest[:], input.PayloadDigest[:]) != 1 {
			return relay.Request{}, false, relay.ErrConflict
		}
		if err := loadRequestGrantState(ctx, transaction, principal, &existing); err != nil {
			return relay.Request{}, false, err
		}
		if err := transaction.Commit(ctx); err != nil {
			return relay.Request{}, false, fmt.Errorf("commit repeated action request: %w", err)
		}
		return existing, false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return relay.Request{}, false, fmt.Errorf("find repeated action request: %w", err)
	}
	var recent, pending int
	if err := transaction.QueryRow(ctx, `SELECT
		count(CASE WHEN created_at > SYSDATE(6) - INTERVAL 1 MINUTE THEN 1 END),
		count(CASE WHEN state = 'pending' AND expires_at > SYSDATE(6) THEN 1 END)
		FROM action_requests WHERE organization_id = $1 AND source_device_id = $2`,
		principal.OrganizationID, principal.DeviceID).Scan(&recent, &pending); err != nil {
		return relay.Request{}, false, fmt.Errorf("check action request rate: %w", err)
	}
	if recent >= 10 || pending >= 20 {
		return relay.Request{}, false, relay.ErrLimited
	}
	var created relay.Request
	err = scanRequest(transaction.returning(ctx, `
        INSERT INTO action_requests (
            id, organization_id, source_device_id, intent_envelope, intent_digest, state,
            issued_at, expires_at, idempotency_digest, payload_digest, created_at, execution_ttl_seconds
        ) VALUES ($1, $2, $3, $4, $5, 'pending', $6, $7, $8, $9, SYSDATE(6), $10)`,
		[]any{input.ID, principal.OrganizationID, principal.DeviceID, input.IntentEnvelope, input.IntentDigest[:],
			input.IssuedAt, input.ExpiresAt, input.IdempotencyDigest[:], input.PayloadDigest[:], effectiveExecutionTTL(input.ExecutionTTLSeconds)},
		`SELECT `+requestColumns+` FROM action_requests WHERE organization_id = $1 AND id = $2`, principal.OrganizationID, input.ID), &created)
	if err != nil {
		return relay.Request{}, false, fmt.Errorf("create opaque action request: %w", err)
	}
	if err := transaction.scope(ctx, scopes{pushWorkerScope: true}); err != nil {
		return relay.Request{}, false, fmt.Errorf("scope push notification enqueue: %w", err)
	}
	if _, err := transaction.Exec(ctx, `INSERT INTO push_notification_outbox
        (event_id,event_kind,target_id,request_id,device_id,organization_id,environment,token_ciphertext,token_digest,badge,expires_at,created_at,available_at)
        SELECT $1,'action_request_created',$1,$1,t.device_id,t.organization_id,t.environment,t.token_ciphertext,t.token_digest,
          LEAST(10000,(SELECT count(*) FROM action_requests a WHERE a.organization_id=$2 AND a.state='pending' AND a.expires_at>SYSDATE(6))),
          $3,SYSDATE(6),SYSDATE(6)
        FROM device_push_tokens t JOIN devices d ON d.id=t.device_id
        WHERE t.organization_id=$2 AND d.kind IN ('ios','android') AND d.trust_state='trusted'`, created.ID, principal.OrganizationID, created.ExpiresAt); err != nil {
		return relay.Request{}, false, fmt.Errorf("enqueue push notification: %w", err)
	}
	if err := appendActivity(ctx, transaction, principal.OrganizationID, relay.Activity{
		Type: "request_created", Result: "succeeded", ActorDeviceID: &principal.DeviceID,
		SourceDeviceID: &principal.DeviceID, RequestID: &created.ID,
	}); err != nil {
		return relay.Request{}, false, err
	}
	if err := transaction.Commit(ctx); err != nil {
		return relay.Request{}, false, fmt.Errorf("commit opaque action request: %w", err)
	}
	return created, true, nil
}

func (s *Store) List(ctx context.Context, principal relay.Principal, state relay.State, limit int) ([]relay.Request, error) {
	transaction, err := s.trustedDeviceTransaction(ctx, principal)
	if err != nil {
		return nil, err
	}
	defer transaction.Rollback(ctx)
	if err := expireRequests(ctx, transaction, principal.OrganizationID); err != nil {
		return nil, err
	}
	query := `SELECT ` + qualifiedRequestColumns + `,
	       CASE
	         WHEN g.request_id IS NULL THEN 'none'
	         WHEN g.consumed_at IS NOT NULL THEN 'consumed'
	         WHEN g.expires_at <= SYSDATE(6) THEN 'expired'
	         ELSE 'available'
	       END
	    FROM action_requests a
	    LEFT JOIN one_time_grants g
	      ON g.organization_id = a.organization_id
	     AND g.request_id = a.id
	     AND g.source_device_id = a.source_device_id
	    WHERE a.organization_id = $1`
	arguments := []any{principal.OrganizationID}
	if principal.NativeClient == "cli" {
		query += ` AND a.source_device_id = $2`
		arguments = append(arguments, principal.DeviceID)
	}
	if state != "" {
		query += fmt.Sprintf(" AND a.state = $%d", len(arguments)+1)
		arguments = append(arguments, string(state))
	}
	query += fmt.Sprintf(" ORDER BY a.created_at DESC, a.id DESC LIMIT $%d", len(arguments)+1)
	arguments = append(arguments, limit)
	rows, err := transaction.Query(ctx, query, arguments...)
	if err != nil {
		return nil, fmt.Errorf("list action requests: %w", err)
	}
	defer rows.Close()
	var requests []relay.Request
	for rows.Next() {
		var request relay.Request
		if err := scanRequestWithGrantState(rows, &request); err != nil {
			return nil, fmt.Errorf("scan action request: %w", err)
		}
		requests = append(requests, request)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("collect action requests: %w", err)
	}
	if err := transaction.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit action request list: %w", err)
	}
	return requests, nil
}

// expireRequests closes the requests whose time is over and erases expired
// results. An UPDATE that searches by organization locks the index entry before
// the row, and a decision locks them the other way round, so the two deadlock.
// Plain reads find the rows, and each change then locks its row first.
func expireRequests(ctx context.Context, transaction *tx, organizationID string) error {
	for _, step := range []struct{ find, change, failure string }{
		{`SELECT id FROM action_requests
        WHERE organization_id = $1 AND state = 'pending' AND expires_at <= SYSDATE(6) ORDER BY id`,
			`UPDATE action_requests SET state = 'expired'
        WHERE organization_id = $1 AND id = $2 AND state = 'pending' AND expires_at <= SYSDATE(6)`,
			"expire stale action requests"},
		{`SELECT request_id FROM one_time_grants
        WHERE organization_id = $1 AND result_set IS NOT NULL AND expires_at <= SYSDATE(6) ORDER BY request_id`,
			`UPDATE one_time_grants SET result_set = NULL
        WHERE organization_id = $1 AND request_id = $2 AND result_set IS NOT NULL AND expires_at <= SYSDATE(6)`,
			"erase expired sealed results"},
	} {
		rows, err := transaction.Query(ctx, step.find, organizationID)
		if err != nil {
			return fmt.Errorf("%s: %w", step.failure, err)
		}
		ids, err := collect(rows, scanID)
		if err != nil {
			return fmt.Errorf("%s: %w", step.failure, err)
		}
		for _, id := range ids {
			if _, err := transaction.Exec(ctx, step.change, organizationID, id); err != nil {
				return fmt.Errorf("%s: %w", step.failure, err)
			}
		}
	}
	return nil
}

func (s *Store) DecisionContext(ctx context.Context, principal relay.Principal, requestID string) (relay.Request, []byte, error) {
	transaction, err := s.trustedDeviceTransaction(ctx, principal)
	if err != nil {
		return relay.Request{}, nil, err
	}
	defer transaction.Rollback(ctx)
	var request relay.Request
	err = scanRequest(transaction.QueryRow(ctx, `SELECT `+requestColumns+` FROM action_requests
        WHERE organization_id = $1 AND id = $2`, principal.OrganizationID, requestID), &request)
	if errors.Is(err, sql.ErrNoRows) {
		return relay.Request{}, nil, relay.ErrNotFound
	}
	if err != nil {
		return relay.Request{}, nil, fmt.Errorf("get action request decision context: %w", err)
	}
	var key []byte
	err = transaction.QueryRow(ctx, `SELECT signing_public_key FROM devices
        WHERE organization_id = $1 AND id = $2 AND trust_state = 'trusted'`, principal.OrganizationID, principal.DeviceID).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return relay.Request{}, nil, relay.ErrForbidden
	}
	if err != nil {
		return relay.Request{}, nil, fmt.Errorf("get request approver key: %w", err)
	}
	if err := transaction.Commit(ctx); err != nil {
		return relay.Request{}, nil, fmt.Errorf("commit request decision context: %w", err)
	}
	return request, key, nil
}

// ApproverMLDSAKey is called only while hybrid device keys are enabled.
func (s *Store) ApproverMLDSAKey(ctx context.Context, principal relay.Principal) ([]byte, error) {
	transaction, err := s.trustedDeviceTransaction(ctx, principal)
	if err != nil {
		return nil, err
	}
	defer transaction.Rollback(ctx)
	var key []byte
	if err := transaction.QueryRow(ctx, `SELECT hybrid_mldsa65_public_key FROM devices
        WHERE organization_id = $1 AND id = $2`, principal.OrganizationID, principal.DeviceID).Scan(&key); err != nil {
		return nil, fmt.Errorf("get request approver ML-DSA key: %w", err)
	}
	return key, transaction.Commit(ctx)
}

// lockDecisionDevices binds both native participants before the request row.
// Revocation locks its device before requests/grants. A deterministic order and
// NOWAIT avoid a decision waiting on a concurrent bulk device writer while
// holding the other device.
func lockDecisionDevices(ctx context.Context, tx *tx, principal relay.Principal, decision relay.Decision) ([]byte, error) {
	if !relay.IsPhone(principal.NativeClient) || principal.DeviceID != decision.ApproverDeviceID ||
		principal.DeviceID == "" || decision.SourceDeviceID == "" || principal.DeviceID == decision.SourceDeviceID {
		return nil, relay.ErrForbidden
	}
	ids := []string{principal.DeviceID, decision.SourceDeviceID}
	if ids[0] > ids[1] {
		ids[0], ids[1] = ids[1], ids[0]
	}
	var approverKey []byte
	for _, id := range ids {
		var state, kind string
		var key []byte
		err := tx.QueryRow(ctx, `SELECT trust_state, kind, signing_public_key FROM devices
			WHERE organization_id=$1 AND id=$2 FOR UPDATE NOWAIT`, principal.OrganizationID, id).Scan(&state, &kind, &key)
		if isBusy(err) {
			return nil, relay.ErrConflict
		}
		if errors.Is(err, sql.ErrNoRows) {
			return nil, relay.ErrForbidden
		}
		if err != nil {
			return nil, fmt.Errorf("lock action decision device: %w", err)
		}
		if state != "trusted" || (id == principal.DeviceID && !relay.IsPhone(kind)) || (id == decision.SourceDeviceID && kind != "cli") {
			return nil, relay.ErrForbidden
		}
		if id == principal.DeviceID {
			approverKey = key
		}
	}
	return approverKey, nil
}

func (s *Store) Decide(ctx context.Context, principal relay.Principal, decision relay.Decision) (relay.Request, *relay.Grant, error) {
	transaction, err := s.principalTransaction(ctx, principal)
	if err != nil {
		return relay.Request{}, nil, err
	}
	defer transaction.Rollback(ctx)
	key, err := lockDecisionDevices(ctx, transaction, principal, decision)
	if err != nil {
		return relay.Request{}, nil, err
	}
	var request relay.Request
	err = scanRequest(transaction.QueryRow(ctx, `SELECT `+requestColumns+` FROM action_requests
        WHERE organization_id = $1 AND id = $2 FOR UPDATE`, principal.OrganizationID, decision.RequestID), &request)
	if errors.Is(err, sql.ErrNoRows) {
		return relay.Request{}, nil, relay.ErrNotFound
	}
	if err != nil {
		return relay.Request{}, nil, fmt.Errorf("lock action request decision: %w", err)
	}
	if err := relay.ValidateLockedDecision(principal, request, decision, key, time.Now().UTC()); err != nil {
		return relay.Request{}, nil, err
	}
	if request.State != relay.Pending {
		var storedDigest []byte
		err := transaction.QueryRow(ctx, `SELECT decision_payload_digest FROM action_requests
            WHERE organization_id = $1 AND id = $2`, principal.OrganizationID, decision.RequestID).Scan(&storedDigest)
		if err != nil || !bytes.Equal(storedDigest, decision.PayloadDigest[:]) {
			return relay.Request{}, nil, relay.ErrConflict
		}
		grant, err := loadGrant(ctx, transaction, principal, decision.RequestID, decision.SourceDeviceID)
		if errors.Is(err, sql.ErrNoRows) && (request.State == relay.Rejected || decision.ReportsItemChanges()) {
			request.GrantState = relay.GrantNone
			return request, nil, transaction.Commit(ctx)
		}
		if err != nil {
			return relay.Request{}, nil, err
		}
		request.GrantState = grantLifecycleState(grant, time.Now().UTC())
		return request, &grant, transaction.Commit(ctx)
	}
	if !request.ExpiresAt.After(time.Now().UTC()) {
		return relay.Request{}, nil, relay.ErrExpired
	}
	itemChanges := decision.ReportsItemChanges()
	if itemChanges {
		set, err := relay.ParseResultSet(decision.ResultSet)
		if err != nil {
			return relay.Request{}, nil, err
		}
		if err := requirePersonalSources(ctx, transaction, principal, set.Sources); err != nil {
			return relay.Request{}, nil, err
		}
	}
	decidedAt := time.Now().UTC()
	err = scanRequest(transaction.returning(ctx, `UPDATE action_requests SET
        state = $3, decision_device_id = $4, decision_nonce_digest = $5,
        decision_payload_digest = $6, decision_signature = $7, decided_at = $8
        WHERE organization_id = $1 AND id = $2 AND state = 'pending'`,
		[]any{principal.OrganizationID, decision.RequestID, string(decision.Decision), principal.DeviceID,
			decision.NonceDigest[:], decision.PayloadDigest[:], decision.Signature, decidedAt},
		`SELECT `+requestColumns+` FROM action_requests WHERE organization_id = $1 AND id = $2`, principal.OrganizationID, decision.RequestID), &request)
	if err != nil {
		return relay.Request{}, nil, fmt.Errorf("record signed action decision: %w", err)
	}
	var grant *relay.Grant
	if decision.Decision == relay.Approved && !itemChanges {
		created := relay.Grant{RequestID: decision.RequestID, Token: append([]byte(nil), decision.GrantToken...), ExpiresAt: decision.ExpiresAt.UTC()}
		if _, err := transaction.Exec(ctx, `INSERT INTO one_time_grants (
            request_id, organization_id, source_device_id, token, token_digest, expires_at, created_at, result_set
        ) VALUES ($1, $2, $3, $4, $5, $6, SYSDATE(6), $7)`,
			decision.RequestID, principal.OrganizationID, decision.SourceDeviceID, decision.GrantToken,
			decision.GrantDigest[:], created.ExpiresAt, decision.ResultSet); err != nil {
			return relay.Request{}, nil, fmt.Errorf("create one-time grant: %w", err)
		}
		grant = &created
		request.GrantState = relay.GrantAvailable
	} else {
		request.GrantState = relay.GrantNone
	}
	eventType := "decision_rejected"
	if decision.Decision == relay.Approved {
		eventType = "decision_approved"
	}
	if err := appendActivity(ctx, transaction, principal.OrganizationID, relay.Activity{
		Type: eventType, Result: "succeeded", ActorDeviceID: &principal.DeviceID,
		SourceDeviceID: &decision.SourceDeviceID, ApproverDeviceID: &principal.DeviceID,
		RequestID: &decision.RequestID,
	}); err != nil {
		return relay.Request{}, nil, err
	}
	if err := transaction.Commit(ctx); err != nil {
		return relay.Request{}, nil, fmt.Errorf("commit signed action decision: %w", err)
	}
	return request, grant, nil
}

func (s *Store) Grant(ctx context.Context, principal relay.Principal, requestID string) (relay.Grant, error) {
	transaction, err := s.trustedDeviceTransaction(ctx, principal)
	if err != nil {
		return relay.Grant{}, err
	}
	defer transaction.Rollback(ctx)
	grant, err := loadGrant(ctx, transaction, principal, requestID, principal.DeviceID)
	if errors.Is(err, sql.ErrNoRows) {
		return relay.Grant{}, relay.ErrNotFound
	}
	if err != nil {
		return relay.Grant{}, err
	}
	if grant.ConsumedAt != nil {
		return relay.Grant{}, relay.ErrConsumed
	}
	if !grant.ExpiresAt.After(time.Now().UTC()) {
		return relay.Grant{}, relay.ErrExpired
	}
	if err := describeSealedGrant(ctx, transaction, principal, &grant); err != nil {
		return relay.Grant{}, err
	}
	if err := transaction.Commit(ctx); err != nil {
		return relay.Grant{}, fmt.Errorf("commit one-time grant read: %w", err)
	}
	return grant, nil
}

func (s *Store) Consume(ctx context.Context, principal relay.Principal, requestID string, digest [32]byte, now time.Time) (relay.Grant, error) {
	transaction, err := s.trustedDeviceTransaction(ctx, principal)
	if err != nil {
		return relay.Grant{}, err
	}
	defer transaction.Rollback(ctx)
	var grant relay.Grant
	var storedDigest, resultSet []byte
	err = transaction.QueryRow(ctx, `SELECT request_id, token, token_digest, expires_at, consumed_at, result_set
        FROM one_time_grants WHERE organization_id = $1 AND request_id = $2 AND source_device_id = $3 FOR UPDATE`,
		principal.OrganizationID, requestID, principal.DeviceID).Scan(&grant.RequestID, &grant.Token, &storedDigest, &grant.ExpiresAt, &grant.ConsumedAt, &resultSet)
	if errors.Is(err, sql.ErrNoRows) {
		return relay.Grant{}, relay.ErrNotFound
	}
	if err != nil {
		return relay.Grant{}, fmt.Errorf("lock one-time grant: %w", err)
	}
	if subtle.ConstantTimeCompare(storedDigest, digest[:]) != 1 {
		return relay.Grant{}, relay.ErrForbidden
	}
	if grant.ConsumedAt != nil {
		return relay.Grant{}, relay.ErrConsumed
	}
	if !grant.ExpiresAt.After(now) {
		return relay.Grant{}, relay.ErrExpired
	}
	// The service timestamp predates the transaction and may be stale after
	// FOR UPDATE waits. Sample the database clock at the locked transition,
	// use that same instant for the expiry predicate and durable timestamp,
	// and retain the caller timestamp above as an additional conservative bound.
	consumedAt, err := databaseClock(ctx, transaction)
	if err != nil {
		return relay.Grant{}, err
	}
	if !grant.ExpiresAt.After(consumedAt) {
		return relay.Grant{}, relay.ErrExpired
	}
	if _, err := transaction.Exec(ctx, `UPDATE one_time_grants SET consumed_at = $4, result_set = NULL
        WHERE organization_id = $1 AND request_id = $2 AND source_device_id = $3`,
		principal.OrganizationID, requestID, principal.DeviceID, consumedAt); err != nil {
		return relay.Grant{}, fmt.Errorf("consume one-time grant: %w", err)
	}
	grant.ConsumedAt = &consumedAt
	// The erased bytes were read under this row lock. A stale source or missing
	// slot rolls back the consumption, so a refused release costs no approval.
	grant.Delivery, err = releaseSealedResult(ctx, transaction, principal, resultSet, relay.ResultOneExecution, consumedAt)
	if err != nil {
		return relay.Grant{}, err
	}
	grant.ServerTime = &consumedAt
	if err := appendActivity(ctx, transaction, principal.OrganizationID, relay.Activity{
		Type: "grant_consumed", Result: "succeeded", ActorDeviceID: &principal.DeviceID,
		SourceDeviceID: &principal.DeviceID, RequestID: &requestID,
	}); err != nil {
		return relay.Grant{}, err
	}
	if err := transaction.Commit(ctx); err != nil {
		return relay.Grant{}, fmt.Errorf("commit one-time grant consumption: %w", err)
	}
	return grant, nil
}

// ReadOTP releases only the slot containing the database clock. It never
// changes the session, so retries neither extend nor use it up.
func (s *Store) ReadOTP(ctx context.Context, principal relay.Principal, requestID string, digest [32]byte) (relay.Grant, error) {
	transaction, err := s.trustedDeviceTransaction(ctx, principal)
	if err != nil {
		return relay.Grant{}, err
	}
	defer transaction.Rollback(ctx)
	var grant relay.Grant
	var storedDigest, resultSet []byte
	// The share lock orders this release against ending the session.
	err = transaction.QueryRow(ctx, `SELECT request_id, token, token_digest, expires_at, consumed_at, result_set
        FROM one_time_grants WHERE organization_id = $1 AND request_id = $2 AND source_device_id = $3 FOR SHARE`,
		principal.OrganizationID, requestID, principal.DeviceID).Scan(&grant.RequestID, &grant.Token, &storedDigest, &grant.ExpiresAt, &grant.ConsumedAt, &resultSet)
	if errors.Is(err, sql.ErrNoRows) {
		return relay.Grant{}, relay.ErrNotFound
	}
	if err != nil {
		return relay.Grant{}, fmt.Errorf("lock OTP session: %w", err)
	}
	if subtle.ConstantTimeCompare(storedDigest, digest[:]) != 1 {
		return relay.Grant{}, relay.ErrForbidden
	}
	if grant.ConsumedAt != nil {
		return relay.Grant{}, relay.ErrConsumed
	}
	now, err := databaseClock(ctx, transaction)
	if err != nil {
		return relay.Grant{}, err
	}
	if !grant.ExpiresAt.After(now) || len(resultSet) == 0 {
		return relay.Grant{}, relay.ErrExpired
	}
	grant.ServerTime = &now
	grant.Delivery, err = releaseSealedResult(ctx, transaction, principal, resultSet, relay.ResultOTPSession, now)
	if err != nil {
		return relay.Grant{}, err
	}
	if err := transaction.Commit(ctx); err != nil {
		return relay.Grant{}, fmt.Errorf("commit OTP session read: %w", err)
	}
	return grant, nil
}

// EndGrant closes an unused grant at the database clock and erases its result.
// Repeating it after the grant already ended succeeds without another change.
func (s *Store) EndGrant(ctx context.Context, principal relay.Principal, requestID string) error {
	transaction, err := s.trustedDeviceTransaction(ctx, principal)
	if err != nil {
		return err
	}
	defer transaction.Rollback(ctx)
	source := principal.DeviceID
	if relay.IsPhone(principal.NativeClient) {
		source = ""
	}
	result, err := transaction.Exec(ctx, `UPDATE one_time_grants
        SET expires_at = LEAST(expires_at, SYSDATE(6)), result_set = NULL
        WHERE organization_id = $1 AND request_id = $2 AND ($3 = '' OR source_device_id = $3)`,
		principal.OrganizationID, requestID, source)
	if err != nil {
		return fmt.Errorf("end approved grant: %w", err)
	}
	if result.RowsAffected() != 1 {
		return relay.ErrNotFound
	}
	if err := transaction.Commit(ctx); err != nil {
		return fmt.Errorf("commit ended grant: %w", err)
	}
	return nil
}

// describeSealedGrant adds release timing for an OTP-bearing request without
// disclosing any ciphertext.
func describeSealedGrant(ctx context.Context, transaction *tx, principal relay.Principal, grant *relay.Grant) error {
	var resultSet []byte
	if err := transaction.QueryRow(ctx, `SELECT result_set FROM one_time_grants
        WHERE organization_id = $1 AND request_id = $2`, principal.OrganizationID, grant.RequestID).Scan(&resultSet); err != nil {
		return fmt.Errorf("read sealed grant timing: %w", err)
	}
	set, err := relay.ParseResultSet(resultSet)
	if err != nil {
		return errors.New("stored sealed result is invalid")
	}
	now, err := databaseClock(ctx, transaction)
	if err != nil {
		return err
	}
	packets, err := set.CurrentPackets(now)
	if err != nil {
		return err
	}
	grant.ServerTime = &now
	for index := range packets {
		if grant.OTPSlotEndsAt == nil || packets[index].SlotEnd.Before(*grant.OTPSlotEndsAt) {
			grant.OTPSlotEndsAt = &packets[index].SlotEnd
		}
	}
	return nil
}

// releaseSealedResult rechecks the mode, every source revision and the current
// slot.
func releaseSealedResult(ctx context.Context, transaction *tx, principal relay.Principal, resultSet []byte, mode relay.ResultMode, now time.Time) (*relay.Delivery, error) {
	set, err := relay.ParseResultSet(resultSet)
	if err != nil {
		return nil, errors.New("stored sealed result is invalid")
	}
	if set.Mode != mode {
		return nil, relay.ErrConflict
	}
	if err := requireCurrentSources(ctx, transaction, principal, set.Sources); err != nil {
		return nil, err
	}
	packets, err := set.CurrentPackets(now)
	if err != nil {
		return nil, err
	}
	return &relay.Delivery{Sealed: set.Sealed, Packets: packets}, nil
}

const personalSource = `EXISTS (SELECT 1 FROM vault_items WHERE organization_id = $1 AND id = $2 AND revision = $3 AND NOT deleted)`

// requirePersonalSources checks items that the approver wrote in the Personal vault.
func requirePersonalSources(ctx context.Context, transaction *tx, principal relay.Principal, sources []relay.ResultSource) error {
	return requireSources(ctx, transaction, principal, sources, `SELECT `+personalSource)
}

// requireCurrentSources also accepts an item of a team's vault that the caller can open
// now (RFC 0031), so ending that access stops the release as well.
func requireCurrentSources(ctx context.Context, transaction *tx, principal relay.Principal, sources []relay.ResultSource) error {
	return requireSources(ctx, transaction, principal, sources, `SELECT `+personalSource+` OR EXISTS (SELECT 1 FROM team_item_revisions WHERE item_id = $2 AND revision = $3)`)
}

func requireSources(ctx context.Context, transaction *tx, principal relay.Principal, sources []relay.ResultSource, query string) error {
	for _, source := range sources {
		var current bool
		if err := transaction.QueryRow(ctx, query, principal.OrganizationID, source.ItemID, source.Revision).Scan(&current); err != nil {
			return fmt.Errorf("recheck sealed source revision: %w", err)
		}
		if !current {
			return relay.ErrConflict
		}
	}
	return nil
}

func effectiveExecutionTTL(value int64) int64 {
	if value == 0 {
		return 900
	}
	return value
}

func scanRequest(row scanner, target *relay.Request) error {
	target.GrantState = relay.GrantNone
	return scanRequestValues(row, target, false)
}

func scanRequestWithGrantState(row scanner, target *relay.Request) error {
	return scanRequestValues(row, target, true)
}

func scanRequestValues(row scanner, target *relay.Request, includeGrantState bool) error {
	var intentDigest, idempotencyDigest, payloadDigest []byte
	targets := []any{
		&target.ID, &target.OrganizationID, &target.SourceDeviceID, &target.IntentEnvelope, &intentDigest, &target.State,
		&target.IssuedAt, &target.ExpiresAt, &target.DecisionDeviceID, &target.DecidedAt, &target.CreatedAt,
		&idempotencyDigest, &payloadDigest, &target.ExecutionTTLSeconds,
	}
	if includeGrantState {
		targets = append(targets, &target.GrantState)
	}
	err := row.Scan(targets...)
	if err != nil {
		return err
	}
	if len(intentDigest) != 32 || len(idempotencyDigest) != 32 || len(payloadDigest) != 32 {
		return errors.New("invalid action request digest")
	}
	copy(target.IntentDigest[:], intentDigest)
	copy(target.IdempotencyDigest[:], idempotencyDigest)
	copy(target.PayloadDigest[:], payloadDigest)
	return nil
}

func loadRequestGrantState(ctx context.Context, transaction *tx, principal relay.Principal, request *relay.Request) error {
	grant, err := loadGrant(ctx, transaction, principal, request.ID, request.SourceDeviceID)
	if errors.Is(err, sql.ErrNoRows) {
		request.GrantState = relay.GrantNone
		return nil
	}
	if err != nil {
		return fmt.Errorf("load action request grant state: %w", err)
	}
	request.GrantState = grantLifecycleState(grant, time.Now().UTC())
	return nil
}

func grantLifecycleState(grant relay.Grant, now time.Time) relay.GrantState {
	if grant.ConsumedAt != nil {
		return relay.GrantConsumed
	}
	if !grant.ExpiresAt.After(now) {
		return relay.GrantExpired
	}
	return relay.GrantAvailable
}

func loadGrant(ctx context.Context, transaction *tx, principal relay.Principal, requestID, sourceDeviceID string) (relay.Grant, error) {
	var grant relay.Grant
	err := transaction.QueryRow(ctx, `SELECT request_id, token, expires_at, consumed_at FROM one_time_grants
        WHERE organization_id = $1 AND request_id = $2 AND source_device_id = $3`,
		principal.OrganizationID, requestID, sourceDeviceID).Scan(&grant.RequestID, &grant.Token, &grant.ExpiresAt, &grant.ConsumedAt)
	return grant, err
}

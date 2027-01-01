package relay

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math/big"
	"testing"
	"time"
)

// These fixtures contain no customer data. Time edges are explicit, so replaying
// the campaign does not depend on the host clock or on sleeps.
func TestSecurityCampaignRequestClock(t *testing.T) {
	now := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	principal := Principal{UserID: "usr_01ARZ3NDEKTSV4RRFFQ69G5FAV", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV", DeviceID: "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV", NativeClient: "cli"}
	for _, c := range []struct {
		name           string
		issued, expiry time.Duration
		valid          bool
	}{
		{"oldest_allowed", -time.Minute, time.Minute, true},
		{"too_old", -time.Minute - time.Nanosecond, time.Minute, false},
		{"future_limit", 30 * time.Second, time.Minute, true},
		{"future_outside", 30*time.Second + time.Nanosecond, time.Minute, false},
		{"expiry_equal", 0, 0, false},
		{"expiry_before", 0, -time.Nanosecond, false},
		{"lifetime_limit", 0, 24 * time.Hour, true},
		{"lifetime_outside", 0, 24*time.Hour + time.Nanosecond, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			store := &memoryStore{}
			service := NewServiceForTest(store, bytes.NewReader(nil), func() time.Time { return now })
			envelope := append([]byte(intentDomain), bytes.Repeat([]byte{2}, 28)...)
			_, created, err := service.Create(context.Background(), principal, "req_01ARZ3NDEKTSV4RRFFQ69G5FAV", "synthetic-request-clock", envelope, now.Add(c.issued), now.Add(c.expiry))
			if c.valid {
				if err != nil || !created {
					t.Fatal("allowed request clock boundary rejected")
				}
			} else if !errors.Is(err, ErrInvalid) || store.request.ID != "" {
				t.Fatal("invalid request clock boundary reached store")
			}
		})
	}
}

func campaignDecision(t *testing.T, now time.Time) (*memoryStore, Decision, Principal, *ecdsa.PrivateKey) {
	t.Helper()
	curve := elliptic.P256()
	x, y := curve.ScalarBaseMult([]byte{7})
	key := &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: curve, X: x, Y: y}, D: big.NewInt(7)}
	store := &memoryStore{request: Request{ID: "req_01ARZ3NDEKTSV4RRFFQ69G5FAV", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV", SourceDeviceID: "dev_01ARZ3NDEKTSV4RRFFQ69G5FAA", IntentDigest: sha256.Sum256([]byte("synthetic intent")), State: Pending, GrantState: GrantNone, ExpiresAt: now.Add(10 * time.Minute)}, key: elliptic.Marshal(curve, x, y)}
	decision := Decision{RequestID: store.request.ID, SourceDeviceID: store.request.SourceDeviceID, ApproverDeviceID: "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV", Decision: Approved, IntentDigest: store.request.IntentDigest, ApprovalNonce: bytes.Repeat([]byte{4}, 32), IssuedAt: now, ExpiresAt: now.Add(time.Minute), ResultSet: executionResult()}
	principal := Principal{OrganizationID: store.request.OrganizationID, DeviceID: decision.ApproverDeviceID, NativeClient: "ios"}
	return store, decision, principal, key
}

func campaignSign(t *testing.T, key *ecdsa.PrivateKey, org string, decision *Decision) {
	t.Helper()
	digest := sha256.Sum256(DecisionPayload(org, *decision))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal("sign synthetic decision")
	}
	decision.Signature = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
}

func TestSecurityCampaignDecisionClock(t *testing.T) {
	now := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name                          string
		issued, expiry, requestExpiry time.Duration
		want                          error
	}{
		{"future_limit", 30 * time.Second, time.Minute, 10 * time.Minute, nil},
		{"future_outside", 30*time.Second + time.Nanosecond, time.Minute, 10 * time.Minute, ErrInvalid},
		{"old_outside", -2*time.Minute - time.Nanosecond, time.Nanosecond, 10 * time.Minute, ErrInvalid},
		{"old_with_live_expiry", -2*time.Minute + time.Second, time.Second, 10 * time.Minute, nil},
		{"fractional_signed_times", -2*time.Minute + time.Nanosecond, time.Nanosecond, 10 * time.Minute, ErrInvalid},
		{"expiry_equal", 0, 0, 10 * time.Minute, ErrInvalid},
		{"lifetime_limit", 0, 2 * time.Minute, 10 * time.Minute, nil},
		{"lifetime_outside", 0, 2*time.Minute + time.Nanosecond, 10 * time.Minute, ErrInvalid},
		{"request_expiry_equal", 0, time.Minute, 0, ErrConflict},
	} {
		t.Run(c.name, func(t *testing.T) {
			store, decision, principal, key := campaignDecision(t, now)
			decision.IssuedAt = now.Add(c.issued)
			decision.ExpiresAt = now.Add(c.expiry)
			store.request.ExpiresAt = now.Add(c.requestExpiry)
			campaignSign(t, key, principal.OrganizationID, &decision)
			service := NewServiceForTest(store, bytes.NewReader(bytes.Repeat([]byte{8}, 32)), func() time.Time { return now })
			_, grant, err := service.Decide(context.Background(), principal, decision)
			if !errors.Is(err, c.want) {
				t.Fatal("decision clock result differs from contract")
			}
			if c.want != nil && (grant != nil || store.decision.RequestID != "") {
				t.Fatal("rejected decision issued or persisted grant")
			}
			if c.want == nil && (grant == nil || len(grant.Token) != 32) {
				t.Fatal("allowed decision missing grant")
			}
		})
	}
}

func TestSecurityCampaignDecisionInterruptedReplay(t *testing.T) {
	now := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	store, decision, principal, key := campaignDecision(t, now)
	campaignSign(t, key, principal.OrganizationID, &decision)
	interrupted := NewServiceForTest(store, bytes.NewReader(bytes.Repeat([]byte{8}, 31)), func() time.Time { return now })
	if _, grant, err := interrupted.Decide(context.Background(), principal, decision); err == nil || grant != nil || store.decision.RequestID != "" || store.request.State != Pending {
		t.Fatal("partial entropy read mutated decision")
	}
	retry := NewServiceForTest(store, bytes.NewReader(bytes.Repeat([]byte{8}, 64)), func() time.Time { return now })
	if _, grant, err := retry.Decide(context.Background(), principal, decision); err != nil || grant == nil {
		t.Fatal("retry after interrupted grant generation failed")
	}
	first := store.decision.GrantDigest
	if _, grant, err := retry.Decide(context.Background(), principal, decision); !errors.Is(err, ErrConflict) || grant != nil || store.decision.GrantDigest != first {
		t.Fatal("replayed approval replaced grant")
	}
}

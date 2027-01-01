package relay

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"
	"time"
)

func TestCreateTimingDefaultsBoundsAndIdempotencyBinding(t *testing.T) {
	now := time.Unix(1800000000, 0)
	service := NewServiceForTest(&memoryStore{}, bytes.NewReader(nil), func() time.Time { return now })
	principal := Principal{UserID: "usr_01ARZ3NDEKTSV4RRFFQ69G5FAV", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV", DeviceID: "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV", NativeClient: "cli"}
	envelope := append([]byte(intentDomain), bytes.Repeat([]byte{2}, 28)...)
	create := func(approval time.Duration, execution int64) (Request, error) {
		result, _, err := service.CreateWithTTL(context.Background(), principal, "req_01ARZ3NDEKTSV4RRFFQ69G5FAV", "request-timing-key-0001", envelope, now, now.Add(approval), execution)
		return result, err
	}
	first, err := create(15*time.Minute, 0)
	if err != nil || first.ExecutionTTLSeconds != 900 {
		t.Fatal("default execution duration is not fifteen minutes", err)
	}
	changed, err := create(15*time.Minute, 1800)
	if err != nil || first.PayloadDigest == changed.PayloadDigest || first.IdempotencyDigest != changed.IdempotencyDigest {
		t.Fatal("idempotency does not bind execution duration", err)
	}
	if _, err := create(24*time.Hour, 86400); err != nil {
		t.Fatal("maximum accepted timing refused", err)
	}
	for _, test := range []struct {
		approval  time.Duration
		execution int64
	}{{0, 900}, {time.Second / 2, 900}, {24*time.Hour + time.Second, 900}, {15 * time.Minute, -1}, {15 * time.Minute, 86401}} {
		if _, err := create(test.approval, test.execution); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid request timing accepted", test, err)
		}
	}
}
func TestSignedExecutionTimingPreservesFreshnessAndLegacyLimits(t *testing.T) {
	now := time.Unix(1800000000, 0)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name          string
		limit         int64
		duration, age time.Duration
		want          error
	}{
		{"default fifteen minutes", 900, 15 * time.Minute, 0, nil},
		{"explicit thirty minutes", 1800, 30 * time.Minute, 0, nil},
		{"legacy shorter signer", 900, 2 * time.Minute, 0, nil},
		{"historical limit", 120, 2 * time.Minute, 0, nil},
		{"declared limit exceeded", 900, 15*time.Minute + time.Second, 0, ErrInvalid},
		{"historical limit not extended", 120, 15 * time.Minute, 0, ErrInvalid},
		{"missing historical metadata", 0, 15 * time.Minute, 0, ErrInvalid},
		{"freshness remains two minutes", 900, 15 * time.Minute, 121 * time.Second, ErrInvalid},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := &memoryStore{request: Request{ID: "req_01ARZ3NDEKTSV4RRFFQ69G5FAV", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV", SourceDeviceID: "dev_01ARZ3NDEKTSV4RRFFQ69G5FAA", IntentDigest: sha256.Sum256([]byte("synthetic timing intent")), State: Pending, ExpiresAt: now.Add(time.Minute), ExecutionTTLSeconds: test.limit}, key: elliptic.Marshal(elliptic.P256(), key.X, key.Y)}
			decision := Decision{RequestID: store.request.ID, SourceDeviceID: store.request.SourceDeviceID, ApproverDeviceID: "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV", Decision: Approved, IntentDigest: store.request.IntentDigest, ApprovalNonce: bytes.Repeat([]byte{4}, 32), IssuedAt: now.Add(-test.age), ExpiresAt: now.Add(-test.age).Add(test.duration), ResultSet: executionResult()}
			digest := sha256.Sum256(DecisionPayload(store.request.OrganizationID, decision))
			sigR, sigS, err := ecdsa.Sign(rand.Reader, key, digest[:])
			if err != nil {
				t.Fatal(err)
			}
			decision.Signature = append(sigR.FillBytes(make([]byte, 32)), sigS.FillBytes(make([]byte, 32))...)
			principal := Principal{OrganizationID: store.request.OrganizationID, DeviceID: decision.ApproverDeviceID, NativeClient: "ios"}
			service := NewServiceForTest(store, bytes.NewReader(bytes.Repeat([]byte{8}, 32)), func() time.Time { return now })
			_, grant, err := service.Decide(context.Background(), principal, decision)
			if !errors.Is(err, test.want) {
				t.Fatal("unexpected signed timing result", err)
			}
			if test.want == nil && (grant == nil || !grant.ExpiresAt.Equal(decision.ExpiresAt) || !grant.ExpiresAt.After(store.request.ExpiresAt)) {
				t.Fatal("grant was clipped to approval expiry")
			}
			if test.want != nil && (grant != nil || len(store.decision.GrantToken) != 0) {
				t.Fatal("invalid timing issued a grant")
			}
		})
	}
}

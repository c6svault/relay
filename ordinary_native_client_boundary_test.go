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

// Synthetic in-memory store: confirm denial happens before decision context,
// grant randomness or persistence. No native identity or database is involved.
type ordinaryNativeBoundaryStore struct {
	memoryStore
	contextCalls, decisionCalls int
}

func (s *ordinaryNativeBoundaryStore) DecisionContext(ctx context.Context, p Principal, id string) (Request, []byte, error) {
	s.contextCalls++
	return s.memoryStore.DecisionContext(ctx, p, id)
}

func (s *ordinaryNativeBoundaryStore) Decide(ctx context.Context, p Principal, decision Decision) (Request, *Grant, error) {
	s.decisionCalls++
	return s.memoryStore.Decide(ctx, p, decision)
}

func TestCurrentOrdinaryDecisionRequiresIOSNativePrincipal(t *testing.T) {
	now := time.Date(2026, 8, 30, 6, 0, 0, 0, time.UTC)
	// Ephemeral synthetic test key; no persistent/native/production key material.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	request := Request{
		ID: "req_01ARZ3NDEKTSV4RRFFQ69G5FAV", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV",
		SourceDeviceID: "dev_01ARZ3NDEKTSV4RRFFQ69G5FAA", IntentDigest: sha256.Sum256([]byte("synthetic review")),
		State: Pending, GrantState: GrantNone, ExpiresAt: now.Add(time.Minute),
	}
	const approver = "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	for _, action := range []State{Approved, Rejected} {
		t.Run(string(action), func(t *testing.T) {
			decision := Decision{
				RequestID: request.ID, SourceDeviceID: request.SourceDeviceID, ApproverDeviceID: approver,
				IntentDigest: request.IntentDigest, Decision: action, ApprovalNonce: bytes.Repeat([]byte{4}, 32),
				IssuedAt: now, ExpiresAt: now.Add(30 * time.Second),
			}
			if action == Approved {
				decision.ResultSet = executionResult()
			}
			digest := sha256.Sum256(DecisionPayload(request.OrganizationID, decision))
			r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
			if err != nil {
				t.Fatal(err)
			}
			decision.Signature = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)

			for _, tc := range []struct {
				name, client, device string
				allowed              bool
			}{
				{"ios-principal-control", "ios", approver, true},
				{"android", "android", approver, true},
				{"macos", "macos", approver, false},
				{"windows", "windows", approver, false},
				{"cli", "cli", approver, false},
				{"browser", "", approver, false},
				{"unknown-client", "unknown", approver, false},
				{"ios-wrong-device", "ios", request.SourceDeviceID, false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					reader := bytes.NewReader(bytes.Repeat([]byte{8}, 64))
					store := &ordinaryNativeBoundaryStore{memoryStore: memoryStore{
						request: request, key: elliptic.Marshal(elliptic.P256(), key.PublicKey.X, key.PublicKey.Y),
					}}
					service := NewServiceForTest(store, reader, func() time.Time { return now })
					principal := Principal{OrganizationID: request.OrganizationID, DeviceID: tc.device, NativeClient: tc.client}
					got, grant, err := service.Decide(context.Background(), principal, decision)
					if !tc.allowed {
						if !errors.Is(err, ErrInvalid) || grant != nil || got.ID != "" ||
							store.contextCalls != 0 || store.decisionCalls != 0 || reader.Len() != 64 ||
							store.request.State != Pending || store.request.GrantState != GrantNone {
							t.Fatal("denied principal reached decision authority or changed state")
						}
						return
					}
					if err != nil || got.State != action || store.contextCalls != 1 || store.decisionCalls != 1 {
						t.Fatal("valid phone did not reach exact decision")
					}
					if action == Approved {
						if grant == nil || got.GrantState != GrantAvailable || reader.Len() != 32 {
							t.Fatal("valid approval did not issue exactly one synthetic grant")
						}
					} else if grant != nil || got.GrantState != GrantNone || reader.Len() != 64 {
						t.Fatal("valid rejection unexpectedly issued grant material")
					}
				})
			}
		})
	}
}

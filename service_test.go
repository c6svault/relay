package relay

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"
)

type memoryStore struct {
	request       Request
	decision      Decision
	key           []byte
	consumeDigest [32]byte
	consumeAt     time.Time
}

func TestRequestReadsRejectCrossTenantStoreResults(t *testing.T) {
	now := time.Date(2026, 8, 30, 6, 0, 0, 0, time.UTC)
	store := &memoryStore{request: Request{
		ID: "req_01ARZ3NDEKTSV4RRFFQ69G5FAV", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAW",
		SourceDeviceID: "dev_01ARZ3NDEKTSV4RRFFQ69G5FAA", IntentDigest: sha256.Sum256([]byte("intent")),
		State: Pending, GrantState: GrantNone, ExpiresAt: now.Add(time.Minute),
	}}
	service := NewServiceForTest(store, bytes.NewReader(nil), func() time.Time { return now })
	principal := Principal{
		OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV",
		DeviceID:       "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV", NativeClient: "ios",
	}
	if _, err := service.List(context.Background(), principal, Pending, 50); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant list error = %v, want not found", err)
	}
	decision := Decision{
		RequestID: store.request.ID, SourceDeviceID: store.request.SourceDeviceID,
		ApproverDeviceID: principal.DeviceID, Decision: Rejected, IntentDigest: store.request.IntentDigest,
		ApprovalNonce: bytes.Repeat([]byte{1}, 32), IssuedAt: now, ExpiresAt: now.Add(time.Minute),
		Signature: bytes.Repeat([]byte{2}, 64),
	}
	if _, _, err := service.Decide(context.Background(), principal, decision); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant decision error = %v, want not found", err)
	}
}

func (s *memoryStore) Create(_ context.Context, _ Principal, request Request) (Request, bool, error) {
	s.request = request
	return request, true, nil
}
func (s *memoryStore) List(context.Context, Principal, State, int) ([]Request, error) {
	return []Request{s.request}, nil
}
func (s *memoryStore) DecisionContext(context.Context, Principal, string) (Request, []byte, error) {
	return s.request, s.key, nil
}
func (s *memoryStore) Decide(_ context.Context, _ Principal, decision Decision) (Request, *Grant, error) {
	s.decision = decision
	s.request.State = decision.Decision
	if decision.Decision == Approved {
		s.request.GrantState = GrantAvailable
		return s.request, &Grant{RequestID: decision.RequestID, Token: decision.GrantToken, ExpiresAt: decision.ExpiresAt}, nil
	}
	s.request.GrantState = GrantNone
	return s.request, nil, nil
}
func (s *memoryStore) Grant(context.Context, Principal, string) (Grant, error) {
	return Grant{}, nil
}
func (s *memoryStore) Consume(_ context.Context, _ Principal, _ string, digest [32]byte, at time.Time) (Grant, error) {
	s.consumeDigest = digest
	s.consumeAt = at
	return Grant{RequestID: s.request.ID, ExpiresAt: at.Add(time.Minute)}, nil
}

func (s *memoryStore) ReadOTP(_ context.Context, _ Principal, _ string, digest [32]byte) (Grant, error) {
	s.consumeDigest = digest
	return Grant{RequestID: s.request.ID}, nil
}
func (s *memoryStore) EndGrant(context.Context, Principal, string) error { return nil }

func TestCreateAcceptsOnlyBoundCLIAndOpaqueEnvelope(t *testing.T) {
	now := time.Date(2026, 8, 30, 6, 0, 0, 0, time.UTC)
	store := &memoryStore{}
	service := NewServiceForTest(store, bytes.NewReader(bytes.Repeat([]byte{1}, 128)), func() time.Time { return now })
	principal := Principal{
		UserID: "usr_01ARZ3NDEKTSV4RRFFQ69G5FAV", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV",
		DeviceID: "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV", NativeClient: "cli",
	}
	envelope := append([]byte(intentDomain), bytes.Repeat([]byte{2}, 28)...)
	request, created, err := service.Create(context.Background(), principal, "req_01ARZ3NDEKTSV4RRFFQ69G5FAV", "request-create-key-0001", envelope, now, now.Add(10*time.Minute))
	if err != nil || !created || request.State != Pending || request.GrantState != GrantNone || request.IntentDigest == ([32]byte{}) || request.PayloadDigest == ([32]byte{}) {
		t.Fatalf("request = %#v, created = %v, error = %v", request, created, err)
	}
	principal.NativeClient = "macos"
	if _, _, err := service.Create(context.Background(), principal, request.ID, "request-create-key-0002", envelope, now, now.Add(time.Minute)); err != ErrInvalid {
		t.Fatalf("non-CLI create error = %v", err)
	}
	principal.NativeClient = "cli"
	retired := append([]byte("c6s.request.intent.v1\x00"), bytes.Repeat([]byte{2}, 28)...)
	if _, _, err := service.Create(context.Background(), principal, request.ID, "request-create-key-0003", retired, now, now.Add(time.Minute)); err != ErrInvalid {
		t.Fatalf("v1 envelope error = %v", err)
	}
}

func TestOnlyAnApprovalCarriesAResult(t *testing.T) {
	now := time.Date(2026, 8, 30, 6, 0, 0, 0, time.UTC)
	for _, decision := range []Decision{{Decision: Approved}, {Decision: Rejected, ResultSet: executionResult()}} {
		decision.IssuedAt, decision.ExpiresAt = now, now.Add(time.Minute)
		if err := ValidateDecisionResult(decision); err != ErrInvalid {
			t.Fatalf("%s with %d result bytes: %v", decision.Decision, len(decision.ResultSet), err)
		}
	}
}

func TestSignedApprovalIssuesOneTimeGrantMaterial(t *testing.T) {
	now := time.Date(2026, 8, 30, 6, 0, 0, 0, time.UTC)
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := &memoryStore{
		request: Request{
			ID: "req_01ARZ3NDEKTSV4RRFFQ69G5FAV", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV",
			SourceDeviceID: "dev_01ARZ3NDEKTSV4RRFFQ69G5FAA", IntentDigest: sha256.Sum256([]byte("intent")),
			State: Pending, GrantState: GrantNone, ExpiresAt: now.Add(10 * time.Minute),
		},
		key: elliptic.Marshal(elliptic.P256(), privateKey.PublicKey.X, privateKey.PublicKey.Y),
	}
	service := NewServiceForTest(store, bytes.NewReader(bytes.Repeat([]byte{8}, 128)), func() time.Time { return now })
	decision := Decision{
		RequestID: store.request.ID, SourceDeviceID: store.request.SourceDeviceID,
		ApproverDeviceID: "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV", Decision: Approved,
		IntentDigest: store.request.IntentDigest, ApprovalNonce: bytes.Repeat([]byte{4}, 32),
		IssuedAt: now, ExpiresAt: now.Add(time.Minute), ResultSet: executionResult(),
	}
	digest := sha256.Sum256(DecisionPayload(store.request.OrganizationID, decision))
	r, signatureS, err := ecdsa.Sign(rand.Reader, privateKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	decision.Signature = append(r.FillBytes(make([]byte, 32)), signatureS.FillBytes(make([]byte, 32))...)
	principal := Principal{OrganizationID: store.request.OrganizationID, DeviceID: decision.ApproverDeviceID, NativeClient: "ios"}
	request, grant, err := service.Decide(context.Background(), principal, decision)
	if err != nil || request.State != Approved || request.GrantState != GrantAvailable || grant == nil || len(grant.Token) != 32 || store.decision.GrantDigest == ([32]byte{}) {
		t.Fatalf("request = %#v, grant = %#v, error = %v", request, grant, err)
	}
}

type approverKey []byte

func (k approverKey) ApproverMLDSAKey(context.Context, Principal) ([]byte, error) { return k, nil }

func TestEnrolledApproverMustSignWithBothKeys(t *testing.T) {
	now := time.Date(2026, 8, 30, 6, 0, 0, 0, time.UTC)
	classical, err1 := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	enrolled, err2 := mldsa.GenerateKey(mldsa.MLDSA65())
	other, err3 := mldsa.GenerateKey(mldsa.MLDSA65())
	if err := errors.Join(err1, err2, err3); err != nil {
		t.Fatal(err)
	}
	const org = "org_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	decision := Decision{
		RequestID: "req_01ARZ3NDEKTSV4RRFFQ69G5FAV", SourceDeviceID: "dev_01ARZ3NDEKTSV4RRFFQ69G5FAA",
		ApproverDeviceID: "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV", Decision: Rejected, IntentDigest: sha256.Sum256([]byte("intent")),
		ApprovalNonce: bytes.Repeat([]byte{4}, 32), IssuedAt: now, ExpiresAt: now.Add(time.Minute),
	}
	message := DecisionPayload(org, decision)
	digest := sha256.Sum256(message)
	r, s, err := ecdsa.Sign(rand.Reader, classical, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	decision.Signature = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	sign := func(key *mldsa.PrivateKey, context string) []byte {
		signature, err := key.Sign(nil, message, &mldsa.Options{Context: context})
		if err != nil {
			t.Fatal(err)
		}
		return signature
	}
	public := approverKey(enrolled.PublicKey().Bytes())
	for name, tc := range map[string]struct {
		keys      HybridKeyStore
		signature []byte
		want      error
	}{
		"feature off":              {nil, nil, nil},
		"approver not enrolled":    {approverKey(nil), nil, nil},
		"both signatures":          {public, sign(enrolled, "c6s.request.decision.hybrid.v1"), nil},
		"P-256 alone":              {public, nil, ErrForbidden},
		"another ML-DSA key":       {public, sign(other, "c6s.request.decision.hybrid.v1"), ErrForbidden},
		"signature from approvals": {public, sign(enrolled, "c6s.device.approval.v2"), ErrForbidden},
	} {
		store := &memoryStore{
			request: Request{ID: decision.RequestID, OrganizationID: org, SourceDeviceID: decision.SourceDeviceID,
				IntentDigest: decision.IntentDigest, State: Pending, GrantState: GrantNone, ExpiresAt: now.Add(10 * time.Minute)},
			key: elliptic.Marshal(elliptic.P256(), classical.PublicKey.X, classical.PublicKey.Y),
		}
		service := NewServiceForTest(store, rand.Reader, func() time.Time { return now })
		if tc.keys != nil {
			service.RequireHybridSignatures(tc.keys)
		}
		signed := decision
		signed.MLDSASignature = tc.signature
		principal := Principal{OrganizationID: org, DeviceID: decision.ApproverDeviceID, NativeClient: "ios"}
		_, _, err := service.Decide(context.Background(), principal, signed)
		if !errors.Is(err, tc.want) || (store.decision.RequestID != "") != (tc.want == nil) {
			t.Fatalf("%s: error = %v, stored = %v", name, err, store.decision.RequestID != "")
		}
	}
}

func TestSignedRejectionPersistsWithoutGrantMaterial(t *testing.T) {
	now := time.Date(2026, 9, 2, 6, 0, 0, 0, time.UTC)
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := &memoryStore{
		request: Request{
			ID: "req_01ARZ3NDEKTSV4RRFFQ69G5FAV", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV",
			SourceDeviceID: "dev_01ARZ3NDEKTSV4RRFFQ69G5FAA", IntentDigest: sha256.Sum256([]byte("intent")),
			State: Pending, GrantState: GrantNone, ExpiresAt: now.Add(10 * time.Minute),
		},
		key: elliptic.Marshal(elliptic.P256(), privateKey.PublicKey.X, privateKey.PublicKey.Y),
	}
	service := NewServiceForTest(store, bytes.NewReader(bytes.Repeat([]byte{9}, 128)), func() time.Time { return now })
	decision := Decision{
		RequestID: store.request.ID, SourceDeviceID: store.request.SourceDeviceID,
		ApproverDeviceID: "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV", Decision: Rejected,
		IntentDigest: store.request.IntentDigest, ApprovalNonce: bytes.Repeat([]byte{5}, 32),
		IssuedAt: now, ExpiresAt: now.Add(time.Minute),
	}
	digest := sha256.Sum256(DecisionPayload(store.request.OrganizationID, decision))
	r, signatureS, err := ecdsa.Sign(rand.Reader, privateKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	decision.Signature = append(r.FillBytes(make([]byte, 32)), signatureS.FillBytes(make([]byte, 32))...)
	principal := Principal{OrganizationID: store.request.OrganizationID, DeviceID: decision.ApproverDeviceID, NativeClient: "ios"}
	request, grant, err := service.Decide(context.Background(), principal, decision)
	if err != nil || request.State != Rejected || request.GrantState != GrantNone || grant != nil || store.decision.GrantDigest != ([32]byte{}) {
		t.Fatalf("request = %#v, grant = %#v, decision = %#v, error = %v", request, grant, store.decision, err)
	}
}

func TestDecisionRejectsIntentDigestMutation(t *testing.T) {
	now := time.Date(2026, 8, 30, 6, 0, 0, 0, time.UTC)
	store := &memoryStore{request: Request{
		ID: "req_01ARZ3NDEKTSV4RRFFQ69G5FAV", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV",
		SourceDeviceID: "dev_01ARZ3NDEKTSV4RRFFQ69G5FAA", IntentDigest: sha256.Sum256([]byte("intent")), State: Pending,
		GrantState: GrantNone, ExpiresAt: now.Add(time.Minute),
	}, key: append([]byte{4}, bytes.Repeat([]byte{1}, 64)...)}
	service := NewServiceForTest(store, bytes.NewReader(nil), func() time.Time { return now })
	decision := Decision{
		RequestID: store.request.ID, SourceDeviceID: store.request.SourceDeviceID, ApproverDeviceID: "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV",
		Decision: Rejected, IntentDigest: sha256.Sum256([]byte("changed")), ApprovalNonce: bytes.Repeat([]byte{2}, 32),
		IssuedAt: now, ExpiresAt: now.Add(time.Minute), Signature: bytes.Repeat([]byte{3}, 64),
	}
	_, _, err := service.Decide(context.Background(), Principal{OrganizationID: store.request.OrganizationID, DeviceID: decision.ApproverDeviceID, NativeClient: "ios"}, decision)
	if err != ErrConflict {
		t.Fatalf("error = %v", err)
	}
}

func TestDecisionRejectsExpiredAndReplayedRequests(t *testing.T) {
	now := time.Date(2026, 9, 1, 6, 0, 0, 0, time.UTC)
	store := &memoryStore{request: Request{
		ID: "req_01ARZ3NDEKTSV4RRFFQ69G5FAV", OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FAV",
		SourceDeviceID: "dev_01ARZ3NDEKTSV4RRFFQ69G5FAA", IntentDigest: sha256.Sum256([]byte("intent")),
		State: Pending, GrantState: GrantNone, ExpiresAt: now.Add(-time.Second),
	}}
	service := NewServiceForTest(store, bytes.NewReader(nil), func() time.Time { return now })
	decision := Decision{
		RequestID: store.request.ID, SourceDeviceID: store.request.SourceDeviceID,
		ApproverDeviceID: "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV", Decision: Rejected,
		IntentDigest: store.request.IntentDigest, ApprovalNonce: bytes.Repeat([]byte{2}, 32),
		IssuedAt: now, ExpiresAt: now.Add(time.Minute), Signature: bytes.Repeat([]byte{3}, 64),
	}
	principal := Principal{OrganizationID: store.request.OrganizationID, DeviceID: decision.ApproverDeviceID, NativeClient: "ios"}
	if _, _, err := service.Decide(context.Background(), principal, decision); !errors.Is(err, ErrConflict) {
		t.Fatalf("expired request error = %v, want conflict", err)
	}
	store.request.ExpiresAt = now.Add(time.Minute)
	store.request.State = Approved
	store.request.GrantState = GrantConsumed
	if _, _, err := service.Decide(context.Background(), principal, decision); !errors.Is(err, ErrConflict) {
		t.Fatalf("replayed request error = %v, want conflict", err)
	}
}

func TestConsumeGrantBindsCLIAndTokenDigest(t *testing.T) {
	now := time.Date(2026, 9, 1, 6, 0, 0, 0, time.UTC)
	store := &memoryStore{request: Request{ID: "req_01ARZ3NDEKTSV4RRFFQ69G5FAV"}}
	service := NewServiceForTest(store, bytes.NewReader(nil), func() time.Time { return now })
	principal := Principal{DeviceID: "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV", NativeClient: "cli"}
	token := bytes.Repeat([]byte{7}, 32)
	encoded := base64.RawURLEncoding.EncodeToString(token)
	if _, err := service.Consume(context.Background(), principal, store.request.ID, encoded); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(append([]byte("c6s:grant-token:v1\x00"), token...))
	if store.consumeDigest != want || !store.consumeAt.Equal(now) {
		t.Fatal("consume did not bind the decoded token digest and injected clock")
	}
	principal.NativeClient = "macos"
	if _, err := service.Consume(context.Background(), principal, store.request.ID, encoded); !errors.Is(err, ErrInvalid) {
		t.Fatalf("non-CLI consume error = %v, want invalid", err)
	}
	principal.NativeClient = "cli"
	if _, err := service.Consume(context.Background(), principal, store.request.ID, "malformed"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("malformed token error = %v, want invalid", err)
	}
}

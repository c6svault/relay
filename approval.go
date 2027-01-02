// Package relay stores opaque action requests, checks the trusted device's signed
// decision and releases its sealed result once. It never receives a command, item
// value, TOTP seed or any key that opens them.
package relay

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"regexp"
	"strings"
	"time"
)

const (
	intentDomain   = "c6s.request.intent.v2\x00"
	decisionDomain = "c6s.request.decision.v2\x00"
	hybridContext  = "c6s.request.decision.hybrid.v1"
)

var (
	ErrInvalid   = errors.New("invalid action request")
	ErrNotFound  = errors.New("action request not found")
	ErrForbidden = errors.New("trusted request device required")
	ErrConflict  = errors.New("action request state conflict")
	ErrExpired   = errors.New("action request expired")
	ErrConsumed  = errors.New("one-time grant already consumed")
	ErrLimited   = errors.New("action request rate limited")
	requestID    = regexp.MustCompile(`^req_[0-9A-HJKMNP-TV-Z]{26}$`)
	deviceID     = regexp.MustCompile(`^dev_[0-9A-HJKMNP-TV-Z]{26}$`)
)

type State string

const (
	Pending  State = "pending"
	Approved State = "approved"
	Rejected State = "rejected"
	Expired  State = "expired"
)

type GrantState string

const (
	GrantNone      GrantState = "none"
	GrantAvailable GrantState = "available"
	GrantConsumed  GrantState = "consumed"
	GrantExpired   GrantState = "expired"
)

type Request struct {
	ID                  string
	OrganizationID      string
	SourceDeviceID      string
	IntentEnvelope      []byte
	IntentDigest        [32]byte
	State               State
	GrantState          GrantState
	IssuedAt            time.Time
	ExpiresAt           time.Time
	ExecutionTTLSeconds int64
	DecisionDeviceID    *string
	DecidedAt           *time.Time
	CreatedAt           time.Time
	IdempotencyDigest   [32]byte
	PayloadDigest       [32]byte
}

type Decision struct {
	RequestID        string
	SourceDeviceID   string
	ApproverDeviceID string
	Decision         State
	IntentDigest     [32]byte
	ApprovalNonce    []byte
	IssuedAt         time.Time
	ExpiresAt        time.Time
	Signature        []byte
	// MLDSASignature covers the same transcript. An approver with an enrolled
	// ML-DSA-65 key must send it once RequireHybridSignatures is set.
	MLDSASignature []byte
	NonceDigest    [32]byte
	PayloadDigest  [32]byte
	GrantToken     []byte
	GrantDigest    [32]byte
	// ResultSet is the approver-sealed RFC 0020 result, opaque to the server.
	ResultSet []byte
}

type Grant struct {
	RequestID  string
	Token      []byte
	ExpiresAt  time.Time
	ConsumedAt *time.Time
	// ServerTime is the database clock used to select a slot; OTPSlotEndsAt is the
	// earliest end of the current slots.
	ServerTime    *time.Time
	OTPSlotEndsAt *time.Time
	Delivery      *Delivery
}

// Delivery is exactly what one release discloses: the opaque sealed result and
// only the OTP packets whose slot contains the release time.
type Delivery struct {
	Sealed  []byte
	Packets []OTPPacket
}

// Principal is the authenticated native session that a call acts for.
type Principal struct {
	UserID         string
	OrganizationID string
	NativeClient   string
	DeviceID       string
}

type Store interface {
	Create(context.Context, Principal, Request) (Request, bool, error)
	List(context.Context, Principal, State, int) ([]Request, error)
	DecisionContext(context.Context, Principal, string) (Request, []byte, error)
	Decide(context.Context, Principal, Decision) (Request, *Grant, error)
	Grant(context.Context, Principal, string) (Grant, error)
	Consume(context.Context, Principal, string, [32]byte, time.Time) (Grant, error)
	ReadOTP(context.Context, Principal, string, [32]byte) (Grant, error)
	EndGrant(context.Context, Principal, string) error
}

// HybridKeyStore returns the approver's enrolled ML-DSA-65 key, or nil without
// an enrolment. Enrolment is write-once, so a key read here cannot change later.
type HybridKeyStore interface {
	ApproverMLDSAKey(context.Context, Principal) ([]byte, error)
}

type Service struct {
	store  Store
	hybrid HybridKeyStore
	random io.Reader
	now    func() time.Time
}

func NewService(store Store) (*Service, error) {
	if store == nil {
		return nil, errors.New("request approval store is required")
	}
	return &Service{store: store, random: rand.Reader, now: time.Now}, nil
}

// RequireHybridSignatures refuses a P-256 signature alone from an enrolled approver.
func (s *Service) RequireHybridSignatures(keys HybridKeyStore) { s.hybrid = keys }

func NewServiceForTest(store Store, random io.Reader, now func() time.Time) *Service {
	return &Service{store: store, random: random, now: now}
}

func (s *Service) Create(ctx context.Context, principal Principal, id, idempotencyKey string, intent []byte, issuedAt, expiresAt time.Time) (Request, bool, error) {
	return s.CreateWithTTL(ctx, principal, id, idempotencyKey, intent, issuedAt, expiresAt, 900)
}

func (s *Service) CreateWithTTL(ctx context.Context, principal Principal, id, idempotencyKey string, intent []byte, issuedAt, expiresAt time.Time, executionTTLSeconds int64) (Request, bool, error) {
	if executionTTLSeconds == 0 {
		executionTTLSeconds = 900
	}
	now := s.now().UTC()
	if principal.NativeClient != "cli" || !deviceID.MatchString(principal.DeviceID) || !requestID.MatchString(id) ||
		!validIdempotencyKey(idempotencyKey) || !validIntent(intent) || issuedAt.After(now.Add(30*time.Second)) ||
		issuedAt.Before(now.Add(-time.Minute)) || !expiresAt.After(now) || expiresAt.After(issuedAt.Add(24*time.Hour)) || !expiresAt.After(issuedAt) ||
		executionTTLSeconds < 1 || executionTTLSeconds > 86400 || issuedAt.Nanosecond() != 0 || expiresAt.Nanosecond() != 0 || expiresAt.Sub(issuedAt)%time.Second != 0 {
		return Request{}, false, ErrInvalid
	}
	result := Request{
		ID: id, OrganizationID: principal.OrganizationID, SourceDeviceID: principal.DeviceID,
		IntentEnvelope: append([]byte(nil), intent...), IntentDigest: sha256.Sum256(intent), State: Pending, GrantState: GrantNone,
		IssuedAt: issuedAt.UTC(), ExpiresAt: expiresAt.UTC(), ExecutionTTLSeconds: executionTTLSeconds,
	}
	result.IdempotencyDigest = sha256.Sum256([]byte("c6s:request-idempotency:v1\x00" + principal.UserID + "\x00" + idempotencyKey))
	payload := []byte("c6s:request-create:v2\x00")
	payload = appendString(payload, result.OrganizationID)
	payload = appendString(payload, result.ID)
	payload = appendString(payload, result.SourceDeviceID)
	payload = append(payload, result.IntentDigest[:]...)
	payload = binary.BigEndian.AppendUint64(payload, uint64(result.IssuedAt.Unix()))
	payload = binary.BigEndian.AppendUint64(payload, uint64(result.ExpiresAt.Unix()))
	payload = binary.BigEndian.AppendUint64(payload, uint64(result.ExecutionTTLSeconds))
	result.PayloadDigest = sha256.Sum256(payload)
	return s.store.Create(ctx, principal, result)
}

func (s *Service) List(ctx context.Context, principal Principal, state State, limit int) ([]Request, error) {
	if principal.NativeClient == "" || !deviceID.MatchString(principal.DeviceID) ||
		(state != "" && state != Pending && state != Approved && state != Rejected && state != Expired) || limit < 1 || limit > 100 {
		return nil, ErrInvalid
	}
	requests, err := s.store.List(ctx, principal, state, limit)
	if err != nil {
		return nil, err
	}
	for _, request := range requests {
		if request.OrganizationID != principal.OrganizationID || !request.GrantState.Valid() {
			return nil, ErrNotFound
		}
	}
	return requests, nil
}

func (state GrantState) Valid() bool {
	return state == GrantNone || state == GrantAvailable || state == GrantConsumed || state == GrantExpired
}

// IsPhone says whether a native client or device kind is a phone. Only a phone decides.
func IsPhone(kind string) bool {
	return kind == "ios" || kind == "android"
}

func (s *Service) Decide(ctx context.Context, principal Principal, decision Decision) (Request, *Grant, error) {
	now := s.now().UTC()
	if !IsPhone(principal.NativeClient) || principal.DeviceID != decision.ApproverDeviceID ||
		!requestID.MatchString(decision.RequestID) || !deviceID.MatchString(decision.SourceDeviceID) ||
		!deviceID.MatchString(decision.ApproverDeviceID) || (decision.Decision != Approved && decision.Decision != Rejected) ||
		len(decision.ApprovalNonce) != 32 || len(decision.Signature) != 64 ||
		decision.IssuedAt.After(now.Add(30*time.Second)) || decision.IssuedAt.Before(now.Add(-2*time.Minute)) ||
		decision.IssuedAt.Nanosecond() != 0 || decision.ExpiresAt.Nanosecond() != 0 || !decision.ExpiresAt.After(now) || !decision.ExpiresAt.After(decision.IssuedAt) || decision.ExpiresAt.Sub(decision.IssuedAt)%time.Second != 0 {
		return Request{}, nil, ErrInvalid
	}
	request, publicKey, err := s.store.DecisionContext(ctx, principal, decision.RequestID)
	if err != nil {
		return Request{}, nil, err
	}
	if request.OrganizationID != principal.OrganizationID {
		return Request{}, nil, ErrNotFound
	}
	if request.State != Pending || !request.ExpiresAt.After(now) || request.SourceDeviceID != decision.SourceDeviceID ||
		subtle.ConstantTimeCompare(request.IntentDigest[:], decision.IntentDigest[:]) != 1 {
		return Request{}, nil, ErrConflict
	}
	limit := request.ExecutionTTLSeconds
	if limit == 0 {
		limit = 120
	} // Legacy in-memory records; persisted rows are backfilled by migration 0034.
	if limit < 1 || limit > 86400 || decision.ExpiresAt.After(decision.IssuedAt.Add(time.Duration(limit)*time.Second)) {
		return Request{}, nil, ErrInvalid
	}
	if err := ValidateDecisionResult(decision); err != nil {
		return Request{}, nil, err
	}
	digest, ok := VerifyDecisionSignature(request.OrganizationID, decision, publicKey)
	if !ok {
		return Request{}, nil, ErrForbidden
	}
	if s.hybrid != nil {
		key, err := s.hybrid.ApproverMLDSAKey(ctx, principal)
		if err != nil {
			return Request{}, nil, err
		}
		if key != nil && !verifyMLDSADecision(request.OrganizationID, decision, key) {
			return Request{}, nil, ErrForbidden
		}
	}
	decision.NonceDigest = sha256.Sum256(append([]byte("c6s:request-decision-nonce:v1\x00"), decision.ApprovalNonce...))
	decision.PayloadDigest = digest
	if decision.Decision == Approved && !decision.ReportsItemChanges() {
		decision.GrantToken = make([]byte, 32)
		if _, err := io.ReadFull(s.random, decision.GrantToken); err != nil {
			return Request{}, nil, errors.New("generate one-time grant")
		}
		decision.GrantDigest = sha256.Sum256(append([]byte("c6s:grant-token:v1\x00"), decision.GrantToken...))
	}
	return s.store.Decide(ctx, principal, decision)
}

func (s *Service) Grant(ctx context.Context, principal Principal, id string) (Grant, error) {
	if principal.NativeClient != "cli" || !deviceID.MatchString(principal.DeviceID) || !requestID.MatchString(id) {
		return Grant{}, ErrInvalid
	}
	return s.store.Grant(ctx, principal, id)
}

func (s *Service) Consume(ctx context.Context, principal Principal, id, token string) (Grant, error) {
	if principal.NativeClient != "cli" || !deviceID.MatchString(principal.DeviceID) || !requestID.MatchString(id) {
		return Grant{}, ErrInvalid
	}
	digest, err := grantTokenDigest(token)
	if err != nil {
		return Grant{}, err
	}
	return s.store.Consume(ctx, principal, id, digest, s.now().UTC())
}

// ReadOTP releases the current period of an approved OTP session without
// consuming, starting or extending it.
func (s *Service) ReadOTP(ctx context.Context, principal Principal, id, token string) (Grant, error) {
	if principal.NativeClient != "cli" || !deviceID.MatchString(principal.DeviceID) || !requestID.MatchString(id) {
		return Grant{}, ErrInvalid
	}
	digest, err := grantTokenDigest(token)
	if err != nil {
		return Grant{}, err
	}
	return s.store.ReadOTP(ctx, principal, id, digest)
}

// EndGrant stops every further release of an approved request. An owner phone
// may end any request in its organization; a CLI may end only its own.
func (s *Service) EndGrant(ctx context.Context, principal Principal, id string) error {
	if (!IsPhone(principal.NativeClient) && principal.NativeClient != "cli") || !deviceID.MatchString(principal.DeviceID) || !requestID.MatchString(id) {
		return ErrInvalid
	}
	return s.store.EndGrant(ctx, principal, id)
}

func grantTokenDigest(token string) ([32]byte, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(decoded) != 32 {
		return [32]byte{}, ErrInvalid
	}
	return sha256.Sum256(append([]byte("c6s:grant-token:v1\x00"), decoded...)), nil
}

// ValidateDecisionResult requires a well-framed result exactly when a request is
// approved. It says nothing about the opaque plaintext.
func ValidateDecisionResult(decision Decision) error {
	if decision.Decision != Approved {
		if len(decision.ResultSet) != 0 {
			return ErrInvalid
		}
		return nil
	}
	set, err := ParseResultSet(decision.ResultSet)
	if err != nil {
		return err
	}
	if !set.CoversWindow(decision.IssuedAt, decision.ExpiresAt) {
		return ErrInvalid
	}
	return nil
}

// ReportsItemChanges is true for an approval that only confirms items the approver
// already wrote. It never has a grant.
func (d Decision) ReportsItemChanges() bool {
	set, err := ParseResultSet(d.ResultSet)
	return err == nil && d.Decision == Approved && set.Mode == ResultItemChanges
}

// VerifyDecisionSignature checks the P-256 signature of the decision transcript.
// The database decision writer also uses this against the locked current key.
func VerifyDecisionSignature(organizationID string, decision Decision, publicKey []byte) ([32]byte, bool) {
	digest := sha256.Sum256(DecisionPayload(organizationID, decision))
	if len(decision.Signature) != 64 {
		return digest, false
	}
	x, y := elliptic.Unmarshal(elliptic.P256(), publicKey)
	return digest, x != nil && ecdsa.Verify(&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, digest[:], new(big.Int).SetBytes(decision.Signature[:32]), new(big.Int).SetBytes(decision.Signature[32:]))
}

func verifyMLDSADecision(organizationID string, decision Decision, publicKey []byte) bool {
	key, err := mldsa.NewPublicKey(mldsa.MLDSA65(), publicKey)
	return err == nil && mldsa.Verify(key, DecisionPayload(organizationID, decision), decision.MLDSASignature,
		&mldsa.Options{Context: hybridContext}) == nil
}

func DecisionPayload(organizationID string, decision Decision) []byte {
	payload := []byte(decisionDomain)
	payload = appendString(payload, organizationID)
	payload = appendString(payload, decision.RequestID)
	payload = appendString(payload, decision.SourceDeviceID)
	payload = appendString(payload, decision.ApproverDeviceID)
	payload = append(payload, decision.IntentDigest[:]...)
	if decision.Decision == Approved {
		payload = append(payload, 1)
	} else {
		payload = append(payload, 2)
	}
	payload = appendBytes(payload, decision.ApprovalNonce)
	payload = binary.BigEndian.AppendUint64(payload, uint64(decision.IssuedAt.Unix()))
	payload = binary.BigEndian.AppendUint64(payload, uint64(decision.ExpiresAt.Unix()))
	digest := sha256.Sum256(decision.ResultSet)
	return append(payload, digest[:]...)
}

func validIntent(value []byte) bool {
	return len(value) >= len(intentDomain)+12+16 && len(value) <= 64<<10 &&
		strings.HasPrefix(string(value), intentDomain)
}

func validIdempotencyKey(value string) bool {
	if len(value) < 16 || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if !((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("._~-", character)) {
			return false
		}
	}
	return true
}

func appendString(target []byte, value string) []byte { return appendBytes(target, []byte(value)) }
func appendBytes(target, value []byte) []byte {
	target = binary.BigEndian.AppendUint32(target, uint32(len(value)))
	return append(target, value...)
}

// ValidateLockedDecision repeats every decision check on the locked rows.
func ValidateLockedDecision(principal Principal, request Request, decision Decision, key []byte, now time.Time) error {
	if request.ID != decision.RequestID || request.OrganizationID != principal.OrganizationID ||
		request.SourceDeviceID != decision.SourceDeviceID ||
		subtle.ConstantTimeCompare(request.IntentDigest[:], decision.IntentDigest[:]) != 1 ||
		sha256.Sum256(request.IntentEnvelope) != request.IntentDigest {
		return ErrConflict
	}
	if decision.Decision != Approved && decision.Decision != Rejected {
		return ErrInvalid
	}
	if err := ValidateDecisionResult(decision); err != nil {
		return err
	}
	digest, ok := VerifyDecisionSignature(request.OrganizationID, decision, key)
	nonceDigest := sha256.Sum256(append([]byte("c6s:request-decision-nonce:v1\x00"), decision.ApprovalNonce...))
	if !ok || digest != decision.PayloadDigest || nonceDigest != decision.NonceDigest {
		return ErrForbidden
	}
	if len(decision.ApprovalNonce) != 32 || decision.IssuedAt.Nanosecond() != 0 || decision.ExpiresAt.Nanosecond() != 0 ||
		decision.IssuedAt.After(now.Add(30*time.Second)) || decision.IssuedAt.Before(now.Add(-2*time.Minute)) || !decision.ExpiresAt.After(decision.IssuedAt) ||
		request.ExecutionTTLSeconds < 1 || request.ExecutionTTLSeconds > 86400 ||
		decision.ExpiresAt.After(decision.IssuedAt.Add(time.Duration(request.ExecutionTTLSeconds)*time.Second)) {
		return ErrInvalid
	}
	if !request.ExpiresAt.After(now) || !decision.ExpiresAt.After(now) {
		return ErrExpired
	}
	return nil
}

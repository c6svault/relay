package relay

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var (
	ErrUnauthenticated = errors.New("authentication required")
	ErrMutation        = errors.New("mutation authorization failed")
)

// Authenticator resolves the caller. It returns ErrMutation when an authenticated
// caller may not change state.
type Authenticator func(request *http.Request, mutation bool) (Principal, error)

type API interface {
	CreateWithTTL(context.Context, Principal, string, string, []byte, time.Time, time.Time, int64) (Request, bool, error)
	List(context.Context, Principal, State, int) ([]Request, error)
	Decide(context.Context, Principal, Decision) (Request, *Grant, error)
	Grant(context.Context, Principal, string) (Grant, error)
	Consume(context.Context, Principal, string, string) (Grant, error)
	ReadOTP(context.Context, Principal, string, string) (Grant, error)
	EndGrant(context.Context, Principal, string) error
}

// Register adds every relay route. JSON shapes follow api/openapi.yaml.
func Register(mux *http.ServeMux, authenticate Authenticator, service API) {
	mux.HandleFunc("GET /v1/action-requests", listActionRequestsHandler(authenticate, service))
	mux.HandleFunc("POST /v1/action-requests", createActionRequestHandler(authenticate, service))
	mux.HandleFunc("POST /v1/action-requests/{request_id}/decision", decideActionRequestHandler(authenticate, service))
	mux.HandleFunc("GET /v1/action-requests/{request_id}/grant", actionRequestGrantHandler(authenticate, service))
	mux.HandleFunc("POST /v1/action-requests/{request_id}/grant/consume", releaseGrantHandler(authenticate, service.Consume))
	mux.HandleFunc("POST /v1/action-requests/{request_id}/grant/otp", releaseGrantHandler(authenticate, service.ReadOTP))
	mux.HandleFunc("DELETE /v1/action-requests/{request_id}/grant", endGrantHandler(authenticate, service))
}

func createActionRequestHandler(authenticate Authenticator, service API) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		principal, ok := authorized(writer, request, authenticate, true)
		if !ok {
			return
		}
		var input struct {
			ID                  string          `json:"id"`
			IntentEnvelope      string          `json:"intentEnvelope"`
			IssuedAt            time.Time       `json:"issuedAt"`
			ExpiresAt           time.Time       `json:"expiresAt"`
			ExecutionTTLSeconds json.RawMessage `json:"executionTTLSeconds"`
		}
		if !decodeJSONBody(writer, request, 90<<10, &input) {
			writeProblem(writer, request, http.StatusBadRequest, "invalid_request", "Invalid action request")
			return
		}
		envelope, err := base64.RawURLEncoding.DecodeString(input.IntentEnvelope)
		if err != nil {
			writeProblem(writer, request, http.StatusBadRequest, "invalid_request", "Invalid action request")
			return
		}
		executionTTLSeconds := int64(900)
		if len(input.ExecutionTTLSeconds) != 0 {
			executionTTLSeconds = 0
			if json.Unmarshal(input.ExecutionTTLSeconds, &executionTTLSeconds) != nil {
				writeProblem(writer, request, http.StatusBadRequest, "invalid_request", "Invalid action request")
				return
			}
			if executionTTLSeconds < 1 || executionTTLSeconds > 86400 {
				writeProblem(writer, request, http.StatusBadRequest, "invalid_request", "Invalid action request")
				return
			}
		}
		created, fresh, err := service.CreateWithTTL(
			request.Context(), principal, input.ID, request.Header.Get("Idempotency-Key"), envelope,
			input.IssuedAt, input.ExpiresAt, executionTTLSeconds,
		)
		if err != nil {
			WriteError(writer, request, err)
			return
		}
		mapped, valid := encodeRequest(created)
		if !valid {
			writeProblem(writer, request, http.StatusInternalServerError, "internal_error", "Internal server error")
			return
		}
		status := http.StatusOK
		if fresh {
			status = http.StatusCreated
		}
		writePrivateJSONStatus(writer, request, status, mapped)
	}
}

func listActionRequestsHandler(authenticate Authenticator, service API) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		principal, ok := authorized(writer, request, authenticate, false)
		if !ok {
			return
		}
		state, limit, err := ParseListQuery(request)
		if err != nil {
			writeProblem(writer, request, http.StatusBadRequest, "invalid_request", "Invalid action request query")
			return
		}
		results, err := service.List(request.Context(), principal, state, limit)
		if err != nil {
			WriteError(writer, request, err)
			return
		}
		mapped := make([]requestJSON, 0, len(results))
		for _, result := range results {
			value, valid := encodeRequest(result)
			if !valid {
				writeProblem(writer, request, http.StatusInternalServerError, "internal_error", "Internal server error")
				return
			}
			mapped = append(mapped, value)
		}
		writePrivateJSON(writer, request, struct {
			Items []requestJSON `json:"items"`
		}{mapped})
	}
}

// Preserve query parse errors and scalar cardinality before the service validates
// the accepted state and the distinct native/browser limit bounds.
func ParseListQuery(request *http.Request) (State, int, error) {
	values, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil {
		return "", 0, ErrInvalid
	}
	for _, key := range []string{"state", "limit"} {
		if entries, present := values[key]; present && (len(entries) != 1 || entries[0] == "") {
			return "", 0, ErrInvalid
		}
	}
	limit := 50
	if values.Has("limit") {
		limit, err = strconv.Atoi(values.Get("limit"))
		if err != nil {
			return "", 0, ErrInvalid
		}
	}
	return State(values.Get("state")), limit, nil
}

// A decision may carry one base64url result set beside its small fixed fields.
const maximumDecisionBody = MaximumResultSet*4/3 + 16<<10

func decideActionRequestHandler(authenticate Authenticator, service API) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		principal, ok := authorized(writer, request, authenticate, true)
		if !ok {
			return
		}
		var input struct {
			SourceDeviceID   string    `json:"sourceDeviceId"`
			ApproverDeviceID string    `json:"approverDeviceId"`
			Decision         State     `json:"decision"`
			IntentDigest     string    `json:"intentDigest"`
			ApprovalNonce    string    `json:"approvalNonce"`
			IssuedAt         time.Time `json:"issuedAt"`
			ExpiresAt        time.Time `json:"expiresAt"`
			Signature        string    `json:"signature"`
			MLDSASignature   *string   `json:"mldsa65Signature"`
			ResultSet        *string   `json:"resultSet"`
		}
		if !decodeJSONBody(writer, request, maximumDecisionBody, &input) || (input.Decision != Approved && input.Decision != Rejected) {
			writeProblem(writer, request, http.StatusBadRequest, "invalid_decision", "Invalid action request decision")
			return
		}
		intentDigest, e1 := base64.RawURLEncoding.DecodeString(input.IntentDigest)
		nonce, e2 := base64.RawURLEncoding.DecodeString(input.ApprovalNonce)
		signature, e3 := base64.RawURLEncoding.DecodeString(input.Signature)
		var resultSet []byte
		var e4 error
		if input.ResultSet != nil {
			resultSet, e4 = base64.RawURLEncoding.DecodeString(*input.ResultSet)
		}
		var mldsaSignature []byte
		var e5 error
		if input.MLDSASignature != nil {
			mldsaSignature, e5 = base64.RawURLEncoding.DecodeString(*input.MLDSASignature)
		}
		if errors.Join(e1, e2, e3, e4, e5) != nil || len(intentDigest) != 32 {
			writeProblem(writer, request, http.StatusBadRequest, "invalid_decision", "Invalid action request decision")
			return
		}
		var digest [32]byte
		copy(digest[:], intentDigest)
		result, _, err := service.Decide(request.Context(), principal, Decision{
			RequestID: request.PathValue("request_id"), SourceDeviceID: input.SourceDeviceID,
			ApproverDeviceID: input.ApproverDeviceID, Decision: input.Decision,
			IntentDigest: digest, ApprovalNonce: nonce, IssuedAt: input.IssuedAt,
			ExpiresAt: input.ExpiresAt, Signature: signature, MLDSASignature: mldsaSignature, ResultSet: resultSet,
		})
		if err != nil {
			WriteError(writer, request, err)
			return
		}
		mapped, valid := encodeRequest(result)
		if !valid {
			writeProblem(writer, request, http.StatusInternalServerError, "internal_error", "Internal server error")
			return
		}
		writePrivateJSON(writer, request, mapped)
	}
}

func actionRequestGrantHandler(authenticate Authenticator, service API) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		principal, ok := authorized(writer, request, authenticate, false)
		if !ok {
			return
		}
		grant, err := service.Grant(request.Context(), principal, request.PathValue("request_id"))
		if err != nil {
			WriteError(writer, request, err)
			return
		}
		writePrivateJSON(writer, request, encodeGrant(grant))
	}
}

type grantRelease func(context.Context, Principal, string, string) (Grant, error)

func endGrantHandler(authenticate Authenticator, service API) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		principal, ok := authorized(writer, request, authenticate, true)
		if !ok {
			return
		}
		if err := service.EndGrant(request.Context(), principal, request.PathValue("request_id")); err != nil {
			WriteError(writer, request, err)
			return
		}
		writer.Header().Set("Cache-Control", "private, no-store")
		writer.WriteHeader(http.StatusNoContent)
	}
}

func releaseGrantHandler(authenticate Authenticator, release grantRelease) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		principal, ok := authorized(writer, request, authenticate, true)
		if !ok {
			return
		}
		var input struct {
			Token string `json:"token"`
		}
		if !decodeJSONBody(writer, request, 4096, &input) {
			writeProblem(writer, request, http.StatusBadRequest, "invalid_grant", "Invalid one-time grant")
			return
		}
		grant, err := release(request.Context(), principal, request.PathValue("request_id"), input.Token)
		if err != nil {
			WriteError(writer, request, err)
			return
		}
		writePrivateJSON(writer, request, encodeGrant(grant))
	}
}

func effectiveResponseExecutionTTL(value int64) int64 {
	if value == 0 {
		return 120
	}
	return value
}

type requestJSON struct {
	ID                  string     `json:"id"`
	OrganizationID      string     `json:"organizationId"`
	SourceDeviceID      string     `json:"sourceDeviceId"`
	IntentEnvelope      string     `json:"intentEnvelope"`
	IntentDigest        string     `json:"intentDigest"`
	State               State      `json:"state"`
	GrantState          GrantState `json:"grantState"`
	IssuedAt            time.Time  `json:"issuedAt"`
	ExpiresAt           time.Time  `json:"expiresAt"`
	ExecutionTTLSeconds int64      `json:"executionTTLSeconds"`
	CreatedAt           time.Time  `json:"createdAt"`
	DecisionDeviceID    *string    `json:"decisionDeviceId,omitempty"`
	DecidedAt           *time.Time `json:"decidedAt,omitempty"`
}

type packetJSON struct {
	Binding   string    `json:"binding"`
	SlotStart time.Time `json:"slotStart"`
	SlotEnd   time.Time `json:"slotEnd"`
	Packet    string    `json:"packet"`
}

type deliveryJSON struct {
	SealedResult string       `json:"sealedResult"`
	OTPPackets   []packetJSON `json:"otpPackets"`
}

type grantJSON struct {
	RequestID     string        `json:"requestId"`
	Token         string        `json:"token"`
	ExpiresAt     time.Time     `json:"expiresAt"`
	ConsumedAt    *time.Time    `json:"consumedAt"`
	ServerTime    *time.Time    `json:"serverTime,omitempty"`
	OTPSlotEndsAt *time.Time    `json:"otpSlotEndsAt,omitempty"`
	Delivery      *deliveryJSON `json:"delivery,omitempty"`
}

// ConsistentGrant reports whether the grant state is possible for the request
// state. An approved request may lack a grant, which is never shown as usable.
func (r Request) ConsistentGrant() bool {
	return r.State == Approved || r.GrantState == GrantNone
}

func (state State) Valid() bool {
	return state == Pending || state == Approved || state == Rejected || state == Expired
}

// encodeRequest refuses a contradictory stored row instead of publishing it.
func encodeRequest(value Request) (requestJSON, bool) {
	if value.ExecutionTTLSeconds < 0 || value.ExecutionTTLSeconds > 86400 || !value.State.Valid() || !value.GrantState.Valid() ||
		!value.ConsistentGrant() || len(value.IntentEnvelope) == 0 {
		return requestJSON{}, false
	}
	return requestJSON{
		ID: value.ID, OrganizationID: value.OrganizationID, SourceDeviceID: value.SourceDeviceID,
		IntentEnvelope: base64.RawURLEncoding.EncodeToString(value.IntentEnvelope),
		IntentDigest:   base64.RawURLEncoding.EncodeToString(value.IntentDigest[:]), State: value.State, GrantState: value.GrantState,
		IssuedAt: value.IssuedAt.UTC(), ExpiresAt: value.ExpiresAt.UTC(), CreatedAt: value.CreatedAt.UTC(),
		DecisionDeviceID: value.DecisionDeviceID, DecidedAt: utc(value.DecidedAt), ExecutionTTLSeconds: effectiveResponseExecutionTTL(value.ExecutionTTLSeconds),
	}, true
}

func encodeGrant(value Grant) grantJSON {
	result := grantJSON{
		RequestID: value.RequestID, Token: base64.RawURLEncoding.EncodeToString(value.Token),
		ExpiresAt: value.ExpiresAt.UTC(), ConsumedAt: utc(value.ConsumedAt),
		ServerTime: value.ServerTime, OTPSlotEndsAt: value.OTPSlotEndsAt,
	}
	if value.Delivery != nil {
		delivery := deliveryJSON{
			SealedResult: base64.RawURLEncoding.EncodeToString(value.Delivery.Sealed),
			OTPPackets:   make([]packetJSON, 0, len(value.Delivery.Packets)),
		}
		for _, packet := range value.Delivery.Packets {
			delivery.OTPPackets = append(delivery.OTPPackets, packetJSON{
				Binding: packet.Binding, SlotStart: packet.SlotStart, SlotEnd: packet.SlotEnd,
				Packet: base64.RawURLEncoding.EncodeToString(packet.Packet),
			})
		}
		result.Delivery = &delivery
	}
	return result
}

func utc(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	converted := value.UTC()
	return &converted
}

// WriteError maps every other failure to one unavailable response, so a storage
// error never reaches the client.
func WriteError(writer http.ResponseWriter, request *http.Request, err error) {
	switch {
	case errors.Is(err, ErrInvalid):
		writeProblem(writer, request, http.StatusBadRequest, "invalid_request", "Invalid action request")
	case errors.Is(err, ErrForbidden):
		writeProblem(writer, request, http.StatusForbidden, "forbidden", "Trusted request device required")
	case errors.Is(err, ErrNotFound):
		writeProblem(writer, request, http.StatusNotFound, "not_found", "Resource not found")
	case errors.Is(err, ErrLimited):
		writer.Header().Set("Retry-After", "60")
		writeProblem(writer, request, http.StatusTooManyRequests, "request_rate_limited", "Too many action requests")
	case errors.Is(err, ErrConflict), errors.Is(err, ErrExpired), errors.Is(err, ErrConsumed):
		writeProblem(writer, request, http.StatusConflict, "request_conflict", "Action request state conflict")
	default:
		writeProblem(writer, request, http.StatusServiceUnavailable, "request_unavailable", "Action requests are unavailable")
	}
}

func authorized(writer http.ResponseWriter, request *http.Request, authenticate Authenticator, mutation bool) (Principal, bool) {
	principal, err := authenticate(request, mutation)
	switch {
	case errors.Is(err, ErrMutation):
		writeProblem(writer, request, http.StatusForbidden, "csrf_required", "Mutation authorization failed")
	case errors.Is(err, ErrUnauthenticated):
		writeProblem(writer, request, http.StatusUnauthorized, "unauthorized", "Authentication required")
	case err != nil: // The store could not answer, which says nothing about the session.
		WriteError(writer, request, err)
	}
	return principal, err == nil
}

func writePrivateJSON(writer http.ResponseWriter, request *http.Request, value any) {
	writePrivateJSONStatus(writer, request, http.StatusOK, value)
}

func writePrivateJSONStatus(writer http.ResponseWriter, request *http.Request, status int, value any) {
	writeJSON(writer, request, status, "application/json", value)
}

func writeProblem(writer http.ResponseWriter, request *http.Request, status int, code, title string) {
	writeJSON(writer, request, status, "application/problem+json", struct {
		Type      string `json:"type"`
		Title     string `json:"title"`
		Status    int    `json:"status"`
		Code      string `json:"code"`
		RequestID string `json:"requestId"`
	}{"https://c6s.app/problems/" + strings.ReplaceAll(code, "_", "-"), title, status, code, writer.Header().Get("X-Request-ID")})
}

func writeJSON(writer http.ResponseWriter, request *http.Request, status int, contentType string, value any) {
	writer.Header().Set("Cache-Control", "private, no-store")
	writer.Header().Set("Content-Type", contentType)
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	writer.WriteHeader(status)
	if request.Method != http.MethodHead {
		_ = json.NewEncoder(writer).Encode(value)
	}
}

func decodeJSONBody(writer http.ResponseWriter, request *http.Request, limit int64, target any) bool {
	mediaType, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || request.ContentLength > limit {
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(writer, request.Body, limit))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return false
	}
	var trailing any
	return errors.Is(decoder.Decode(&trailing), io.EOF)
}

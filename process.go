package relay

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strings"
	"time"
)

// NativeAuthenticator accepts only native bearer sessions. Browsers use the
// general API.
func NativeAuthenticator(lookup func(context.Context, [32]byte) (Principal, error)) Authenticator {
	return func(request *http.Request, _ bool) (Principal, error) {
		token, found := strings.CutPrefix(request.Header.Get("Authorization"), "Bearer ")
		decoded, err := base64.RawURLEncoding.DecodeString(token)
		if !found || len(token) > 128 || err != nil || len(decoded) != 32 {
			return Principal{}, ErrUnauthenticated
		}
		principal, err := lookup(request.Context(), sha256.Sum256([]byte(token)))
		return principal, err
	}
}

// Handler is the whole HTTP surface of the relay process.
func Handler(authenticate Authenticator, service API, ready func(context.Context) error) http.Handler {
	mux := http.NewServeMux()
	Register(mux, authenticate, service)
	mux.HandleFunc("GET /healthz", func(writer http.ResponseWriter, request *http.Request) {
		writeJSON(writer, request, http.StatusOK, "application/json", map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /readyz", func(writer http.ResponseWriter, request *http.Request) {
		if ready(request.Context()) != nil {
			writeJSON(writer, request, http.StatusServiceUnavailable, "application/json", map[string]string{"status": "unavailable"})
			return
		}
		writeJSON(writer, request, http.StatusOK, "application/json", map[string]string{"status": "ok"})
	})
	mux.HandleFunc("/", func(writer http.ResponseWriter, request *http.Request) {
		writeProblem(writer, request, http.StatusNotFound, "not_found", "Resource not found")
	})
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if id, err := NewIdentifier("req_"); err == nil {
			writer.Header().Set("X-Request-ID", id)
		}
		ctx, cancel := context.WithTimeout(request.Context(), 10*time.Second)
		defer cancel()
		mux.ServeHTTP(writer, request.WithContext(ctx))
	})
}

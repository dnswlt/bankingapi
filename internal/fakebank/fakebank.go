// Package fakebank provides a minimal fake of the comdirect API for tests.
package fakebank

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// Password is the password accepted by the fake.
const Password = "test-pin"

// Bank is a fake of the comdirect API.
type Bank struct {
	URL string

	mu        sync.Mutex
	tanType   string
	tan       string
	positions string
	valid     bool // Whether the banking token is valid.
	numLogins int
	numTANs   int // Requested TANs.
	numUsed   int // Submitted TANs, whether correct or not.
}

// New starts a fake bank that uses photoTAN push. It is stopped at the end of the test.
func New(t *testing.T) *Bank {
	b := &Bank{tanType: "P_TAN_PUSH", positions: `[]`}
	mux := http.NewServeMux()
	handle := func(pattern string, h http.HandlerFunc) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			b.mu.Lock()
			defer b.mu.Unlock()
			h(w, r)
		})
	}
	handle("POST /oauth/token", func(w http.ResponseWriter, r *http.Request) {
		token := "LOGIN"
		switch r.PostFormValue("grant_type") {
		case "password":
			b.numLogins++
			if r.PostFormValue("password") != Password {
				w.WriteHeader(http.StatusBadRequest)
				io.WriteString(w, `{"error":"invalid_grant","error_description":"Bad credentials"}`)
				return
			}
		case "cd_secondary":
			token = "BANKING"
			b.valid = true
		default:
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		fmt.Fprintf(w, `{"access_token":%q,"refresh_token":"R","expires_in":599}`, token)
	})
	handle("GET /api/session/clients/user/v1/sessions", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `[{"identifier":"S1"}]`)
	})
	handle("POST /api/session/clients/user/v1/sessions/S1/validate", func(w http.ResponseWriter, r *http.Request) {
		b.numTANs++
		w.Header().Set("x-once-authentication-info", fmt.Sprintf(`{"id":"1","typ":%q,"challenge":"CHALLENGE"}`, b.tanType))
		w.WriteHeader(http.StatusCreated)
	})
	handle("PATCH /api/session/clients/user/v1/sessions/S1", func(w http.ResponseWriter, r *http.Request) {
		b.numUsed++
		if r.Header.Get("x-once-authentication") != b.tan {
			w.WriteHeader(http.StatusUnprocessableEntity)
		}
	})
	data := func(body func() string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !b.valid || r.Header.Get("Authorization") != "Bearer BANKING" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			fmt.Fprintf(w, `{"values":%s}`, body())
		}
	}
	handle("GET /api/banking/clients/user/v2/accounts/balances", data(func() string {
		return `[{"accountId":"A1","account":{"accountDisplayId":"123","iban":"DE00123","accountType":{"key":"CA","text":"Girokonto"}},"balance":{"value":"1234.56","unit":"EUR"}}]`
	}))
	handle("GET /api/brokerage/clients/user/v3/depots", data(func() string { return `[{"depotId":"D1"}]` }))
	handle("GET /api/brokerage/v3/depots/D1/positions", data(func() string { return b.positions }))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	b.URL = srv.URL
	return b
}

// SetTAN makes the bank ask for the given TAN.
func (b *Bank) SetTAN(tanType, tan string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tanType, b.tan = tanType, tan
}

// SetPositions sets the JSON list of positions in the only depot.
func (b *Bank) SetPositions(positions string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.positions = positions
}

// ExpireSession invalidates the current session, if any.
func (b *Bank) ExpireSession() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.valid = false
}

// Counts returns how many logins were started, and how many TANs were requested and submitted.
func (b *Bank) Counts() (logins, tansRequested, tansSubmitted int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.numLogins, b.numTANs, b.numUsed
}

// WriteCredentials writes a credentials file to a new directory and returns its path.
func WriteCredentials(t *testing.T, password string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "credentials.json")
	data := fmt.Sprintf(`{"client_id":"C","client_secret":"S","username":"U","password":%q}`, password)
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

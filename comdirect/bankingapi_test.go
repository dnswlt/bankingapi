package comdirect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

var testCredentials = Credentials{
	ClientID:     "test-client",
	ClientSecret: "test-secret",
	Username:     "12345678",
	Password:     "test-pin",
}

// fakeAPI implements the parts of the comdirect API that are used by Client.
type fakeAPI struct {
	t      *testing.T
	server *httptest.Server

	mu            sync.Mutex
	expiresIn     int    // Lifetime in seconds of new banking tokens.
	refreshStatus int    // If set, token refreshes fail with this HTTP status.
	tan           string // The TAN expected by the server; empty for push TANs.
	activated     bool   // Whether the second factor was confirmed.
	bankingToken  string // The only access token that is valid for banking data.
	numTokens     int
	numRefreshes  int
}

func newFakeAPI(t *testing.T) *fakeAPI {
	f := &fakeAPI{t: t, expiresIn: 600}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /oauth/token", f.handleToken)
	mux.HandleFunc("DELETE /oauth/revoke", f.handleRevoke)
	mux.HandleFunc("GET /api/session/clients/user/v1/sessions", f.handleSessions)
	mux.HandleFunc("POST /api/session/clients/user/v1/sessions/S1/validate", f.handleValidate)
	mux.HandleFunc("PATCH /api/session/clients/user/v1/sessions/S1", f.handleActivate)
	mux.HandleFunc("GET /api/banking/clients/user/v2/accounts/balances", f.banking(
		`{"paging":{"index":0,"matches":1},"values":[{"accountId":"A1","account":{"iban":"DE00","accountType":{"key":"GIRO","text":"Girokonto"}},"balance":{"value":"1234.56","unit":"EUR"}}]}`))
	mux.HandleFunc("GET /api/banking/v1/accounts/A1/transactions", f.banking(
		`{"values":[{"reference":"R1","bookingStatus":"BOOKED","bookingDate":"2026-12-01","amount":{"value":"-9.99","unit":"EUR"}}]}`))
	mux.HandleFunc("GET /api/brokerage/clients/user/v3/depots", f.banking(
		`{"values":[{"depotId":"D1","depotDisplayId":"111"}]}`))
	mux.HandleFunc("GET /api/brokerage/v3/depots/D1/positions", func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("with-attr"); got != "instrument" {
			t.Errorf("want with-attr=instrument, got %q", got)
		}
		f.banking(`{"values":[{
			"depotId":"D1","positionId":"P1","wkn":"710000",
			"quantity":{"value":"1000","unit":"XXX"},
			"currentPrice":{"price":{"value":"58.74","unit":"EUR"},"priceDateTime":"2026-12-22T17:35:12+01"},
			"currentValue":{"value":"58740","unit":"EUR"},
			"profitLossPurchaseRel":"-2.10",
			"instrument":{"wkn":"710000","isin":"DE0007100000","name":"Mercedes-Benz Group AG","staticData":{"currency":"EUR","instrumentType":"SHARE"}}
		}]}`)(w, r)
	})
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeAPI) client(opts ...Option) *Client {
	return NewClient(testCredentials, append([]Option{WithBaseURL(f.server.URL)}, opts...)...)
}

// loggedInClient returns a client that has completed the login.
func (f *fakeAPI) loggedInClient() *Client {
	f.t.Helper()
	c := f.client()
	login, err := c.StartLogin(context.Background())
	if err != nil {
		f.t.Fatalf("StartLogin failed: %v", err)
	}
	if err := c.CompleteLogin(context.Background(), login, f.tan); err != nil {
		f.t.Fatalf("CompleteLogin failed: %v", err)
	}
	return c
}

func (f *fakeAPI) handleToken(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	oauthError := func(status int, key, msg string) {
		w.WriteHeader(status)
		fmt.Fprintf(w, `{"error":%q,"error_description":%q}`, key, msg)
	}
	if r.PostFormValue("client_id") != "test-client" || r.PostFormValue("client_secret") != "test-secret" {
		oauthError(http.StatusUnauthorized, "invalid_client", "Bad client credentials")
		return
	}
	f.numTokens++
	token := fmt.Sprintf("T%d", f.numTokens)
	expiresIn := f.expiresIn
	switch grant := r.PostFormValue("grant_type"); grant {
	case "password":
		if r.PostFormValue("username") != "12345678" || r.PostFormValue("password") != "test-pin" {
			oauthError(http.StatusBadRequest, "invalid_grant", "Bad credentials")
			return
		}
		token = "LOGIN"
	case "cd_secondary":
		if r.PostFormValue("token") != "LOGIN" || !f.activated {
			oauthError(http.StatusBadRequest, "invalid_grant", "Session not activated")
			return
		}
		f.bankingToken = token
	case "refresh_token":
		f.numRefreshes++
		if f.refreshStatus != 0 {
			oauthError(f.refreshStatus, "invalid_grant", "Invalid refresh token")
			return
		}
		if got, want := r.PostFormValue("refresh_token"), "R-"+f.bankingToken; got != want {
			oauthError(http.StatusBadRequest, "invalid_grant", "Unknown refresh token")
			return
		}
		f.bankingToken = token
		expiresIn = 600
	default:
		f.t.Errorf("unexpected grant_type %q", grant)
	}
	json.NewEncoder(w).Encode(map[string]any{
		"access_token":  token,
		"refresh_token": "R-" + token,
		"token_type":    "bearer",
		"expires_in":    expiresIn,
	})
}

func (f *fakeAPI) handleRevoke(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+f.bankingToken {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	f.bankingToken = ""
	w.WriteHeader(http.StatusNoContent)
}

var requestInfoRe = regexp.MustCompile(`^\{"clientRequestId":\{"sessionId":"[0-9a-f]{32}","requestId":"[0-9]{9}"\}\}$`)

func (f *fakeAPI) checkRequest(r *http.Request, token string) bool {
	if got := r.Header.Get("x-http-request-info"); !requestInfoRe.MatchString(got) {
		f.t.Errorf("%s %s: invalid x-http-request-info header: %q", r.Method, r.URL.Path, got)
	}
	return token != "" && r.Header.Get("Authorization") == "Bearer "+token
}

func (f *fakeAPI) handleSessions(w http.ResponseWriter, r *http.Request) {
	if !f.checkRequest(r, "LOGIN") {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	io.WriteString(w, `[{"identifier":"S1","sessionTanActive":false,"activated2FA":false}]`)
}

func (f *fakeAPI) checkSessionBody(r *http.Request) {
	var s Session
	if err := json.NewDecoder(r.Body).Decode(&s); err != nil {
		f.t.Errorf("invalid session body: %v", err)
	}
	if s.GetIdentifier() != "S1" || !s.GetSessionTanActive() || !s.GetActivated2FA() {
		f.t.Errorf("%s: unexpected session body: %+v", r.Method, s)
	}
}

func (f *fakeAPI) handleValidate(w http.ResponseWriter, r *http.Request) {
	f.checkRequest(r, "LOGIN")
	f.checkSessionBody(r)
	w.Header().Set("x-once-authentication-info", `{"id":"TAN1","typ":"P_TAN_PUSH","challenge":"abc","availableTypes":["P_TAN_PUSH"]}`)
	w.WriteHeader(http.StatusCreated)
	io.WriteString(w, `{"identifier":"S1"}`)
}

func (f *fakeAPI) handleActivate(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.checkRequest(r, "LOGIN")
	f.checkSessionBody(r)
	if got := r.Header.Get("x-once-authentication-info"); got != `{"id":"TAN1"}` {
		f.t.Errorf("unexpected x-once-authentication-info header: %q", got)
	}
	if r.Header.Get("x-once-authentication") != f.tan {
		w.Header().Set("x-http-response-info", `{"messages":[{"severity":"ERROR","key":"tan.invalid","message":"TAN ungültig","args":{},"origin":[]}]}`)
		w.WriteHeader(http.StatusUnprocessableEntity)
		return
	}
	f.activated = true
	io.WriteString(w, `{"identifier":"S1"}`)
}

// banking returns a handler that serves data to requests with a valid banking token.
func (f *fakeAPI) banking(data string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if !f.checkRequest(r, f.bankingToken) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		io.WriteString(w, data)
	}
}

func TestLoginAndFetch(t *testing.T) {
	ctx := context.Background()
	f := newFakeAPI(t)
	c := f.client()

	if _, err := c.ListDepots(ctx); !errors.Is(err, ErrLoginRequired) {
		t.Fatalf("want ErrLoginRequired before login, got %v", err)
	}
	login, err := c.StartLogin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if login.Type() != "P_TAN_PUSH" || login.Challenge() != "abc" {
		t.Errorf("unexpected challenge: %q %q", login.Type(), login.Challenge())
	}
	// The login's temporary token must not be mistaken for a valid session.
	if _, err := c.ListDepots(ctx); !errors.Is(err, ErrLoginRequired) {
		t.Fatalf("want ErrLoginRequired during login, got %v", err)
	}
	if err := c.CompleteLogin(ctx, login, ""); err != nil {
		t.Fatal(err)
	}

	balances, err := c.ListAccountBalances(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(balances) != 1 || *balances[0].Balance.Value != "1234.56" || *balances[0].Account.Iban != "DE00" {
		t.Errorf("unexpected balances: %+v", balances)
	}
	txs, err := c.ListAccountTransactions(ctx, "A1")
	if err != nil {
		t.Fatal(err)
	}
	if len(txs) != 1 || *txs[0].Amount.Value != "-9.99" || *txs[0].BookingDate.Date != "2026-12-01" {
		t.Errorf("unexpected transactions: %+v", txs)
	}
	depots, err := c.ListDepots(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(depots) != 1 || depots[0].GetDepotId() != "D1" {
		t.Fatalf("unexpected depots: %+v", depots)
	}
	positions, err := c.GetDepotPositions(ctx, "D1")
	if err != nil {
		t.Fatal(err)
	}
	if len(positions) != 1 {
		t.Fatalf("want 1 position, got %d", len(positions))
	}
	p := positions[0]
	if p.GetWkn() != "710000" || *p.Quantity.Value != "1000" || *p.CurrentPrice.Price.Value != "58.74" ||
		*p.CurrentPrice.Price.Unit != "EUR" || *p.Instrument.Isin != "DE0007100000" {
		t.Errorf("unexpected position: %+v", p)
	}
	wantTime := time.Date(2026, 12, 22, 16, 35, 12, 0, time.UTC)
	if got := p.CurrentPrice.PriceDateTime.GetDateTime(); !got.Equal(wantTime) {
		t.Errorf("want price time %v, got %v", wantTime, got)
	}
}

func TestLoginWithTAN(t *testing.T) {
	ctx := context.Background()
	f := newFakeAPI(t)
	f.tan = "123456"
	c := f.client()
	login, err := c.StartLogin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	err = c.CompleteLogin(ctx, login, "999999")
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("want APIError for wrong TAN, got %v", err)
	}
	if apiErr.StatusCode != 422 || len(apiErr.Messages) != 1 || apiErr.Messages[0].Key != "tan.invalid" {
		t.Errorf("unexpected error: %+v", apiErr)
	}
	if c.OAuthToken() != (OAuthToken{}) {
		t.Error("client has a token after a failed login")
	}
	if err := c.CompleteLogin(ctx, login, "123456"); err != nil {
		t.Errorf("CompleteLogin failed for correct TAN: %v", err)
	}
}

func TestLoginWrongPassword(t *testing.T) {
	f := newFakeAPI(t)
	cred := testCredentials
	cred.Password = "wrong-pin"
	_, err := NewClient(cred, WithBaseURL(f.server.URL)).StartLogin(context.Background())
	if err == nil || !strings.Contains(err.Error(), "invalid_grant: Bad credentials") {
		t.Errorf("want error with explanation, got %v", err)
	}
	if errors.Is(err, ErrLoginRequired) {
		t.Error("wrong password reported as ErrLoginRequired")
	}
	for _, secret := range []string{cred.Password, cred.ClientSecret} {
		if strings.Contains(fmt.Sprint(err), secret) {
			t.Errorf("error leaks credentials: %v", err)
		}
	}
}

func TestResumeSession(t *testing.T) {
	f := newFakeAPI(t)
	token := f.loggedInClient().OAuthToken()
	if _, err := f.client(WithOAuthToken(token)).ListDepots(context.Background()); err != nil {
		t.Errorf("ListDepots failed with existing token: %v", err)
	}
	if f.numRefreshes != 0 {
		t.Errorf("valid token was refreshed %d times", f.numRefreshes)
	}
}

func TestConcurrentRequestsRefreshOnce(t *testing.T) {
	f := newFakeAPI(t)
	f.expiresIn = 1 // Less than tokenRefreshMargin.
	c := f.loggedInClient()
	before := c.OAuthToken()

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.ListDepots(context.Background()); err != nil {
				t.Errorf("ListDepots failed: %v", err)
			}
		}()
	}
	wg.Wait()
	if f.numRefreshes != 1 {
		t.Errorf("want 1 refresh, got %d", f.numRefreshes)
	}
	if after := c.OAuthToken(); after == before {
		t.Error("client still has the old token")
	}
}

func TestRefreshRejected(t *testing.T) {
	f := newFakeAPI(t)
	f.expiresIn = 1
	f.refreshStatus = http.StatusBadRequest
	c := f.loggedInClient()
	for i := 0; i < 2; i++ {
		if _, err := c.ListDepots(context.Background()); !errors.Is(err, ErrLoginRequired) {
			t.Errorf("want ErrLoginRequired, got %v", err)
		}
	}
	if f.numRefreshes != 1 {
		t.Errorf("rejected token was used for %d refreshes", f.numRefreshes)
	}
}

func TestRefreshTemporaryFailure(t *testing.T) {
	f := newFakeAPI(t)
	f.expiresIn = 1
	f.refreshStatus = http.StatusServiceUnavailable
	c := f.loggedInClient()
	_, err := c.ListDepots(context.Background())
	if err == nil || errors.Is(err, ErrLoginRequired) {
		t.Errorf("want an error other than ErrLoginRequired, got %v", err)
	}
	f.refreshStatus = 0
	if _, err := c.ListDepots(context.Background()); err != nil {
		t.Errorf("client did not recover: %v", err)
	}
}

func TestSessionRevokedByServer(t *testing.T) {
	f := newFakeAPI(t)
	c := f.loggedInClient()
	f.bankingToken = "OTHER"
	_, err := c.ListDepots(context.Background())
	if !errors.Is(err, ErrLoginRequired) {
		t.Errorf("want ErrLoginRequired, got %v", err)
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized {
		t.Errorf("want APIError with status 401, got %v", err)
	}
}

func TestLogout(t *testing.T) {
	ctx := context.Background()
	f := newFakeAPI(t)
	c := f.loggedInClient()
	for i := 0; i < 2; i++ { // Logging out twice is fine.
		if err := c.Logout(ctx); err != nil {
			t.Fatalf("Logout failed: %v", err)
		}
	}
	if f.bankingToken != "" {
		t.Error("token was not revoked")
	}
	if _, err := c.ListDepots(ctx); !errors.Is(err, ErrLoginRequired) {
		t.Errorf("want ErrLoginRequired after logout, got %v", err)
	}
}

func TestCanceledContext(t *testing.T) {
	c := newFakeAPI(t).loggedInClient()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.ListDepots(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("want context.Canceled, got %v", err)
	}
}

func TestSaveOAuthToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token.json")
	if _, err := LoadOAuthToken(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("want os.ErrNotExist, got %v", err)
	}
	// Files written by earlier versions were readable by everyone.
	if err := os.WriteFile(path, []byte(strings.Repeat("x", 1000)), 0o644); err != nil {
		t.Fatal(err)
	}
	want := OAuthToken{AccessToken: "A", RefreshToken: "R", AccessTokenExpireTime: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	if err := SaveOAuthToken(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := LoadOAuthToken(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Errorf("want %v, got %v", want, got)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("want permissions 0600, got %o", perm)
	}
}

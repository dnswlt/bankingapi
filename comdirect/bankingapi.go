// Package comdirect provides read-only access to the comdirect REST API.
//
// Create a [Client] and log in using [Client.StartLogin] and [Client.CompleteLogin].
// The login has two steps because the user must confirm it with a second factor.
// Afterwards, the client keeps the session alive for as long as it is used regularly.
// Methods return [ErrLoginRequired] once a new login is necessary.
//
// API documentation:
//   - https://www.comdirect.de/cms/media/comdirect_REST_API_Dokumentation.pdf
//   - https://kunde.comdirect.de/cms/media/comdirect_rest_api_swagger.json
package comdirect

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// DefaultBaseURL is the URL of comdirect's production API.
const DefaultBaseURL = "https://api.comdirect.de"

const defaultTimeout = 30 * time.Second

// Client is a client for the comdirect REST API.
// It is safe for concurrent use by multiple goroutines.
type Client struct {
	credentials Credentials
	baseURL     string
	httpClient  *http.Client
	sessionID   string // Session ID created by the client, used in the x-http-request-info header

	mu    sync.Mutex // Guards token.
	token OAuthToken // Empty if the client is not logged in.
}

// Option configures optional settings of a [Client].
type Option func(*Client)

// WithOAuthToken makes the client resume the session of an earlier client.
// The token must come from a client that was logged in.
func WithOAuthToken(token OAuthToken) Option {
	return func(c *Client) { c.token = token }
}

// WithHTTPClient sets the HTTP client to use. The default is a client with a 30s timeout.
func WithHTTPClient(httpClient *http.Client) Option {
	return func(c *Client) { c.httpClient = httpClient }
}

// WithBaseURL replaces [DefaultBaseURL], e.g. to use a fake server in tests.
func WithBaseURL(baseURL string) Option {
	return func(c *Client) { c.baseURL = strings.TrimSuffix(baseURL, "/") }
}

// NewClient returns a new client. It does not send any requests.
func NewClient(cred Credentials, opts ...Option) *Client {
	c := &Client{
		credentials: cred,
		baseURL:     DefaultBaseURL,
		httpClient:  &http.Client{Timeout: defaultTimeout},
		sessionID:   newSessionID(),
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// newSessionID returns a random session ID of 32 hexadecimal digits.
func newSessionID() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		panic("failed to generate random bytes: " + err.Error())
	}
	return hex.EncodeToString(buf)
}

func formBody(form url.Values) io.Reader {
	return strings.NewReader(form.Encode())
}

// newAPIRequest creates a request for the REST API (as opposed to the OAuth endpoints).
// If body is not nil, it is sent as JSON.
func (c *Client) newAPIRequest(ctx context.Context, method, path, accessToken string, body any) (*http.Request, error) {
	var bodyReader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal request body: %w", err)
		}
		bodyReader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+"/api"+path, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)

	// The request ID must have 9 digits. We are using HHMMSSsss.
	now := time.Now()
	requestID := now.Format("150405") + fmt.Sprintf("%03d", now.Nanosecond()/1e6)
	// Both IDs consist of (hex) digits only, so no escaping is needed.
	req.Header.Set("x-http-request-info",
		fmt.Sprintf(`{"clientRequestId":{"sessionId":"%s","requestId":"%s"}}`, c.sessionID, requestID))
	return req, nil
}

// send sends the request and decodes the JSON response into result, unless result is nil.
// It returns an APIError if the response has an HTTP error status.
func (c *Client) send(req *http.Request, result any) (http.Header, error) {
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		// Drain the body so that the connection can be reused.
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}()
	if resp.StatusCode >= 400 {
		return nil, newAPIError(resp)
	}
	if result != nil {
		if err := json.NewDecoder(resp.Body).Decode(result); err != nil {
			return nil, fmt.Errorf("failed to parse JSON response: %w", err)
		}
	}
	return resp.Header, nil
}

func getResource[T any](ctx context.Context, c *Client, path string) (*T, error) {
	accessToken, err := c.accessToken(ctx)
	if err != nil {
		return nil, err
	}
	req, err := c.newAPIRequest(ctx, http.MethodGet, path, accessToken, nil)
	if err != nil {
		return nil, err
	}
	var result T
	if _, err := c.send(req, &result); err != nil {
		if hasStatus(err, http.StatusUnauthorized) {
			return nil, fmt.Errorf("%w: %w", ErrLoginRequired, err)
		}
		return nil, err
	}
	return &result, nil
}

// ListAccountBalances returns the balances of all accounts, including the accounts' master data.
func (c *Client) ListAccountBalances(ctx context.Context) ([]AccountBalance, error) {
	result, err := getResource[ListResourceAccountBalance](
		ctx, c, "/banking/clients/user/v2/accounts/balances")
	if err != nil {
		return nil, fmt.Errorf("failed to get account balances: %w", err)
	}
	return result.GetValues(), nil
}

// ListAccountTransactions returns the most recent transactions of the given account.
//
// The API returns transactions in pages. Only the first page is fetched, so the
// result may be incomplete.
func (c *Client) ListAccountTransactions(ctx context.Context, accountID string) ([]AccountTransaction, error) {
	result, err := getResource[ListResourceAccountTransaction](
		ctx, c, fmt.Sprintf("/banking/v1/accounts/%s/transactions", url.PathEscape(accountID)))
	if err != nil {
		return nil, fmt.Errorf("failed to get account transactions: %w", err)
	}
	return result.GetValues(), nil
}

// ListDepots returns the master data of all securities accounts.
func (c *Client) ListDepots(ctx context.Context) ([]Depot, error) {
	result, err := getResource[ListResourceDepot](
		ctx, c, "/brokerage/clients/user/v3/depots")
	if err != nil {
		return nil, fmt.Errorf("failed to get depots: %w", err)
	}
	return result.GetValues(), nil
}

// GetDepotPositions returns all positions of the given securities account.
// Each position includes its instrument data, e.g. the ISIN.
func (c *Client) GetDepotPositions(ctx context.Context, depotID string) ([]DepotPosition, error) {
	result, err := getResource[ListResourceDepotPosition](
		ctx, c, fmt.Sprintf("/brokerage/v3/depots/%s/positions?with-attr=instrument", url.PathEscape(depotID)))
	if err != nil {
		return nil, fmt.Errorf("failed to get depot positions: %w", err)
	}
	return result.GetValues(), nil
}

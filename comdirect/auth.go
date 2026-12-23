package comdirect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"time"
)

// Tokens are refreshed if they expire within this duration.
const tokenRefreshMargin = 30 * time.Second

// Credentials contains everything needed to log in to the API.
type Credentials struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	Username     string `json:"username"`
	Password     string `json:"password"`
}

// OAuthToken contains the tokens relevant for authentication in
// REST requests to the API.
//
// The refresh token usually lives longer than the access token, but the API does
// not tell for how long.
type OAuthToken struct {
	AccessToken           string    `json:"accessToken"`
	RefreshToken          string    `json:"refreshToken"`
	AccessTokenExpireTime time.Time `json:"accessTokenExpireTime"`
}

type oAuthTokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
}

type authenticationInfo struct {
	ID        string `json:"id"`
	Typ       string `json:"typ,omitempty"`
	Challenge string `json:"challenge,omitempty"`
}

// LoginChallenge is a login that is waiting for the user's second factor.
type LoginChallenge struct {
	token    OAuthToken // Only valid for completing the login, not for accessing data.
	session  *Session
	authInfo authenticationInfo
}

// Type returns the TAN type as sent by the API, e.g. "P_TAN_PUSH" if the user
// has to confirm the login in the photoTAN app.
func (l *LoginChallenge) Type() string {
	return l.authInfo.Typ
}

// Challenge returns the data needed to obtain the TAN, if any.
// Its meaning depends on the TAN type, e.g. an image for photoTAN.
func (l *LoginChallenge) Challenge() string {
	return l.authInfo.Challenge
}

// LoadCredentials reads Credentials as JSON from the given file.
func LoadCredentials(filePath string) (Credentials, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return Credentials{}, fmt.Errorf("failed to read credentials file: %w", err)
	}
	var cred Credentials
	if err := json.Unmarshal(data, &cred); err != nil {
		return Credentials{}, fmt.Errorf("failed to parse credentials file: %w", err)
	}
	return cred, nil
}

// LoadOAuthToken reads an OAuthToken as JSON from the given file.
// The returned error wraps os.ErrNotExist if the file does not exist.
func LoadOAuthToken(filePath string) (OAuthToken, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return OAuthToken{}, fmt.Errorf("failed to read OAuth token file: %w", err)
	}
	var token OAuthToken
	if err := json.Unmarshal(data, &token); err != nil {
		return OAuthToken{}, fmt.Errorf("failed to parse OAuth token file: %w", err)
	}
	return token, nil
}

// SaveOAuthToken saves the given token as JSON to filePath.
// The token grants access to the user's accounts, so only the
// current user gets permission to read the file.
func SaveOAuthToken(filePath string, token OAuthToken) error {
	data, err := json.Marshal(token)
	if err != nil {
		return fmt.Errorf("failed to marshal OAuth token: %w", err)
	}
	f, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("failed to create OAuth token file: %w", err)
	}
	// The mode passed to OpenFile has no effect on existing files.
	err = f.Chmod(0o600)
	if err == nil {
		_, err = f.Write(data)
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return fmt.Errorf("failed to save OAuth token: %w", err)
	}
	return nil
}

// requestToken requests a new OAuth token. The client's ID and secret are added to form.
func (c *Client) requestToken(ctx context.Context, form url.Values) (OAuthToken, error) {
	form.Set("client_id", c.credentials.ClientID)
	form.Set("client_secret", c.credentials.ClientSecret)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/oauth/token", formBody(form))
	if err != nil {
		return OAuthToken{}, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	now := time.Now()
	var resp oAuthTokenResponse
	if _, err := c.send(req, &resp); err != nil {
		return OAuthToken{}, err
	}
	if resp.AccessToken == "" {
		return OAuthToken{}, errors.New("response contains no access token")
	}
	return OAuthToken{
		AccessToken:           resp.AccessToken,
		RefreshToken:          resp.RefreshToken,
		AccessTokenExpireTime: now.Add(time.Duration(resp.ExpiresIn) * time.Second),
	}, nil
}

// StartLogin starts a new login with the client's credentials and requests a TAN.
// The user typically receives a notification on their phone. Call [Client.CompleteLogin]
// once the user has confirmed it.
//
// An existing session of the client remains usable until the login is completed.
//
// Only call StartLogin if the user asked for it, and never retry it automatically:
// comdirect locks the user's access to online banking if five TANs were requested
// without using a correct one in between.
func (c *Client) StartLogin(ctx context.Context) (*LoginChallenge, error) {
	token, err := c.requestToken(ctx, url.Values{
		"grant_type": {"password"},
		"username":   {c.credentials.Username},
		"password":   {c.credentials.Password},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to fetch OAuth token: %w", err)
	}
	session, err := c.fetchSession(ctx, token)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch session: %w", err)
	}
	authInfo, err := c.requestTAN(ctx, token, session)
	if err != nil {
		return nil, fmt.Errorf("failed to request TAN: %w", err)
	}
	return &LoginChallenge{token: token, session: session, authInfo: authInfo}, nil
}

// CompleteLogin completes a login after the user has confirmed it.
// The tan must be empty if the user confirmed the login in the photoTAN app.
//
// Never retry CompleteLogin automatically: comdirect locks the user's access to
// online banking after three wrong TANs.
func (c *Client) CompleteLogin(ctx context.Context, login *LoginChallenge, tan string) error {
	if err := c.activateSession(ctx, login, tan); err != nil {
		return fmt.Errorf("failed to activate session: %w", err)
	}
	token, err := c.requestToken(ctx, url.Values{
		"grant_type": {"cd_secondary"},
		"token":      {login.token.AccessToken},
	})
	if err != nil {
		return fmt.Errorf("failed to fetch OAuth token for banking access: %w", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.token = token
	return nil
}

// Logout revokes the client's token. It does nothing if the client is not logged in.
func (c *Client) Logout(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token.AccessToken == "" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.baseURL+"/oauth/revoke", nil)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Bearer "+c.token.AccessToken)
	if _, err := c.send(req, nil); err != nil {
		return fmt.Errorf("failed to revoke token: %w", err)
	}
	c.token = OAuthToken{}
	return nil
}

// OAuthToken returns the client's current token. It is empty if the client is not logged in.
//
// Tokens are refreshed automatically, which replaces the previous one. Callers that
// store the token should thus do so after their last request, not just after the login.
func (c *Client) OAuthToken() OAuthToken {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.token
}

// accessToken returns a valid access token, refreshing the current one if necessary.
func (c *Client) accessToken(ctx context.Context) (string, error) {
	// Hold the lock while refreshing: a refresh replaces both tokens, so
	// concurrent requests must wait for the new ones instead of refreshing, too.
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token.AccessToken == "" {
		return "", ErrLoginRequired
	}
	if time.Until(c.token.AccessTokenExpireTime) > tokenRefreshMargin {
		return c.token.AccessToken, nil
	}
	token, err := c.requestToken(ctx, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {c.token.RefreshToken},
	})
	if hasStatus(err, http.StatusBadRequest, http.StatusUnauthorized) {
		c.token = OAuthToken{}
		return "", fmt.Errorf("%w: failed to refresh OAuth token: %w", ErrLoginRequired, err)
	}
	if err != nil {
		return "", fmt.Errorf("failed to refresh OAuth token: %w", err)
	}
	c.token = token
	return token.AccessToken, nil
}

func (c *Client) fetchSession(ctx context.Context, token OAuthToken) (*Session, error) {
	req, err := c.newAPIRequest(ctx, http.MethodGet, "/session/clients/user/v1/sessions", token.AccessToken, nil)
	if err != nil {
		return nil, err
	}
	var sessions []*Session
	if _, err := c.send(req, &sessions); err != nil {
		return nil, err
	}
	if len(sessions) != 1 || sessions[0] == nil {
		return nil, fmt.Errorf("expected exactly one session, got %d", len(sessions))
	}
	return sessions[0], nil
}

func (c *Client) requestTAN(ctx context.Context, token OAuthToken, session *Session) (authenticationInfo, error) {
	session.SetActivated2FA(true)
	session.SetSessionTanActive(true)
	path := fmt.Sprintf("/session/clients/user/v1/sessions/%s/validate", url.PathEscape(session.GetIdentifier()))
	req, err := c.newAPIRequest(ctx, http.MethodPost, path, token.AccessToken, session)
	if err != nil {
		return authenticationInfo{}, err
	}
	// The response body repeats the session, only the header is relevant.
	header, err := c.send(req, nil)
	if err != nil {
		return authenticationInfo{}, err
	}
	var info authenticationInfo
	if err := json.Unmarshal([]byte(header.Get("x-once-authentication-info")), &info); err != nil {
		return authenticationInfo{}, fmt.Errorf("failed to parse x-once-authentication-info header: %w", err)
	}
	return info, nil
}

func (c *Client) activateSession(ctx context.Context, login *LoginChallenge, tan string) error {
	path := fmt.Sprintf("/session/clients/user/v1/sessions/%s", url.PathEscape(login.session.GetIdentifier()))
	req, err := c.newAPIRequest(ctx, http.MethodPatch, path, login.token.AccessToken, login.session)
	if err != nil {
		return err
	}
	info, err := json.Marshal(authenticationInfo{ID: login.authInfo.ID})
	if err != nil {
		return fmt.Errorf("failed to marshal authentication info: %w", err)
	}
	req.Header.Set("x-once-authentication-info", string(info))
	if tan != "" {
		req.Header.Set("x-once-authentication", tan)
	}
	_, err = c.send(req, nil)
	return err
}

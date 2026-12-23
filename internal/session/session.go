// Package session manages comdirect sessions that are shared by several programs
// and outlive them. All state is stored next to the user's credentials file.
package session

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"

	"github.com/dnswlt/bankingapi/comdirect"
)

const (
	tokenFile        = ".bankingapi_oauth_token"
	loginAttemptFile = ".bankingapi_login_attempt_%d"
)

// MaxLoginAttempts limits the number of logins in a row that were not completed.
//
// comdirect locks the user's access to online banking after three wrong TANs, and if
// five TANs were requested without using one. The limit stays below both.
const MaxLoginAttempts = 2

// ErrTooManyLogins is returned if MaxLoginAttempts is reached.
var ErrTooManyLogins = fmt.Errorf("refusing to log in: the last %d logins were not completed, "+
	"and comdirect locks your access if this continues", MaxLoginAttempts)

// Session provides access to the stored session of a user.
type Session struct {
	cred comdirect.Credentials
	dir  string
	opts []comdirect.Option
}

// Open returns the session for the given credentials file.
func Open(credentialsPath string, opts ...comdirect.Option) (*Session, error) {
	cred, err := comdirect.LoadCredentials(credentialsPath)
	if err != nil {
		return nil, err
	}
	return &Session{cred: cred, dir: filepath.Dir(credentialsPath), opts: opts}, nil
}

// HasPassword reports whether the credentials file contains the password.
func (s *Session) HasPassword() bool {
	return s.cred.Password != ""
}

func (s *Session) tokenPath() string {
	return filepath.Join(s.dir, tokenFile)
}

func (s *Session) attemptPath(i int) string {
	return filepath.Join(s.dir, fmt.Sprintf(loginAttemptFile, i))
}

// Do calls f with a client for the stored session, and stores the session again,
// since f's requests may have refreshed it. The returned error wraps
// comdirect.ErrLoginRequired if a new login is necessary.
func (s *Session) Do(f func(c *comdirect.Client) error) error {
	// Always read the token from disk: other programs may have replaced it.
	token, err := comdirect.LoadOAuthToken(s.tokenPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return comdirect.ErrLoginRequired
		}
		return err
	}
	c := s.newClient(s.cred, comdirect.WithOAuthToken(token))
	err = f(c)
	if newToken := c.OAuthToken(); newToken != token {
		err = errors.Join(err, comdirect.SaveOAuthToken(s.tokenPath(), newToken))
	}
	return err
}

func (s *Session) newClient(cred comdirect.Credentials, opts ...comdirect.Option) *comdirect.Client {
	return comdirect.NewClient(cred, append(opts, s.opts...)...)
}

// CheckLoginAllowed returns ErrTooManyLogins if StartLogin would refuse to log in.
func (s *Session) CheckLoginAllowed() error {
	for i := 1; i <= MaxLoginAttempts; i++ {
		if _, err := os.Lstat(s.attemptPath(i)); errors.Is(err, os.ErrNotExist) {
			return nil
		} else if err != nil {
			return fmt.Errorf("cannot check login attempts: %w", err)
		}
	}
	return ErrTooManyLogins
}

// ResetLoginAttempts allows new logins after ErrTooManyLogins.
func (s *Session) ResetLoginAttempts() error {
	var errs []error
	for i := 1; i <= MaxLoginAttempts; i++ {
		if err := os.Remove(s.attemptPath(i)); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// recordLoginAttempt stores that a login is started and returns the path of its file.
// Each attempt is a file of its own, because creating a file is atomic: programs
// that run in parallel cannot exceed the limit together.
func (s *Session) recordLoginAttempt() (string, error) {
	for i := 1; i <= MaxLoginAttempts; i++ {
		path := s.attemptPath(i)
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("cannot record login attempt: %w", err)
		}
		return path, f.Close()
	}
	return "", ErrTooManyLogins
}

// Login is a login that is waiting for the user's confirmation.
type Login struct {
	session   *Session
	client    *comdirect.Client
	challenge *comdirect.LoginChallenge
	used      bool
}

// StartLogin starts a login, which requests a TAN. It must only be called if the user
// asked for it. The password is ignored if the credentials file contains one.
//
// The login counts as failed until it is completed.
func (s *Session) StartLogin(ctx context.Context, password string) (*Login, error) {
	cred := s.cred
	if !s.HasPassword() {
		cred.Password = password
	}
	if cred.Password == "" {
		return nil, errors.New("the password is missing")
	}
	attempt, err := s.recordLoginAttempt()
	if err != nil {
		return nil, err
	}
	client := s.newClient(cred)
	challenge, err := client.StartLogin(ctx)
	if err != nil {
		if isDialError(err) {
			// Without a connection, the bank did not see this attempt.
			err = errors.Join(err, os.Remove(attempt))
		}
		return nil, err
	}
	return &Login{session: s, client: client, challenge: challenge}, nil
}

func isDialError(err error) bool {
	var opErr *net.OpError
	return errors.As(err, &opErr) && opErr.Op == "dial"
}

// Type returns the TAN type, see [comdirect.LoginChallenge.Type].
func (l *Login) Type() string {
	return l.challenge.Type()
}

// Challenge returns the TAN challenge, see [comdirect.LoginChallenge.Challenge].
func (l *Login) Challenge() string {
	return l.challenge.Challenge()
}

// Complete completes the login and stores the new session. It can only be called once,
// even if it fails, because another try could count as another wrong TAN.
func (l *Login) Complete(ctx context.Context, tan string) error {
	if l.used {
		return errors.New("the login was already used")
	}
	l.used = true
	if err := l.client.CompleteLogin(ctx, l.challenge, tan); err != nil {
		return err
	}
	return errors.Join(
		l.session.ResetLoginAttempts(),
		comdirect.SaveOAuthToken(l.session.tokenPath(), l.client.OAuthToken()))
}

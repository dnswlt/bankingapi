package session

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/dnswlt/bankingapi/comdirect"
	"github.com/dnswlt/bankingapi/internal/fakebank"
)

func open(t *testing.T, path, url string) *Session {
	t.Helper()
	s, err := Open(path, comdirect.WithBaseURL(url))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func listDepots(s *Session) error {
	return s.Do(func(c *comdirect.Client) error {
		_, err := c.ListDepots(context.Background())
		return err
	})
}

func TestSessionIsShared(t *testing.T) {
	ctx := context.Background()
	bank := fakebank.New(t)
	path := fakebank.WriteCredentials(t, "")
	s := open(t, path, bank.URL)
	if err := listDepots(s); !errors.Is(err, comdirect.ErrLoginRequired) {
		t.Fatalf("want ErrLoginRequired, got %v", err)
	}
	login, err := s.StartLogin(ctx, fakebank.Password)
	if err != nil {
		t.Fatal(err)
	}
	if err := login.Complete(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if err := listDepots(open(t, path, bank.URL)); err != nil {
		t.Errorf("another program cannot use the session: %v", err)
	}
	bank.ExpireSession()
	if err := listDepots(s); !errors.Is(err, comdirect.ErrLoginRequired) {
		t.Errorf("want ErrLoginRequired for expired session, got %v", err)
	}
}

func TestLoginLimit(t *testing.T) {
	ctx := context.Background()
	bank := fakebank.New(t)
	path := fakebank.WriteCredentials(t, "")
	// One wrong password, and one login that is not completed.
	if _, err := open(t, path, bank.URL).StartLogin(ctx, "wrong"); err == nil {
		t.Fatal("wrong password was accepted")
	}
	if _, err := open(t, path, bank.URL).StartLogin(ctx, fakebank.Password); err != nil {
		t.Fatal(err)
	}
	// The limit applies to all programs, and also after a restart.
	s := open(t, path, bank.URL)
	if err := s.CheckLoginAllowed(); !errors.Is(err, ErrTooManyLogins) {
		t.Errorf("want ErrTooManyLogins, got %v", err)
	}
	if _, err := s.StartLogin(ctx, fakebank.Password); !errors.Is(err, ErrTooManyLogins) {
		t.Errorf("want ErrTooManyLogins, got %v", err)
	}
	if logins, _, _ := bank.Counts(); logins != 2 {
		t.Errorf("want 2 logins, got %d", logins)
	}
	if err := s.ResetLoginAttempts(); err != nil {
		t.Fatal(err)
	}
	login, err := s.StartLogin(ctx, fakebank.Password)
	if err != nil {
		t.Fatalf("login failed after reset: %v", err)
	}
	if err := login.Complete(ctx, ""); err != nil {
		t.Fatal(err)
	}
	// A successful login resets the count: two more are possible.
	for i := 0; i < MaxLoginAttempts; i++ {
		if _, err := s.StartLogin(ctx, fakebank.Password); err != nil {
			t.Errorf("login %d failed: %v", i, err)
		}
	}
}

func TestLoginLimitConcurrent(t *testing.T) {
	bank := fakebank.New(t)
	path := fakebank.WriteCredentials(t, "")
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		s := open(t, path, bank.URL)
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = s.StartLogin(context.Background(), fakebank.Password)
		}()
	}
	wg.Wait()
	if logins, tans, _ := bank.Counts(); logins != MaxLoginAttempts || tans != MaxLoginAttempts {
		t.Errorf("want %d logins and TANs, got %d and %d", MaxLoginAttempts, logins, tans)
	}
}

func TestLoginIsUsedOnce(t *testing.T) {
	ctx := context.Background()
	bank := fakebank.New(t)
	bank.SetTAN("M_TAN", "123456")
	login, err := open(t, fakebank.WriteCredentials(t, ""), bank.URL).StartLogin(ctx, fakebank.Password)
	if err != nil {
		t.Fatal(err)
	}
	for _, tan := range []string{"999999", "123456"} {
		if err := login.Complete(ctx, tan); err == nil {
			t.Errorf("want error for TAN %s", tan)
		}
	}
	if _, _, submitted := bank.Counts(); submitted != 1 {
		t.Errorf("want 1 submitted TAN, got %d", submitted)
	}
}

func TestOfflineLoginDoesNotCount(t *testing.T) {
	// Nothing listens on port 1.
	s := open(t, fakebank.WriteCredentials(t, ""), "http://127.0.0.1:1")
	for i := 0; i < MaxLoginAttempts+1; i++ {
		if _, err := s.StartLogin(context.Background(), "pin"); err == nil || errors.Is(err, ErrTooManyLogins) {
			t.Fatalf("want a connection error, got %v", err)
		}
	}
}

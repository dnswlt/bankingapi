package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/dnswlt/bankingapi/comdirect"
	"github.com/dnswlt/bankingapi/internal/fakebank"
	"github.com/dnswlt/bankingapi/internal/session"
	"github.com/google/go-cmp/cmp"
)

// conn talks to a running importer, like kontoo does.
type conn struct {
	t   *testing.T
	in  io.Writer
	out *bufio.Reader
}

func start(t *testing.T, bank *fakebank.Bank, credentialsPath string) *conn {
	t.Helper()
	s, err := session.Open(credentialsPath, comdirect.WithBaseURL(bank.URL))
	if err != nil {
		t.Fatal(err)
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan error)
	go func() {
		done <- (&importer{session: s}).serve(context.Background(), inR, outW)
	}()
	t.Cleanup(func() {
		inW.Close()
		if err := <-done; err != nil {
			t.Errorf("serve failed: %v", err)
		}
	})
	return &conn{t: t, in: inW, out: bufio.NewReader(outR)}
}

func (c *conn) sendRaw(line string) response {
	c.t.Helper()
	if _, err := io.WriteString(c.in, line+"\n"); err != nil {
		c.t.Fatal(err)
	}
	reply, err := c.out.ReadBytes('\n')
	if err != nil {
		c.t.Fatal(err)
	}
	var resp response
	if err := json.Unmarshal(reply, &resp); err != nil {
		c.t.Fatalf("invalid response %q: %v", reply, err)
	}
	return resp
}

func (c *conn) fetch() response {
	c.t.Helper()
	return c.sendRaw(`{"method":"fetch"}`)
}

func (c *conn) submit(f *form, values map[string]string) response {
	c.t.Helper()
	if f == nil {
		c.t.Fatal("there is no form to submit")
	}
	line, err := json.Marshal(request{Method: methodSubmit, Form: f.ID, Values: values})
	if err != nil {
		c.t.Fatal(err)
	}
	return c.sendRaw(string(line))
}

var password = map[string]string{"password": fakebank.Password}

func checkCounts(t *testing.T, bank *fakebank.Bank, logins, requested, submitted int) {
	t.Helper()
	l, r, s := bank.Counts()
	if l != logins || r != requested || s != submitted {
		t.Errorf("want %d logins, %d requested and %d submitted TANs, got %d, %d, %d", logins, requested, submitted, l, r, s)
	}
}

func TestLoginAndFetch(t *testing.T) {
	bank := fakebank.New(t)
	bank.SetPositions(`[
		{"wkn":"TEST01","quantity":{"value":"5000","unit":"EUR"},"currentPrice":{"price":{"value":"97.125","unit":"XXC"},"priceDateTime":"2026-12-22T17:35:12+01"},"instrument":{"isin":"XS0000000001","name":"Bond"}},
		{"wkn":"POINTS","quantity":{"value":"1","unit":"XXX"},"currentPrice":{"price":{"value":"97.125","unit":"XXP"},"priceDateTime":"2026-12-22T17:35:12+01"},"instrument":{"name":"Index"}}]`)
	path := fakebank.WriteCredentials(t, "")
	c := start(t, bank, path)

	resp := c.fetch()
	if resp.Form == nil || len(resp.Form.Fields) != 1 || resp.Form.Fields[0].Type != "password" {
		t.Fatalf("want password form, got %+v", resp)
	}
	checkCounts(t, bank, 0, 0, 0) // Fetching must not start a login.
	resp = c.submit(resp.Form, password)
	if resp.Form == nil || len(resp.Form.Fields) != 0 {
		t.Fatalf("want form without fields for push TAN, got %+v", resp)
	}
	checkCounts(t, bank, 1, 1, 0)
	resp = c.submit(resp.Form, nil)
	want := &data{
		Accounts: []account{{Name: "Girokonto", IBAN: "DE00123", Number: "123", Currency: "EUR", Balance: "1234.56",
			Date: time.Now().Format(dateFormat)}},
		Positions: []position{{Name: "Bond", ISIN: "XS0000000001", WKN: "TEST01", Quantity: "5000", Currency: "EUR",
			Price: "0.97125", Date: "2026-12-22"}},
		Warnings: []string{`Position POINTS Index was left out: unsupported units "XXX" (quantity) and "XXP" (price)`},
	}
	if diff := cmp.Diff(want, resp.Data); diff != "" {
		t.Fatalf("unexpected data (-want, +got): %s\nresponse: %+v", diff, resp)
	}
	// Neither the same importer nor a new one needs another login.
	for _, c := range []*conn{c, start(t, bank, path)} {
		if resp := c.fetch(); resp.Data == nil {
			t.Errorf("want data, got %+v", resp)
		}
	}
	checkCounts(t, bank, 1, 1, 1)

	bank.ExpireSession()
	if resp := c.fetch(); resp.Form == nil {
		t.Errorf("want form after session expired, got %+v", resp)
	}
	checkCounts(t, bank, 1, 1, 1)
}

func TestFetchDoesNotRequestAnotherTAN(t *testing.T) {
	bank := fakebank.New(t)
	c := start(t, bank, fakebank.WriteCredentials(t, ""))
	oldForm := c.submit(c.fetch().Form, password).Form
	// The user reloads the page several times instead of confirming.
	var resp response
	for i := 0; i < 5; i++ {
		resp = c.fetch()
	}
	checkCounts(t, bank, 1, 1, 0)
	if resp := c.submit(oldForm, nil); resp.Error == "" {
		t.Errorf("want error for outdated form, got %+v", resp)
	}
	checkCounts(t, bank, 1, 1, 0)
	if resp := c.submit(resp.Form, nil); resp.Data == nil {
		t.Errorf("want data, got %+v", resp)
	}
}

func TestFormIsSubmittedOnce(t *testing.T) {
	bank := fakebank.New(t)
	c := start(t, bank, fakebank.WriteCredentials(t, ""))
	f := c.fetch().Form
	c.submit(f, password)
	if resp := c.submit(f, password); resp.Error == "" { // E.g. a double click.
		t.Errorf("want error for second submit, got %+v", resp)
	}
	checkCounts(t, bank, 1, 1, 0)
}

func TestWrongTANs(t *testing.T) {
	bank := fakebank.New(t)
	bank.SetTAN("M_TAN", "123456")
	path := fakebank.WriteCredentials(t, "")
	c := start(t, bank, path)
	for i := 1; i <= session.MaxLoginAttempts; i++ {
		resp := c.submit(c.fetch().Form, password)
		// Forgetting to enter the TAN does not count.
		resp = c.submit(resp.Form, map[string]string{"tan": " "})
		if resp.Form == nil || !strings.Contains(resp.Form.Message, "CHALLENGE") {
			t.Fatalf("want TAN form with phone number, got %+v", resp)
		}
		if resp = c.submit(resp.Form, map[string]string{"tan": "999999"}); resp.Error == "" {
			t.Fatalf("want error for wrong TAN, got %+v", resp)
		}
		checkCounts(t, bank, i, i, i)
	}
	// No further attempts, not even after a restart.
	for _, c := range []*conn{c, start(t, bank, path)} {
		if resp := c.fetch(); !strings.Contains(resp.Error, "-reset-logins") {
			t.Errorf("want error that explains how to continue, got %+v", resp)
		}
	}
	checkCounts(t, bank, 2, 2, 2)
}

func TestPasswordInCredentialsFile(t *testing.T) {
	bank := fakebank.New(t)
	c := start(t, bank, fakebank.WriteCredentials(t, fakebank.Password))
	resp := c.fetch()
	if resp.Form == nil || len(resp.Form.Fields) != 0 {
		t.Fatalf("want form without fields, got %+v", resp)
	}
	checkCounts(t, bank, 0, 0, 0) // Still needs the user's consent.
	if resp = c.submit(resp.Form, nil); resp.Form == nil {
		t.Errorf("want TAN form, got %+v", resp)
	}
}

func TestInvalidRequests(t *testing.T) {
	bank := fakebank.New(t)
	c := start(t, bank, fakebank.WriteCredentials(t, ""))
	for _, line := range []string{`{"method":"submit","values":{"password":"hunter2"`, `{"method":"hack"}`, `[]`,
		`{"method":"submit","form":"1","values":{"password":"hunter2"}}`} {
		resp := c.sendRaw(line)
		if resp.Error == "" || strings.Contains(resp.Error, "hunter2") {
			t.Errorf("%s: unexpected response %+v", line, resp)
		}
	}
	checkCounts(t, bank, 0, 0, 0)
}

func TestConvertPosition(t *testing.T) {
	tests := []struct {
		name, quantity, qtyUnit, price, priceUnit string
		wantPrice, wantCurrency                   string // Empty if the position must be rejected.
	}{
		{"stock", "10.5", "XXX", "58.74", "EUR", "58.74", "EUR"},
		{"foreign stock", "10", "XXX", "58.74", "USD", "58.74", "USD"},
		{"percent", "5000", "EUR", "97.125", "XXC", "0.97125", "EUR"},
		{"percent, foreign currency", "5000", "USD", "100", "XXC", "1", "USD"},
		{"per mille", "5000", "EUR", "971.25", "XXM", "0.97125", "EUR"},
		{"percent of pieces", "10", "XXX", "97.125", "XXC", "", ""},
		{"points", "10", "XXX", "97.125", "XXP", "", ""},
		{"unknown unit", "10", "XXX", "97.125", "XXU", "", ""},
		{"no unit", "10", "XXX", "97.125", "", "", ""},
		{"zero price", "10", "XXX", "0.00", "EUR", "", ""},
		{"no price", "10", "XXX", "", "EUR", "", ""},
		{"invalid price", "10", "XXX", "1/3", "EUR", "", ""},
		{"no quantity", "", "XXX", "1", "EUR", "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			amount := func(value, unit string) comdirect.AmountValue {
				return comdirect.AmountValue{Value: &value, Unit: &unit}
			}
			var priceTime comdirect.DateTimeString
			priceTime.SetDateTime(time.Date(2026, 12, 22, 17, 35, 0, 0, time.UTC))
			var price comdirect.Price
			price.SetPrice(amount(tc.price, tc.priceUnit))
			price.SetPriceDateTime(priceTime)
			var p comdirect.DepotPosition
			p.SetQuantity(amount(tc.quantity, tc.qtyUnit))
			p.SetCurrentPrice(price)
			got, err := convertPosition(&p)
			if tc.wantPrice == "" {
				if err == nil {
					t.Errorf("want error, got %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.Price != tc.wantPrice || got.Currency != tc.wantCurrency || got.Quantity != tc.quantity {
				t.Errorf("got %+v", got)
			}
		})
	}
	if _, err := convertPosition(&comdirect.DepotPosition{}); err == nil {
		t.Error("want error for empty position")
	}
}

func TestAddPosition(t *testing.T) {
	var ps []position
	ps = addPosition(ps, position{ISIN: "A", Quantity: "1.5", Price: "10", Currency: "EUR", Date: "2026-12-21"})
	ps = addPosition(ps, position{ISIN: "B", Quantity: "7", Price: "20", Currency: "EUR", Date: "2026-12-21"})
	ps = addPosition(ps, position{ISIN: "A", Quantity: "2.25", Price: "11", Currency: "EUR", Date: "2026-12-22"})
	want := []position{
		{ISIN: "A", Quantity: "3.75", Price: "11", Currency: "EUR", Date: "2026-12-22"},
		{ISIN: "B", Quantity: "7", Price: "20", Currency: "EUR", Date: "2026-12-21"},
	}
	if diff := cmp.Diff(want, ps); diff != "" {
		t.Errorf("(-want, +got): %s", diff)
	}
}

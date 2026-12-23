package main

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strings"
	"time"

	"github.com/dnswlt/bankingapi/comdirect"
)

const dateFormat = "2006-01-02"

// Units used by the API in addition to currencies.
const (
	unitPercent  = "XXC"
	unitPerMille = "XXM"
)

var (
	decimalRe = regexp.MustCompile(`^-?[0-9]+(\.[0-9]+)?$`)
	// ISO 4217 reserves all codes starting with X for non-currencies, or for
	// currencies that comdirect does not use. comdirect's own units start with X, too.
	currencyRe = regexp.MustCompile(`^[A-WYZ][A-Z]{2}$`)
)

// fetchData returns the balances of all accounts and the positions of all depots.
func fetchData(ctx context.Context, c *comdirect.Client, now time.Time) (*data, error) {
	res := &data{Accounts: []account{}, Positions: []position{}}
	balances, err := c.ListAccountBalances(ctx)
	if err != nil {
		return nil, err
	}
	for i := range balances {
		a, err := convertAccount(&balances[i], now)
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("Account %s was left out: %v", a.label(), err))
			continue
		}
		res.Accounts = append(res.Accounts, a)
	}
	depots, err := c.ListDepots(ctx)
	if err != nil {
		return nil, err
	}
	for i := range depots {
		positions, err := c.GetDepotPositions(ctx, depots[i].GetDepotId())
		if err != nil {
			return nil, err
		}
		for j := range positions {
			p, err := convertPosition(&positions[j])
			if err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("Position %s was left out: %v", p.label(), err))
				continue
			}
			res.Positions = addPosition(res.Positions, p)
		}
	}
	return res, nil
}

func (a *account) label() string {
	if a.IBAN != "" {
		return a.IBAN
	}
	return a.Number
}

func (p *position) label() string {
	return strings.Join(strings.Fields(p.WKN+" "+p.ISIN+" "+p.Name), " ")
}

func convertAccount(b *comdirect.AccountBalance, now time.Time) (account, error) {
	acct, balance := b.GetAccount(), b.GetBalance()
	accountType := acct.GetAccountType()
	res := account{
		Name:     accountType.GetText(),
		IBAN:     acct.GetIban(),
		Number:   acct.GetAccountDisplayId(),
		Currency: balance.GetUnit(),
		Balance:  balance.GetValue(),
		Date:     now.Format(dateFormat), // The API only returns current balances, without a date.
	}
	if !decimalRe.MatchString(res.Balance) {
		return res, errors.New("it has no valid balance")
	}
	if !currencyRe.MatchString(res.Currency) {
		return res, fmt.Errorf("unsupported currency %q", res.Currency)
	}
	return res, nil
}

// convertPosition returns an error if the price cannot be interpreted safely.
func convertPosition(p *comdirect.DepotPosition) (position, error) {
	quantity, currentPrice, instrument := p.GetQuantity(), p.GetCurrentPrice(), p.GetInstrument()
	price, priceTime := currentPrice.GetPrice(), currentPrice.GetPriceDateTime()
	res := position{
		Name: instrument.GetName(),
		ISIN: instrument.GetIsin(),
		WKN:  p.GetWkn(),
	}
	if !decimalRe.MatchString(quantity.GetValue()) {
		return res, errors.New("it has no valid quantity")
	}
	res.Quantity = quantity.GetValue()
	if !decimalRe.MatchString(price.GetValue()) || parseDecimal(price.GetValue()).Sign() <= 0 {
		return res, errors.New("it has no valid price")
	}
	if !priceTime.HasDateTime() {
		return res, errors.New("its price has no date")
	}
	res.Date = priceTime.GetDateTime().Format(dateFormat)
	switch price.GetUnit() {
	case unitPercent:
		res.Price = divide(price.GetValue(), 100)
		res.Currency = quantity.GetUnit() // The quantity is the nominal value.
	case unitPerMille:
		res.Price = divide(price.GetValue(), 1000)
		res.Currency = quantity.GetUnit()
	default:
		res.Price = price.GetValue()
		res.Currency = price.GetUnit()
	}
	if !currencyRe.MatchString(res.Currency) {
		return res, fmt.Errorf("unsupported units %q (quantity) and %q (price)", quantity.GetUnit(), price.GetUnit())
	}
	return res, nil
}

// addPosition appends p to ps. If the same security is already present, e.g. in another
// depot, it adds up the quantities instead and keeps the latest price.
func addPosition(ps []position, p position) []position {
	for i := range ps {
		q := &ps[i]
		if q.ISIN != p.ISIN || q.WKN != p.WKN || q.Currency != p.Currency {
			continue
		}
		sum := new(big.Rat).Add(parseDecimal(q.Quantity), parseDecimal(p.Quantity))
		q.Quantity = formatDecimal(sum, max(numDecimals(q.Quantity), numDecimals(p.Quantity)))
		if p.Date > q.Date {
			q.Price, q.Date = p.Price, p.Date
		}
		return ps
	}
	return append(ps, p)
}

// parseDecimal parses a number that matches decimalRe. The result is exact.
func parseDecimal(s string) *big.Rat {
	r, ok := new(big.Rat).SetString(s)
	if !ok {
		panic("not a decimal number: " + s)
	}
	return r
}

func numDecimals(s string) int {
	_, frac, _ := strings.Cut(s, ".")
	return len(frac)
}

func formatDecimal(r *big.Rat, decimals int) string {
	s := r.FloatString(decimals)
	if strings.Contains(s, ".") {
		s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	}
	return s
}

// divide returns the exact quotient of s and a power of ten up to 1000.
func divide(s string, by int64) string {
	return formatDecimal(new(big.Rat).Quo(parseDecimal(s), big.NewRat(by, 1)), numDecimals(s)+3)
}

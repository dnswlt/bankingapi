package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/dnswlt/bankingapi/comdirect"
	"golang.org/x/term"
)

func readPassword(prompt string) string {
	fmt.Print(prompt)
	password, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if err != nil {
		log.Fatalf("Error reading password from stdin: %v", err)
	}
	return string(password)
}

func readLine(prompt string) string {
	fmt.Print(prompt)
	reader := bufio.NewReader(os.Stdin)
	input, err := reader.ReadString('\n')
	if err != nil {
		log.Fatalf("Error reading input from stdin: %v", err)
	}
	return strings.TrimSpace(input)
}

func printBalance(b *comdirect.AccountBalance) {
	a := b.GetAccount()
	iban := a.GetIban()
	balance := b.GetBalance()
	acctType := a.GetAccountType()
	name := acctType.GetText()
	fmt.Printf("%s %s %s\n", iban, name, balance.GetValue())
}

func printTransactions(txs []comdirect.AccountTransaction) {
	w := new(tabwriter.Writer)
	w.Init(os.Stdout, 0, 4, 1, ' ', 0)
	for i := range txs {
		tx := &txs[i]
		amount := tx.GetAmount()
		bookingDate := tx.GetBookingDate()
		remittanceInfoList := tx.GetRemittanceInfoList()
		remittanceInfo := ""
		if len(remittanceInfoList) > 0 {
			remittanceInfo = remittanceInfoList[0]
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t\n",
			tx.GetBookingStatus(),
			amount.GetUnit(),
			amount.GetValue(),
			bookingDate.GetDate(),
			remittanceInfo)
		for _, ri := range remittanceInfoList[1:] {
			fmt.Fprintf(w, "\t\t\t\t%s\t\n", ri)
		}
	}
	w.Flush()
}

func printPositions(positions []comdirect.DepotPosition) {
	w := new(tabwriter.Writer)
	w.Init(os.Stdout, 0, 4, 1, ' ', tabwriter.AlignRight)
	fmt.Fprintf(w, "WKN\tISIN\tQty\tUnit\tPrice\tUnit\tMkt Value\tUnit\t\n")
	for i := range positions {
		p := &positions[i]

		wkn := p.GetWkn()
		instr := p.GetInstrument()
		isin := instr.GetIsin()
		qty := p.GetQuantity()
		curPrice := p.GetCurrentPrice()
		price := curPrice.GetPrice()
		mktValue := p.GetCurrentValue()

		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t\n", wkn, isin,
			qty.GetValue(), qty.GetUnit(), price.GetValue(), price.GetUnit(), mktValue.GetValue(), mktValue.GetUnit())
	}
	w.Flush()
}

// login performs an interactive login, following the procedure from the REST API documentation.
func login(ctx context.Context, c *comdirect.Client) error {
	challenge, err := c.StartLogin(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("You should receive a TAN request via your configured mechanism (%s).\n", challenge.Type())
	tan := readLine("Enter TAN (leave empty if you confirmed via photoTAN): ")
	return c.CompleteLogin(ctx, challenge, tan)
}

func printAll(ctx context.Context, c *comdirect.Client) error {
	balances, err := c.ListAccountBalances(ctx)
	if err != nil {
		return err
	}
	for i := range balances {
		printBalance(&balances[i])
		txs, err := c.ListAccountTransactions(ctx, balances[i].GetAccountId())
		if err != nil {
			log.Printf("Error listing transactions: %v", err)
			continue
		}
		printTransactions(txs)
		fmt.Println()
	}

	depots, err := c.ListDepots(ctx)
	if err != nil {
		return err
	}
	for _, depot := range depots {
		fmt.Printf("Positions for depot %s (%s).\n", depot.GetDepotDisplayId(), depot.GetDepotId())
		positions, err := c.GetDepotPositions(ctx, depot.GetDepotId())
		if err != nil {
			log.Printf("Error listing positions: %v", err)
			continue
		}
		printPositions(positions)
	}
	return nil
}

func run(credentialsPath, oAuthTokenPath string) error {
	ctx := context.Background()

	var cred comdirect.Credentials
	if credentialsPath != "" {
		var err error
		cred, err = comdirect.LoadCredentials(credentialsPath)
		if err != nil {
			return err
		}
	} else {
		cred = comdirect.Credentials{
			ClientID:     readPassword("Enter your client_id: "),
			ClientSecret: readPassword("Enter your client_secret: "),
			Username:     readLine("Enter your username: "),
		}
	}

	var opts []comdirect.Option
	if oAuthTokenPath != "" {
		token, err := comdirect.LoadOAuthToken(oAuthTokenPath)
		if err == nil {
			opts = append(opts, comdirect.WithOAuthToken(token))
		} else if !errors.Is(err, os.ErrNotExist) {
			log.Printf("Ignoring existing OAuth token: %v", err)
		}
	}

	c := comdirect.NewClient(cred, opts...)
	err := printAll(ctx, c)
	if errors.Is(err, comdirect.ErrLoginRequired) {
		// The password is only needed for a new login, not to resume a session.
		if cred.Password == "" {
			cred.Password = readPassword("Enter your password/PIN: ")
		}
		c = comdirect.NewClient(cred)
		if err := login(ctx, c); err != nil {
			return fmt.Errorf("login failed: %w", err)
		}
		err = printAll(ctx, c)
	}

	if oAuthTokenPath == "" {
		// If we don't save the token, there is no point in keeping it alive.
		return errors.Join(err, c.Logout(ctx))
	}
	// Save the token even after errors: it may have been refreshed.
	return errors.Join(err, comdirect.SaveOAuthToken(oAuthTokenPath, c.OAuthToken()))
}

func main() {
	credentialsPath := flag.String("credentials", ".bankingapi_credentials", "Path to JSON file with credentials")
	oAuthTokenPath := flag.String("oauth-token", ".bankingapi_oauth_token", "Path to JSON file with existing OAuth token")
	flag.Parse()

	if err := run(*credentialsPath, *oAuthTokenPath); err != nil {
		log.Fatal(err)
	}
}

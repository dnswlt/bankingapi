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
	"github.com/dnswlt/bankingapi/internal/session"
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

func readTAN(tanType string) string {
	fmt.Printf("You should receive a TAN request via your configured mechanism (%s).\n", tanType)
	return readLine("Enter TAN (leave empty if you confirmed via photoTAN): ")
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

// run uses the stored session, and logs in if there is none.
func run(ctx context.Context, credentialsPath string) error {
	s, err := session.Open(credentialsPath)
	if err != nil {
		return err
	}
	printData := func(c *comdirect.Client) error { return printAll(ctx, c) }
	err = s.Do(printData)
	if !errors.Is(err, comdirect.ErrLoginRequired) {
		return err
	}
	if err := s.CheckLoginAllowed(); err != nil {
		return err
	}
	// The password is only needed for a new login, not to resume a session.
	var password string
	if !s.HasPassword() {
		password = readPassword("Enter your password/PIN: ")
	}
	login, err := s.StartLogin(ctx, password)
	if err != nil {
		return fmt.Errorf("login failed: %w", err)
	}
	if err := login.Complete(ctx, readTAN(login.Type())); err != nil {
		return fmt.Errorf("login failed: %w", err)
	}
	return s.Do(printData)
}

// runWithoutFiles prompts for all credentials and does not store anything.
func runWithoutFiles(ctx context.Context) error {
	c := comdirect.NewClient(comdirect.Credentials{
		ClientID:     readPassword("Enter your client_id: "),
		ClientSecret: readPassword("Enter your client_secret: "),
		Username:     readLine("Enter your username: "),
		Password:     readPassword("Enter your password/PIN: "),
	})
	login, err := c.StartLogin(ctx)
	if err != nil {
		return fmt.Errorf("login failed: %w", err)
	}
	if err := c.CompleteLogin(ctx, login, readTAN(login.Type())); err != nil {
		return fmt.Errorf("login failed: %w", err)
	}
	return errors.Join(printAll(ctx, c), c.Logout(ctx))
}

func reset(credentialsPath string) error {
	s, err := session.Open(credentialsPath)
	if err != nil {
		return err
	}
	return s.ResetLoginAttempts()
}

func main() {
	credentialsPath := flag.String("credentials", ".bankingapi_credentials", "Path to JSON file with credentials (\"\" to enter them interactively). The OAuth token is stored in the same directory.")
	resetLogins := flag.Bool("reset-logins", false, "Allow new logins after too many failed ones, then exit. Log in on the comdirect website first.")
	flag.Parse()

	ctx := context.Background()
	var err error
	if *credentialsPath == "" {
		err = runWithoutFiles(ctx)
	} else if *resetLogins {
		err = reset(*credentialsPath)
	} else {
		err = run(ctx, *credentialsPath)
	}
	if err != nil {
		if errors.Is(err, session.ErrTooManyLogins) {
			log.Print("Log in on the comdirect website first. Then use -reset-logins to try again.")
		}
		log.Fatal(err)
	}
}

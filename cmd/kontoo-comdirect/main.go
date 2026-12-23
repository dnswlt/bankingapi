// kontoo-comdirect lets kontoo import account balances and depot positions from comdirect.
//
// kontoo starts this program and communicates with it using JSON messages on stdin and
// stdout, see protocol.go. Use the -interactive flag to try it in a terminal.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/dnswlt/bankingapi/internal/session"
	"golang.org/x/term"
)

// interactive fetches the data once, showing all forms in the terminal.
func interactive(ctx context.Context, im *importer) error {
	stdin := bufio.NewReader(os.Stdin)
	resp := im.handle(ctx, &request{Method: methodFetch})
	for resp.Form != nil {
		fmt.Fprintln(os.Stderr, resp.Form.Message)
		if resp.Form.ImagePNG != "" {
			return errors.New("cannot show the photoTAN image in a terminal")
		}
		values := make(map[string]string)
		for _, f := range resp.Form.Fields {
			fmt.Fprintf(os.Stderr, "%s: ", f.Label)
			if f.Type == "password" {
				password, err := term.ReadPassword(int(os.Stdin.Fd()))
				fmt.Fprintln(os.Stderr)
				if err != nil {
					return fmt.Errorf("cannot read %s: %w", f.Label, err)
				}
				values[f.Name] = string(password)
				continue
			}
			line, err := stdin.ReadString('\n')
			if err != nil {
				return fmt.Errorf("cannot read %s: %w", f.Label, err)
			}
			values[f.Name] = strings.TrimSpace(line)
		}
		if len(resp.Form.Fields) == 0 {
			fmt.Fprintf(os.Stderr, "Press Enter to continue (%s), or Ctrl-C to cancel. ", resp.Form.Submit)
			if _, err := stdin.ReadString('\n'); err != nil {
				return fmt.Errorf("cannot read confirmation: %w", err)
			}
		}
		resp = im.handle(ctx, &request{Method: methodSubmit, Form: resp.Form.ID, Values: values})
	}
	if resp.Error != "" {
		return errors.New(resp.Error)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(resp.Data)
}

func run() error {
	credentialsPath := flag.String("credentials", "", "Path to the JSON file with your credentials. The session is stored in the same directory.")
	interactiveMode := flag.Bool("interactive", false, "Fetch the data once, using the terminal for the login")
	resetLogins := flag.Bool("reset-logins", false, "Allow new logins after too many failed ones, then exit. Log in on the comdirect website first.")
	flag.Parse()
	if *credentialsPath == "" {
		return errors.New("please specify -credentials")
	}
	s, err := session.Open(*credentialsPath)
	if err != nil {
		return err
	}
	if *resetLogins {
		return s.ResetLoginAttempts()
	}
	im := &importer{session: s}
	if *interactiveMode {
		return interactive(context.Background(), im)
	}
	return im.serve(context.Background(), os.Stdin, os.Stdout)
}

func main() {
	log.SetFlags(0)
	log.SetPrefix("kontoo-comdirect: ")
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

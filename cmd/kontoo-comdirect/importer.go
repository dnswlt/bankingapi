package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/dnswlt/bankingapi/comdirect"
	"github.com/dnswlt/bankingapi/internal/session"
)

const maxRequestSize = 1 << 20

// TAN types, see [comdirect.LoginChallenge.Type].
const (
	tanTypePush  = "P_TAN_PUSH"
	tanTypePhoto = "P_TAN"
	tanTypeSMS   = "M_TAN"
)

// importer handles requests. It is not safe for concurrent use.
type importer struct {
	session *session.Session
	login   *session.Login // The login waiting for confirmation, if any.

	// The form that can currently be submitted, if any.
	form    *form
	numForm int
}

func errorResponse(err error) response {
	return response{Error: err.Error()}
}

// serve answers all requests from in until there are no more.
func (im *importer) serve(ctx context.Context, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(nil, maxRequestSize)
	enc := json.NewEncoder(out) // Writes one line per response.
	for scanner.Scan() {
		if len(strings.TrimSpace(scanner.Text())) == 0 {
			continue
		}
		var req request
		var resp response
		if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
			// Do not include err: it could quote parts of the password.
			resp = errorResponse(errors.New("invalid request: not a valid JSON object"))
		} else {
			resp = im.handle(ctx, &req)
		}
		if err := enc.Encode(resp); err != nil {
			return fmt.Errorf("failed to write response: %w", err)
		}
	}
	return scanner.Err()
}

func (im *importer) handle(ctx context.Context, req *request) response {
	switch req.Method {
	case methodFetch:
		return im.fetch(ctx)
	case methodSubmit:
		return im.submit(ctx, req)
	default:
		return errorResponse(fmt.Errorf("invalid method %q", req.Method))
	}
}

func (im *importer) fetch(ctx context.Context) response {
	if im.login != nil {
		// The user has not finished the previous login, e.g. because they reloaded the
		// page. Continue with it, since requesting many TANs locks the user's access.
		return im.tanForm("")
	}
	var res *data
	err := im.session.Do(func(c *comdirect.Client) error {
		var err error
		res, err = fetchData(ctx, c, time.Now())
		return err
	})
	if errors.Is(err, comdirect.ErrLoginRequired) {
		if err := im.session.CheckLoginAllowed(); err != nil {
			return loginError(err)
		}
		return im.passwordForm("")
	}
	if err != nil {
		return errorResponse(err)
	}
	return response{Data: res}
}

func (im *importer) submit(ctx context.Context, req *request) response {
	if im.form == nil || req.Form != im.form.ID {
		return errorResponse(errors.New("this form is no longer valid, please fetch the data again"))
	}
	im.form = nil // Each form can be submitted only once.
	if im.login != nil {
		return im.submitTAN(ctx, strings.TrimSpace(req.Values["tan"]))
	}
	return im.submitPassword(ctx, req.Values["password"])
}

func (im *importer) submitPassword(ctx context.Context, password string) response {
	if password == "" && !im.session.HasPassword() {
		return im.passwordForm("Please enter your password. ")
	}
	login, err := im.session.StartLogin(ctx, password)
	if err != nil {
		return loginError(err)
	}
	im.login = login
	return im.tanForm("")
}

func (im *importer) submitTAN(ctx context.Context, tan string) response {
	if tan == "" && im.login.Type() != tanTypePush {
		return im.tanForm("Please enter the TAN. ")
	}
	login := im.login
	im.login = nil
	if err := login.Complete(ctx, tan); err != nil {
		return loginError(err)
	}
	return im.fetch(ctx)
}

func loginError(err error) response {
	if errors.Is(err, session.ErrTooManyLogins) {
		return errorResponse(fmt.Errorf("%w. Log in on the comdirect website first. "+
			"Then run kontoo-comdirect with -reset-logins and your -credentials to try again", err))
	}
	return errorResponse(fmt.Errorf("login failed: %w", err))
}

func (im *importer) newForm(f form) response {
	im.numForm++
	f.ID = strconv.Itoa(im.numForm)
	im.form = &f
	return response{Form: &f}
}

func (im *importer) passwordForm(hint string) response {
	f := form{
		Message: hint + "Log in to comdirect. This sends you a TAN request.",
		Submit:  "Log in",
	}
	if !im.session.HasPassword() {
		f.Fields = []field{{Name: "password", Label: "Password/PIN", Type: "password"}}
	}
	return im.newForm(f)
}

func (im *importer) tanForm(hint string) response {
	f := form{Submit: "Continue"}
	tanField := []field{{Name: "tan", Label: "TAN", Type: "text"}}
	switch im.login.Type() {
	case tanTypePush:
		f.Message = "Confirm the login in your photoTAN app first. Only continue afterwards: you have one try."
	case tanTypePhoto:
		f.Message = "Scan the image with your photoTAN app or device and enter the TAN. You have one try."
		f.ImagePNG = im.login.Challenge()
		f.Fields = tanField
	case tanTypeSMS:
		f.Message = fmt.Sprintf("Enter the TAN that was sent to %s. You have one try.", im.login.Challenge())
		f.Fields = tanField
	default:
		f.Message = fmt.Sprintf("Enter the TAN (%s). You have one try.", im.login.Type())
		f.Fields = tanField
	}
	f.Message = hint + f.Message
	return im.newForm(f)
}

package comdirect

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// ErrLoginRequired is returned (wrapped) by all methods that access banking data
// if the client has no valid session: either there was no login yet, or the session
// has expired and could not be refreshed. Callers should start a new login using
// [Client.StartLogin].
var ErrLoginRequired = errors.New("comdirect: login required")

// APIError is returned (wrapped) if the API responds with an HTTP error status.
type APIError struct {
	StatusCode int
	Method     string
	URL        string // Request URL without query parameters.
	Messages   []ErrorMessage
}

// ErrorMessage is a single message sent by the API to explain an error.
type ErrorMessage struct {
	Severity string `json:"severity"`
	Key      string `json:"key"`
	Message  string `json:"message"`
}

func (e *APIError) Error() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s %s: HTTP status %d", e.Method, e.URL, e.StatusCode)
	if text := http.StatusText(e.StatusCode); text != "" {
		fmt.Fprintf(&sb, " (%s)", text)
	}
	for i, m := range e.Messages {
		if i == 0 {
			sb.WriteString(": ")
		} else {
			sb.WriteString("; ")
		}
		sb.WriteString(m.Key)
		if m.Message != "" {
			fmt.Fprintf(&sb, ": %s", m.Message)
		}
	}
	return sb.String()
}

// newAPIError creates an APIError from an HTTP error response.
// Explanations are optional and can be in three places: the x-http-response-info
// header, a StandardErrorResponse body, or an OAuth error body.
func newAPIError(resp *http.Response) *APIError {
	u := *resp.Request.URL
	u.RawQuery = ""
	apiErr := &APIError{
		StatusCode: resp.StatusCode,
		Method:     resp.Request.Method,
		URL:        u.String(),
	}

	var info struct {
		Messages []ErrorMessage `json:"messages"`
	}
	if h := resp.Header.Get("x-http-response-info"); h != "" {
		if err := json.Unmarshal([]byte(h), &info); err == nil && len(info.Messages) > 0 {
			apiErr.Messages = info.Messages
			return apiErr
		}
	}

	var body struct {
		Messages         []ErrorMessage `json:"messages"`
		Error            string         `json:"error"`
		ErrorDescription string         `json:"error_description"`
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil || json.Unmarshal(data, &body) != nil {
		return apiErr // No explanation available.
	}
	if len(body.Messages) > 0 {
		apiErr.Messages = body.Messages
	} else if body.Error != "" {
		apiErr.Messages = []ErrorMessage{{
			Severity: "ERROR",
			Key:      body.Error,
			Message:  body.ErrorDescription,
		}}
	}
	return apiErr
}

// hasStatus reports whether err is an APIError with one of the given status codes.
func hasStatus(err error, codes ...int) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	for _, c := range codes {
		if apiErr.StatusCode == c {
			return true
		}
	}
	return false
}

package main

// This file defines the messages that are exchanged with kontoo.
// Each message is a JSON object on a single line. Every request on stdin
// is answered by exactly one response on stdout.

// Request methods.
const (
	methodFetch  = "fetch"  // Fetch the data. The response may be a form that must be submitted first.
	methodSubmit = "submit" // Submit a form. The response is another form, the data, or an error.
)

type request struct {
	Method string            `json:"method"`
	Form   string            `json:"form,omitempty"`   // For submit: the ID of the form.
	Values map[string]string `json:"values,omitempty"` // For submit: the values of the form's fields, by name.
}

// response has exactly one of its fields set.
type response struct {
	Data  *data  `json:"data,omitempty"`
	Form  *form  `json:"form,omitempty"`
	Error string `json:"error,omitempty"`
}

// form must be shown to the user, who decides whether to submit it.
// Forms must never be submitted automatically.
type form struct {
	ID       string  `json:"id"` // Each form can be submitted only once.
	Message  string  `json:"message"`
	ImagePNG string  `json:"imagePng,omitempty"` // Base64-encoded.
	Fields   []field `json:"fields,omitempty"`
	Submit   string  `json:"submit"` // Label of the submit button.
}

type field struct {
	Name  string `json:"name"`
	Label string `json:"label"`
	Type  string `json:"type"` // "text" or "password"
}

type data struct {
	Accounts  []account  `json:"accounts"`
	Positions []position `json:"positions"`
	Warnings  []string   `json:"warnings,omitempty"` // E.g. about positions that were left out.
}

type account struct {
	Name     string `json:"name"`
	IBAN     string `json:"iban,omitempty"`
	Number   string `json:"number,omitempty"`
	Currency string `json:"currency"`
	Balance  string `json:"balance"` // Decimal number.
	Date     string `json:"date"`    // YYYY-MM-DD
}

type position struct {
	Name     string `json:"name"`
	ISIN     string `json:"isin,omitempty"`
	WKN      string `json:"wkn,omitempty"`
	Quantity string `json:"quantity"` // Decimal number: pieces, or the nominal value for prices in percent.
	Currency string `json:"currency"`
	Price    string `json:"price"` // Decimal number. A price of 98.5% is 0.985.
	Date     string `json:"date"`  // Date of the price, YYYY-MM-DD
}

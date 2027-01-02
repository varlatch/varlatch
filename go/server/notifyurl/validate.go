// SPDX-License-Identifier: AGPL-3.0-or-later

package notifyurl

import (
	"context"
	"strings"

	"github.com/varlatch/varlatch/go/lib/whatwg"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/outbound"
)

// MaxURLLength bounds a notification URL as typed.
const MaxURLLength = 2048

// The reasons a URL is refused (details.reason of VALIDATION_FAILED),
// beside the outbound policy's own (private_address, host_only_address,
// never_address, mixed_answers).
const (
	ReasonInvalid     = "invalid"
	ReasonTooLong     = "too-long"
	ReasonScheme      = "scheme"
	ReasonCredentials = "credentials"
	ReasonUnresolved  = "unresolved"
)

// reasonText is each refusal in words. None repeats the URL: its path can
// be a secret.
var reasonText = map[string]string{
	ReasonInvalid:                    "This is not a URL.",
	ReasonTooLong:                    "This URL is too long.",
	ReasonScheme:                     "A notification URL must use https.",
	ReasonCredentials:                "A notification URL cannot carry a user name or password. To publish to a protected ntfy topic, use its auth query parameter.",
	ReasonUnresolved:                 "This URL's host name does not resolve. Check the name, or try again later.",
	string(outbound.PrivateAddress):  "This URL's host is on a private network. A notification URL must reach a public address.",
	string(outbound.HostOnlyAddress): "This URL's host is a loopback or link-local address. A notification URL must reach a public address.",
	string(outbound.NeverAddress):    "This URL's host is an unspecified, multicast or reserved address, which can never be used.",
	string(outbound.MixedAnswers):    "This URL's host name has several addresses and one of them is not public.",
	string(outbound.PortReason):      "This URL's port is not allowed.",
}

// Refusal is a URL refused as a notification URL: VALIDATION_FAILED with
// details.reason.
func Refusal(reason string) error {
	msg := reasonText[reason]
	if msg == "" {
		msg = "This URL cannot be used as a notification URL."
	}
	return &domainerr.Error{Code: "VALIDATION_FAILED", Message: "url: " + msg, Details: jsvalue.Object{{Key: "reason", Value: reason}}}
}

// Checked is a URL accepted as a notification URL: the form stored and
// sent (no fragment), and its host as configuration screens show it.
type Checked struct {
	URL  string
	Host string
}

// Parse checks a URL's form: an absolute https URL, no user name or
// password, at most MaxURLLength characters. The fragment, which is never
// sent, is dropped. It resolves nothing.
func Parse(raw string) (Checked, error) {
	if len(raw) > MaxURLLength {
		return Checked{}, Refusal(ReasonTooLong)
	}
	u, ok := whatwg.ParseURL(strings.TrimSpace(raw))
	if !ok || u.Host == "" {
		return Checked{}, Refusal(ReasonInvalid)
	}
	if u.Protocol != "https:" {
		return Checked{}, Refusal(ReasonScheme)
	}
	if u.Username != "" || u.Password != "" {
		return Checked{}, Refusal(ReasonCredentials)
	}
	path, query := u.RequestTarget()
	out := "https://" + u.Host + path
	if u.Search != "" {
		out += "?" + query
	}
	return Checked{URL: out, Host: u.Host}, nil
}

// Validate is Parse and the outbound policy's configuration-time check
// (policy has an empty allow list): the host must resolve, and to public
// addresses only. Delivery checks the addresses again as it connects. Call
// it outside any write job.
func Validate(ctx context.Context, policy *outbound.Policy, raw string) (Checked, error) {
	c, err := Parse(raw)
	if err != nil {
		return Checked{}, err
	}
	u, _ := whatwg.ParseURL(c.URL)
	out, err := policy.CheckURL(ctx, u, nil)
	if err != nil {
		return Checked{}, Refusal(ReasonInvalid)
	}
	switch out.Outcome {
	case "allowed":
		return c, nil
	case "unresolved":
		return Checked{}, Refusal(ReasonUnresolved)
	}
	return Checked{}, Refusal(string(out.Verdict.Reason))
}

// HostOf is a stored URL's host, "" when it does not parse.
func HostOf(stored string) string {
	u, ok := whatwg.ParseURL(stored)
	if !ok {
		return ""
	}
	return u.Host
}

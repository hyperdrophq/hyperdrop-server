// Package joincode is the one format a server's sign-in travels in from
// Server Management, an invite or a phone to the app's Join step: the text
// "hdjoin1." followed by unpadded base64url of {"s":server,"u":user,"p":
// password}, or "hdjoin2." followed by {"s":server,"t":invite}, the
// one-time invite the server minted for the account (spent by the first
// device to present it, `POST /api/auth/invite`), which is what an invite
// carries so the link signs in without holding the password, or "hdjoin3."
// followed by {"s":server,"u":user,"i":serverID,"l":secret}, the device link
// a signed-in computer or phone shows as a QR code for another phone to
// claim: it names the account and the install, carries no password and lives
// 30 seconds, or "hdweb1." followed by {"s":server,"i":serverID,"w":secret}, the sign-in
// request a browser shows for a phone already signed in to that install to
// approve (`hyperdrop web approve`): it names no account and lives 2
// minutes, or "hddesk1." followed by the same payload, the sign-in request a
// desktop app shows for a signed-in phone to approve. The prefix is the
// format: an hdweb1 code only ever signs a browser in and an hddesk1 code
// only a computer. Every client decodes all five here, so the app, the CLI
// and a phone client agree byte for byte; the server builds hdweb1 and
// hddesk1 codes itself, pinned to this package by a shared fixture each.
//
// A code travels three ways: bare, as the app's own hyperdrop://join link
// (Link), and as the server's /join page with the code in the URL FRAGMENT
// (PageLink), which is the one form a chat app makes clickable for a
// recipient who has nothing installed yet. The fragment never leaves the
// browser, so the server serving that page never sees the password.
//
// A server's front page has no code to offer, so it opens the Join step
// with the server alone (ServerLink); the login and password come from the
// message that carried the address. DecodePrefill reads every one of these
// forms into what the Join step fills, and every client uses it, so a link
// opens the same way on a Mac, a PC and a phone.
package joincode

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

const Prefix = "hdjoin1."

// InvitePrefix is the format of a code carrying a one-time invite.
const InvitePrefix = "hdjoin2."

// DeviceLinkPrefix is the format of a code carrying a device link.
const DeviceLinkPrefix = "hdjoin3."

// WebSignInPrefix is the format of a code carrying a browser's sign-in
// request.
const WebSignInPrefix = "hdweb1."

// DesktopSignInPrefix is the format of a code carrying a desktop app's
// sign-in request.
const DesktopSignInPrefix = "hddesk1."

// MaxLen bounds a code: Decode reads none longer and Encode composes none
// longer. A code is a URL, a name and a password.
const MaxLen = 4096

var ErrInvalid = errors.New("not a HyperDrop join code")

// Credentials is what a code carries: the server's base URL and either the
// login and the password (a hdjoin1 code, what Server Management's done screen
// shows beside the password itself) or a one-time invite token (a hdjoin2
// code, what an invite carries: the server signs the first device in and
// spends it, and the password stays in the message for later devices). A
// Token makes the code an invite code; the login and password are then
// never encoded. A DeviceLink (a hdjoin3 code) names the account in User and
// the install in ServerID beside the link's secret, and carries no password
// or token. A WebSignIn (a hdweb1 code) is a browser's sign-in request
// secret beside the install in ServerID, and carries nothing else: it signs
// no device in, a signed-in phone approves it. A DesktopSignIn (a hddesk1
// code) has the same shape for a desktop app's request.
type Credentials struct {
	Server     string
	User       string
	Password   string
	Token      string
	ServerID   string
	DeviceLink string
	WebSignIn  string
	// DesktopSignIn is a desktop app's sign-in request secret.
	DesktopSignIn string
}

type wire struct {
	S string `json:"s"`
	U string `json:"u,omitempty"`
	P string `json:"p,omitempty"`
	T string `json:"t,omitempty"`
	I string `json:"i,omitempty"`
	L string `json:"l,omitempty"`
	W string `json:"w,omitempty"`
}

func validServer(server string) error {
	u, err := url.Parse(strings.TrimSpace(server))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%w: the server is not an http or https address", ErrInvalid)
	}
	return nil
}

func (c Credentials) validate() error {
	if err := validServer(c.Server); err != nil {
		return err
	}
	if c.WebSignIn != "" && c.DesktopSignIn != "" {
		return fmt.Errorf("%w: a code is a browser's or a computer's sign-in request, not both", ErrInvalid)
	}
	if c.DesktopSignIn != "" {
		if c.ServerID == "" {
			return fmt.Errorf("%w: the sign-in request names no server identity", ErrInvalid)
		}
		if c.User != "" || c.Password != "" || c.Token != "" || c.DeviceLink != "" {
			return fmt.Errorf("%w: a sign-in request carries no account, password, invite or device link", ErrInvalid)
		}
		return nil
	}
	if c.WebSignIn != "" {
		if c.ServerID == "" {
			return fmt.Errorf("%w: the sign-in request names no server identity", ErrInvalid)
		}
		if c.User != "" || c.Password != "" || c.Token != "" || c.DeviceLink != "" {
			return fmt.Errorf("%w: a sign-in request carries no account, password, invite or device link", ErrInvalid)
		}
		return nil
	}
	if c.Token != "" && c.DeviceLink == "" {
		return nil
	}
	if c.User == "" || strings.ContainsAny(c.User, " \t\r\n") {
		return fmt.Errorf("%w: the login is empty or holds whitespace", ErrInvalid)
	}
	if c.DeviceLink != "" {
		if c.ServerID == "" {
			return fmt.Errorf("%w: the device link names no server identity", ErrInvalid)
		}
		if c.Password != "" || c.Token != "" {
			return fmt.Errorf("%w: a device link carries no password or invite", ErrInvalid)
		}
		return nil
	}
	if c.Password == "" {
		return fmt.Errorf("%w: the password is empty", ErrInvalid)
	}
	return nil
}

// Encode composes a code, refusing credentials Decode would refuse: a
// desktop sign-in code when a DesktopSignIn is set, a web sign-in code when
// a WebSignIn is set, a device link code when a
// DeviceLink is set, an invite code when a Token is set, a credentials code
// otherwise, and refusing one longer than MaxLen.
func Encode(c Credentials) (string, error) {
	code, err := compose(c)
	if err != nil {
		return "", err
	}
	if len(code) > MaxLen {
		return "", fmt.Errorf("%w: the code would be longer than %d characters", ErrInvalid, MaxLen)
	}
	return code, nil
}

func compose(c Credentials) (string, error) {
	if err := c.validate(); err != nil {
		return "", err
	}
	server := strings.TrimSpace(c.Server)
	if c.DesktopSignIn != "" {
		b, _ := json.Marshal(wire{S: server, I: c.ServerID, W: c.DesktopSignIn})
		return DesktopSignInPrefix + base64.RawURLEncoding.EncodeToString(b), nil
	}
	if c.WebSignIn != "" {
		b, _ := json.Marshal(wire{S: server, I: c.ServerID, W: c.WebSignIn})
		return WebSignInPrefix + base64.RawURLEncoding.EncodeToString(b), nil
	}
	if c.DeviceLink != "" {
		b, _ := json.Marshal(wire{S: server, U: c.User, I: c.ServerID, L: c.DeviceLink})
		return DeviceLinkPrefix + base64.RawURLEncoding.EncodeToString(b), nil
	}
	if c.Token != "" {
		b, _ := json.Marshal(wire{S: server, T: c.Token})
		return InvitePrefix + base64.RawURLEncoding.EncodeToString(b), nil
	}
	b, _ := json.Marshal(wire{S: server, U: c.User, P: c.Password})
	return Prefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// ForInvite is the code an invite carries for the server at baseURL, or ""
// when there is no invite, the address is unknown or the code cannot be made.
func ForInvite(baseURL, invite string) string {
	if invite == "" {
		return ""
	}
	code, err := Encode(Credentials{Server: baseURL, Token: invite})
	if err != nil {
		return ""
	}
	return code
}

// InvitePageLink is the /join page link an invite carries for the server at
// baseURL, or "" when ForInvite makes no code.
func InvitePageLink(baseURL, invite string) string {
	code := ForInvite(baseURL, invite)
	if code == "" {
		return ""
	}
	return PageLink(baseURL, code)
}

// Link is the code as a hyperdrop:// link, what a button opens and a QR
// code will encode.
func Link(code string) string {
	return "hyperdrop://join?code=" + url.QueryEscape(code)
}

// PageLink is the code as the server's own /join page: the server's base
// URL, "/join", and the code in the fragment.
func PageLink(server, code string) string {
	return strings.TrimRight(strings.TrimSpace(server), "/") + "/join#" + code
}

// DeviceLinkPage is the /join page link a phone opens to sign in from a
// minted device link: the code carries the server, the signed-in account, the
// server's identity and the link's secret.
func DeviceLinkPage(server, user, serverID, secret string) (string, error) {
	server = strings.TrimRight(strings.TrimSpace(server), "/")
	code, err := Encode(Credentials{Server: server, User: user, ServerID: serverID, DeviceLink: secret})
	if err != nil {
		return "", err
	}
	return PageLink(server, code), nil
}

// ServerLink opens the app's Join step with the server filled in and
// nothing else: what a server's own front page offers when no code is at
// hand.
func ServerLink(server string) string {
	return "hyperdrop://join?server=" + url.QueryEscape(strings.TrimRight(strings.TrimSpace(server), "/"))
}

// Prefill is what the Join step does with a pasted or opened join link:
// the server, always; the login and password when the link carried a
// credentials code; the one-time invite to sign in with when it carried an
// invite code; the account, the install's identity and the link's secret when
// it carried a device link code; the install's identity and the request's
// secret when it carried a web sign-in code, which a Join step does not
// sign in with: a phone hands it to `web approve`. A desktop sign-in code
// fills DesktopSignIn the same way.
type Prefill struct {
	Server     string
	User       string
	Password   string
	Token      string
	ServerID   string
	DeviceLink string
	WebSignIn  string
	// DesktopSignIn is the secret of a desktop sign-in code.
	DesktopSignIn string
}

// DecodePrefill reads any join link into what the Join step fills: a bare
// code, its hyperdrop:// link and the /join page link with a code fill all
// three fields; a hyperdrop://join?server= link and a /join page link with
// no code fill the server alone. Whitespace around the input is ignored.
func DecodePrefill(raw string) (Prefill, error) {
	s := strings.TrimSpace(raw)
	if len(s) > 2*MaxLen || s == "" {
		return Prefill{}, ErrInvalid
	}
	serverOnly := func(server string) (Prefill, error) {
		server = strings.TrimRight(strings.TrimSpace(server), "/")
		u, err := url.Parse(server)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return Prefill{}, fmt.Errorf("%w: the server is not an http or https address", ErrInvalid)
		}
		return Prefill{Server: server}, nil
	}
	switch {
	case strings.HasPrefix(s, "hyperdrop://"):
		u, err := url.Parse(s)
		if err != nil || u.Host != "join" {
			return Prefill{}, ErrInvalid
		}
		if !u.Query().Has("code") {
			return serverOnly(u.Query().Get("server"))
		}
	case strings.HasPrefix(s, "http://"), strings.HasPrefix(s, "https://"):
		u, err := url.Parse(s)
		if err != nil || u.Path != "/join" {
			return Prefill{}, ErrInvalid
		}
		if u.Fragment == "" {
			return serverOnly(u.Scheme + "://" + u.Host)
		}
	}
	c, err := Decode(s)
	if err != nil {
		return Prefill{}, err
	}
	return Prefill{Server: c.Server, User: c.User, Password: c.Password, Token: c.Token, ServerID: c.ServerID,
		DeviceLink: c.DeviceLink, WebSignIn: c.WebSignIn, DesktopSignIn: c.DesktopSignIn}, nil
}

// Decode reads a bare code, its hyperdrop:// link or its /join page link,
// with surrounding whitespace, and refuses anything short of a complete
// sign-in; DecodePrefill is the reader for what a Join step fills.
func Decode(raw string) (Credentials, error) {
	s := strings.TrimSpace(raw)
	// The link forms wrap the code in a server address and a scheme; the
	// code itself is bounded again once unwrapped.
	if len(s) > 2*MaxLen || s == "" {
		return Credentials{}, ErrInvalid
	}
	wrapped := false
	switch {
	case strings.HasPrefix(s, "hyperdrop://"):
		u, err := url.Parse(s)
		if err != nil || u.Host != "join" {
			return Credentials{}, ErrInvalid
		}
		s = strings.TrimSpace(u.Query().Get("code"))
		wrapped = true
	case strings.HasPrefix(s, "http://"), strings.HasPrefix(s, "https://"):
		u, err := url.Parse(s)
		if err != nil || u.Path != "/join" {
			return Credentials{}, ErrInvalid
		}
		s = u.Fragment
		wrapped = true
	}
	// A computer's code is only ever shown bare, so a link cannot carry one
	// to a phone's camera app.
	if wrapped && strings.HasPrefix(s, DesktopSignInPrefix) {
		return Credentials{}, fmt.Errorf("%w: a computer's sign-in code is only ever shown bare, never as a link", ErrInvalid)
	}
	if len(s) > MaxLen {
		return Credentials{}, ErrInvalid
	}
	body, desk := strings.CutPrefix(s, DesktopSignInPrefix)
	web, link, invite := false, false, false
	if !desk {
		body, web = strings.CutPrefix(s, WebSignInPrefix)
	}
	if !desk && !web {
		body, link = strings.CutPrefix(s, DeviceLinkPrefix)
	}
	if !desk && !web && !link {
		if body, invite = strings.CutPrefix(s, InvitePrefix); !invite {
			var ok bool
			if body, ok = strings.CutPrefix(s, Prefix); !ok {
				return Credentials{}, ErrInvalid
			}
		}
	}
	b, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return Credentials{}, ErrInvalid
	}
	var w wire
	if err := json.Unmarshal(b, &w); err != nil {
		return Credentials{}, ErrInvalid
	}
	var c Credentials
	switch {
	case desk:
		if w.W == "" {
			return Credentials{}, fmt.Errorf("%w: the sign-in request has no secret", ErrInvalid)
		}
		// Every field is kept, so validate refuses a code that carries more
		// than a sign-in request does.
		c = Credentials{Server: w.S, User: w.U, Password: w.P, Token: w.T, ServerID: w.I, DeviceLink: w.L, DesktopSignIn: w.W}
	case web:
		if w.W == "" {
			return Credentials{}, fmt.Errorf("%w: the sign-in request has no secret", ErrInvalid)
		}
		// Every field is kept, so validate refuses a code that carries more
		// than a sign-in request does.
		c = Credentials{Server: w.S, User: w.U, Password: w.P, Token: w.T, ServerID: w.I, DeviceLink: w.L, WebSignIn: w.W}
	case link:
		if w.L == "" {
			return Credentials{}, fmt.Errorf("%w: the device link has no secret", ErrInvalid)
		}
		c = Credentials{Server: w.S, User: w.U, ServerID: w.I, DeviceLink: w.L}
	case invite:
		if w.T == "" {
			return Credentials{}, fmt.Errorf("%w: the invite is empty", ErrInvalid)
		}
		c = Credentials{Server: w.S, Token: w.T}
	default:
		c = Credentials{Server: w.S, User: w.U, Password: w.P}
	}
	// A field's bytes that are not UTF-8 read as U+FFFD, which takes more
	// room, so the credentials are held to the code Encode would compose.
	if _, err := Encode(c); err != nil {
		return Credentials{}, err
	}
	return c, nil
}

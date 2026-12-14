package apibase

import (
	"context"
	"errors"
	"time"

	"hyperdrop/core/accountrule"
)

// Me is a user account as the server reports it (/api/me, /api/users).
// A zero QuotaBytes means unlimited.
type Me struct {
	Username         string     `json:"username"`
	Role             string     `json:"role"`
	CreatedAt        time.Time  `json:"createdAt"`
	Disabled         bool       `json:"disabled"`
	AccountExpiresAt *time.Time `json:"accountExpiresAt"`
	QuotaBytes       int64      `json:"quotaBytes"`
	NoEmbed          bool       `json:"noEmbed"`
	// TwoFactorEnabled reports a CONFIRMED second factor (an unfinished
	// enrollment reads as off, like everywhere else).
	TwoFactorEnabled bool `json:"twoFactorEnabled"`
	// TwoFactorRequired reports that the server holds the caller to its
	// two-factor setup (server 1.5, GET /api/me only): an admin with no
	// confirmed factor, or any account without one that signed in after the
	// server's "require two-factor" switch was turned on. Every other route
	// refuses it with IsTwoFactorSetupRequired. Absent means not restricted.
	TwoFactorRequired bool  `json:"twoFactorRequired,omitempty"`
	UsedBytes         int64 `json:"usedBytes"`
	ShareCount        int   `json:"shareCount"`
	// SourceRoots is the server folder paths this user may share from as
	// linked shares (see UserSettings.SourceRoots). Empty means none.
	SourceRoots []string `json:"sourceRoots"`
	// LatestClient is the client with the greatest version that any of this
	// account's tokens reported in X-HyperDrop-Client, lastUsedAt breaking a
	// tie between two tokens on the same version; nil when no token has
	// reported one.
	LatestClient *ClientSeen `json:"latestClient,omitempty"`
	// DisplayName is the person's name as an administrator set it or their
	// company login gave it (server 1.11); absent means the account has
	// none. DisplayNameFixed reports that the company login owns the name,
	// so an edit cannot change it.
	DisplayName      string `json:"displayName,omitempty"`
	DisplayNameFixed bool   `json:"displayNameFixed,omitempty"`
	// Groups is the ids of the groups the account belongs to, on the
	// administrator's users rows; absent for none and on GET /api/me.
	Groups []string `json:"groups,omitempty"`
	// Passwordless reports that the account holds no password of its own
	// (server 1.9): it signs in with a company login alone. Absent means it
	// has one, or the server does not say.
	Passwordless bool `json:"passwordless,omitempty"`
	// SignInOff reports that an administrator switched the account's sign-in
	// off (server 1.9): it holds no device or session and cannot sign in,
	// and its links keep serving. Absent means on, or the server does not
	// say.
	SignInOff bool `json:"signInOff,omitempty"`
	// Identities are the company logins the account signs in with, earliest
	// bound first (server 1.9); absent for none.
	Identities []Identity `json:"identities,omitempty"`
	// SharingPaused reports, on GET /api/me for every account, that an
	// administrator paused sharing with people (server 1.9): no share opens
	// to a person it is shared with until it is resumed. Absent means not
	// paused.
	SharingPaused bool `json:"sharingPaused,omitempty"`
	// SharedWithMe is how many shares Shared with Me lists for the account,
	// counted no further than 1,000 (server 1.9, GET /api/me only);
	// SharedWithMeCapped reports that the list holds more than that.
	// Absent means none, or the server does not say.
	SharedWithMe       int  `json:"sharedWithMe,omitempty"`
	SharedWithMeCapped bool `json:"sharedWithMeCapped,omitempty"`
	// PeopleSharing reports that the account sees at least one other account
	// it can share with (server 1.9, GET /api/me only). Absent means it sees
	// no one, or the server does not say.
	PeopleSharing bool `json:"peopleSharing,omitempty"`
}

// Identity is a company login an account signs in with: the login's id,
// its kind (an open string: "slack" today, a kind this client does not know
// tomorrow), the kind's name ("Slack", "" for a kind the server does not
// name), the login's own label (the workspace), the name the provider
// gives the person, and the directory's last answer about the person with
// its time. LastCheck is an open string: the server records "member",
// "guest", "deactivated" and "not_in_tenant", and every word but "member"
// means the directory no longer calls the person a member. Both are absent
// until the first check.
type Identity struct {
	Provider    string     `json:"provider"`
	Kind        string     `json:"kind"`
	Name        string     `json:"name"`
	Label       string     `json:"label"`
	DisplayName string     `json:"displayName,omitempty"`
	LastCheck   string     `json:"lastCheck,omitempty"`
	LastCheckAt *time.Time `json:"lastCheckAt,omitempty"`
}

// ClientSeen is the newest client an account was seen from.
type ClientSeen struct {
	Version    string    `json:"version"`
	Platform   string    `json:"platform,omitempty"`
	LastUsedAt time.Time `json:"lastUsedAt,omitzero"`
}

func (m Me) IsAdmin() bool { return m.Role == RoleAdmin }

// SignsInWith is the kind and label of the company login the account signs
// in with, its earliest bound; both "" for none.
func (m Me) SignsInWith() (kind, label string) {
	if len(m.Identities) == 0 {
		return "", ""
	}
	return m.Identities[0].Kind, m.Identities[0].Label
}

// PasswordlessSentence is the provider-bound refusal for an account with no
// HyperDrop password (accountrule.PasswordlessSentence), naming the login it signs
// in with (SignsInWith).
func (m Me) PasswordlessSentence(twoFactor bool) string {
	return accountrule.PasswordlessSentence(accountrule.CompanyLoginName(m.SignsInWith()), twoFactor)
}

// Login exchanges username+password for a device bearer token — the only
// call that sends a password. label names the device in the server's token
// list. The client's Token is NOT updated; callers decide where it goes.
//
// totp is the second factor: empty on the first attempt, since the client
// cannot know whether the account has one until the server says so. An
// account with a confirmed factor answers ErrTOTPRequired, which is the
// caller's cue to ask for a code and call again. It accepts an authenticator
// code or one of the account's recovery codes; the server tells them apart.
func (c *Client) Login(ctx context.Context, username, password, label, totp string) (string, Me, error) {
	var out struct {
		Token string `json:"token"`
		User  Me     `json:"user"`
	}
	body := map[string]string{"username": username, "password": password, "label": label}
	if totp != "" {
		body["totp"] = totp
	}
	err := c.Do(ctx, "POST", "api/auth/login", false, body, &out)
	switch {
	case errors.Is(err, ErrUnauthorized):
		// The coded 401s are checked BEFORE the generic bad-credentials
		// mapping, which would otherwise report "invalid username or
		// password" for a login whose password was in fact correct.
		if mapped := TOTPErr(err); !errors.Is(mapped, ErrUnauthorized) {
			return "", Me{}, mapped
		}
		return "", Me{}, ErrBadCredentials
	case err != nil:
		var he *HTTPError
		if errors.As(err, &he) && he.Status == 429 {
			return "", Me{}, ErrLockedOut
		}
		return "", Me{}, err
	}
	return out.Token, out.User, nil
}

// CodeOf pulls the server's machine-readable error code out of an error, or
// "" when it carried none.
func CodeOf(err error) string {
	var he *HTTPError
	if errors.As(err, &he) {
		return he.Code
	}
	return ""
}

// TOTPErr maps the server's second-factor refusal codes to ErrTOTPRequired
// and ErrTOTPInvalid, and returns any other error unchanged.
func TOTPErr(err error) error {
	switch CodeOf(err) {
	case "totp-required":
		return ErrTOTPRequired
	case "totp-invalid":
		return ErrTOTPInvalid
	}
	return err
}

// CompanyLoginSentence is this client's sentence for a company login's
// refusal code, "" for a code it does not word.
func CompanyLoginSentence(code string) string { return companyLoginSentences[code] }

// companyLoginSentences words the refusals of a company login, and of
// sharing with people and the Team settings, for a person. The server's own
// words name its provider ("This account signs in with Slack."), and a
// server may have a kind of login this client has never heard of, so every
// sentence here says "company login" and reads right for any of them.
var companyLoginSentences = map[string]string{
	"provider-bound": "This account signs in with a company login.",
	"not-a-member": "That account is not a member of the company this server is for. " +
		"Sign in with your work account.",
	"provider-unavailable": "The company login could not be reached. Try again in a moment.",
	"no-access":            "This sign-in does not reach an account on this server. Ask the server's owner for access.",
	"login-expired":        "This sign-in ran out of time or was already used. Start again.",
	"login-mismatch":       "This sign-in does not match the one this browser started. Start again.",
	"provider-not-ready": "This company login is not available on this server right now. " +
		"Sign in another way, or ask the server's owner.",
	"code-sign-in-off": "This server doesn't allow signing in by typed code. " +
		"Ask your admin to turn it on in Team settings, or sign in on a machine with a browser.",
	"identity-taken":  "One of these accounts is already connected to another account, so they cannot be connected.",
	"sign-in-off":     "Sign-in is off for this account. Turn it back on first.",
	"provider-exists": "A company login is already set up on this server.",
	"provider-in-use": "Accounts still sign in with this company login. Unlink them first.",
	"tenant-mismatch": "These details are for another company than the one this server's accounts sign in with.",
	"match-first":     "Match the accounts this server already has to their people first, or skip that step.",
	"sharing-paused":  "Sharing with people is paused on this server.",
	"who-sees-whom-changed": "Who people can share with was changed after this person was added. " +
		"Change it in Team settings.",
}

// reasonSentences words a refusal by the reason the server sends beside
// its code: a no-access refusal by why the person has no way in, and a
// provider-not-ready one by what the server lacks to host the login. A
// reason is an open string: one not listed reads as the server's own
// message, which names it, and as the code's own sentence
// (companyLoginSentences) when the server sent none.
var reasonSentences = map[string]map[string]string{
	"no-access": {
		"not-picked":           "The server's owner has not given you access yet.",
		"suspended":            "This account is suspended. Only the server's owner can restore it.",
		"signed-off":           "Sign-in is turned off for this account. Ask the server's owner to turn it back on.",
		"admin-needs-password": "Admins sign in a device without a browser with their username and password.",
	},
	"provider-not-ready": {
		"domain": "A company login needs this server to have a domain: the login sends people back to it. " +
			"Give the server a domain first.",
		"web": "A company login needs the web client turned on: people sign in with it there. " +
			"Turn the web client on first.",
		"untested": "Connect your own account through this company login first: that tests its new address.",
	},
}

// CompanyLoginError is a company login's refusal worded by this client:
// Error is the sentence (companyLoginSentences; reasonSentences when the
// server names a reason this client words; the server's message when it
// names one this client does not), Reason is the reason the server named
// beside the code ("" for none), whatever it is, and the server's HTTPError
// stays underneath, so errors.As still finds its code, status and
// Retry-After.
type CompanyLoginError struct {
	Sentence string
	Reason   string
	Err      *HTTPError
}

func (e *CompanyLoginError) Error() string { return e.Sentence }

func (e *CompanyLoginError) Unwrap() error { return e.Err }

// companyLoginErr answers he worded as a CompanyLoginError when its code is
// a company login's, and he itself otherwise. reason is the reason the
// server's answer names beside the code, "" for none.
func companyLoginErr(he *HTTPError, reason string) error {
	sentence, ok := companyLoginSentences[he.Code]
	if !ok {
		return he
	}
	if s := reasonSentences[he.Code][reason]; s != "" {
		sentence = s
	} else if reason != "" && he.Message != "" {
		sentence = he.Message
	}
	return &CompanyLoginError{Sentence: sentence, Reason: reason, Err: he}
}

// Logout revokes the calling device token server-side.
func (c *Client) Logout(ctx context.Context) error {
	return c.Do(ctx, "DELETE", "api/auth/token", true, nil, nil)
}

// Me returns the calling user's account, limits, and usage.
func (c *Client) Me(ctx context.Context) (Me, error) {
	var out Me
	err := c.Do(ctx, "GET", "api/me", true, nil, &out)
	return out, err
}

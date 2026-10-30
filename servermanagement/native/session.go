package native

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"hyperdrop/core/api"
	"hyperdrop/servermanagement/flow"
)

// client is an API client for baseURL holding token, through the test seams.
func (a *Actions) client(baseURL, token string) (*api.Client, error) {
	if a.serverURL != nil {
		baseURL = a.serverURL(baseURL)
	}
	c, err := api.New(baseURL, token)
	if err != nil {
		return nil, err
	}
	if a.httpClient != nil {
		c.HTTP = a.httpClient
	}
	return c, nil
}

// apiBase is the address in's sign-in talks to.
func apiBase(in flow.Installed) string {
	if in.APIBase != "" {
		return in.APIBase
	}
	return in.BaseURL
}

// SignIn signs in to a server installed elsewhere (a Synology package) and
// holds the token in memory for this run. The server's version is checked
// first, as every client does, and an incompatible server is refused before
// the password is sent.
func (a *Actions) SignIn(ctx context.Context, server, user, password string) (flow.Installed, error) {
	c, err := a.compatibleClient(ctx, server)
	if err != nil {
		return flow.Installed{}, err
	}
	token, me, err := c.Login(ctx, user, password, "Server Management", "")
	if err != nil {
		return flow.Installed{}, &flow.CodedError{Message: err.Error()}
	}
	return flow.Installed{BaseURL: server, APIBase: server, Username: me.Username, Password: password, Token: token}, nil
}

// compatibleClient is a client for server once its version is one this
// Server Management works with; anything else is refused before a password
// is sent.
func (a *Actions) compatibleClient(ctx context.Context, server string) (*api.Client, error) {
	c, err := a.client(server, "")
	if err != nil {
		return nil, err
	}
	compat, err := c.CheckCompat(ctx)
	if err != nil {
		return nil, &flow.CodedError{Message: fmt.Sprintf("cannot reach %s: %v", server, err)}
	}
	if compat.Code == "client-outdated" {
		return nil, &flow.CodedError{Code: compat.Code,
			Message: "this server runs a newer HyperDrop than this Server Management knows: update HyperDrop Server Management (https://gethyperdrop.com/downloads/server-management/) and try again"}
	}
	if compat.Code != "ok" {
		return nil, &flow.CodedError{Code: compat.Code, Message: compat.Message}
	}
	return c, nil
}

// SignOut revokes the run's token on the server.
func (a *Actions) SignOut(ctx context.Context, in flow.Installed) error {
	if in.Token == "" {
		return nil
	}
	c, err := a.client(apiBase(in), in.Token)
	if err != nil {
		return err
	}
	return c.Logout(ctx)
}

func (a *Actions) NameAvailable(ctx context.Context, name string) (flow.Availability, error) {
	got, err := api.CheckName(ctx, a.NamesBase, name)
	if err != nil {
		return flow.Availability{}, err
	}
	return flow.Availability{Available: got.Available}, nil
}

// ClaimName chooses the free name for the server the run signed in to,
// sending the step-up heldStepUp makes. A server of contract 1.5 or newer
// requires it, so for an account with a second factor there it takes code,
// a fresh authenticator code the person typed in Server Management's own
// window. With no code it reads the server's free name first: a claim the
// server already holds or waits on for name answers from that read, since
// the server confirms an approved claim on its own, and any other answers
// totp-required for the caller to ask for one. A refused code answers
// totp-invalid.
func (a *Actions) ClaimName(ctx context.Context, name string, in flow.Installed, code string) (flow.Claim, error) {
	c, err := a.client(apiBase(in), in.Token)
	if err != nil {
		return flow.Claim{}, err
	}
	stepUp, needsCode := heldStepUp(ctx, c, in, code)
	if needsCode {
		if cl, ok := claimInProgress(ctx, c, name); ok {
			return cl, nil
		}
		return flow.Claim{}, &flow.CodedError{Code: "totp-required", Message: "Enter a new code from the authenticator app."}
	}
	info, err := c.ChooseDDNS(ctx, name, stepUp)
	if err != nil {
		switch {
		case errors.Is(err, api.ErrTOTPRequired):
			return flow.Claim{}, &flow.CodedError{Code: "totp-required", Message: "Enter a new code from the authenticator app."}
		case errors.Is(err, api.ErrTOTPInvalid):
			return flow.Claim{}, &flow.CodedError{Code: "totp-invalid", Message: err.Error()}
		case nameTaken(err):
			return flow.Claim{Taken: true}, nil
		}
		return flow.Claim{}, err
	}
	return claimOf(info), nil
}

// claimOf is a free-name answer as the flow's claim.
func claimOf(info api.DDNSInfo) flow.Claim {
	cl := flow.Claim{Configured: info.Configured, FQDN: info.FQDN}
	if info.Enrollment != nil {
		cl.ApprovalURL = info.Enrollment.ApprovalURL
		if info.Enrollment.ExpiresAt > 0 {
			cl.ApprovalExpires = time.Unix(info.Enrollment.ExpiresAt, 0)
		}
	}
	return cl
}

// claimInProgress reads the server's free name and answers it as the claim
// of name when the server holds name or has a claim of it pending: waiting
// on the owner's approval (an approval link), or approved with its first
// publication backing off (no link). The server finishes a pending claim on
// its own, so either is a wait, not a claim to send.
func claimInProgress(ctx context.Context, c *api.Client, name string) (flow.Claim, bool) {
	info, err := c.GetDDNS(ctx)
	if err != nil || info.Name == "" || info.Name != name {
		return flow.Claim{}, false
	}
	return claimOf(info), true
}

// heldStepUp is the step-up proof for a gated call: the admin password this
// run holds, and code for an account with a second factor on a server of
// contract 1.5 or newer, which requires both; needsCode reports such an
// account with no code. A server older than 1.5 checks only a step-up it is
// sent and refuses a password without the code of an account with a second
// factor, so such an account sends none there. When the account cannot be
// read (GET /api/me fails), the password goes with whatever code the person
// typed: the server checks the code of an account with a second factor and
// accepts any for one without, so a typed code is never dropped and asked
// for again.
func heldStepUp(ctx context.Context, c *api.Client, in flow.Installed, code string) (stepUp api.StepUp, needsCode bool) {
	if in.Password == "" {
		return api.StepUp{}, false
	}
	me, err := c.Me(ctx)
	if err != nil {
		return api.StepUp{CurrentPassword: in.Password, TOTP: code}, false
	}
	if !me.TwoFactorEnabled {
		return api.StepUp{CurrentPassword: in.Password}, false
	}
	if has, err := c.ServerHas(ctx, "1.5"); err != nil || !has {
		return api.StepUp{}, false
	}
	if code == "" {
		return api.StepUp{}, true
	}
	return api.StepUp{CurrentPassword: in.Password, TOTP: code}, false
}

// nameTaken reports a claim refused because somebody else holds the name:
// the names service's "taken" code relayed by the server, or the 409 the
// server answers that refusal with, which carries no code of its own (a
// coded 409, such as name-permanent, is another refusal).
func nameTaken(err error) bool {
	var he *api.HTTPError
	if !errors.As(err, &he) {
		return false
	}
	return he.Code == "taken" || (he.Status == http.StatusConflict && he.Code == "")
}

// login signs in to a just-installed server as its admin, retrying for up
// to CertWait while it starts and its IP certificate is issued, and asking
// for the authenticator code when the account already has a second factor
// (a reinstall that reset an existing admin); the wait restarts after each
// code.
func (a *Actions) login(ctx context.Context, baseURL, user, password string, ask func(flow.Question) flow.Answer) (string, api.Me, error) {
	c, err := a.client(baseURL, "")
	if err != nil {
		return "", api.Me{}, err
	}
	code := ""
	started := time.Now()
	for {
		token, me, err := c.Login(ctx, user, password, "Server Management", code)
		switch {
		case err == nil:
			return token, me, nil
		case errors.Is(err, api.ErrTOTPRequired), errors.Is(err, api.ErrTOTPInvalid):
			digits, ok := strings.CutPrefix(string(ask(flow.Question{Kind: "totp", Retry: code != "", Account: user})), "code:")
			if !ok {
				return "", api.Me{}, &flow.CodedError{Code: "totp-cancelled", Message: "signing in to the new server was cancelled at the authenticator code"}
			}
			code = digits
			started = time.Now()
			continue
		case errors.Is(err, api.ErrBadCredentials):
			return "", api.Me{}, &flow.CodedError{Code: "admin-password-mismatch",
				Message: "the server kept its existing admin account and its password does not match this install; run the install again and choose to set a new admin password"}
		}
		if time.Since(started) >= a.CertWait {
			return "", api.Me{}, errors.New("signing in to the new server failed: " + err.Error())
		}
		select {
		case <-ctx.Done():
			return "", api.Me{}, ctx.Err()
		case <-time.After(a.LoginPause):
		}
	}
}

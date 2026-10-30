package native

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"hyperdrop/core/api"
	"hyperdrop/core/provision"
	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/servers"
)

// AdminSignIn signs in as SignIn does, with the authenticator code an
// account with a second factor needs, and keeps the sign-in only for an
// administrator: anyone else's is signed out at once. A listed server is
// held to the identity its row recorded before the password is sent, as
// every client holds a server it signed in to.
func (a *Actions) AdminSignIn(ctx context.Context, server, expectServerID, user, password, code string) (flow.Installed, error) {
	if !overTLS(server) {
		return flow.Installed{}, &flow.CodedError{Code: "needs-https",
			Message: "Sign in at the server's https:// address: over plain http the password and code would cross the network unencrypted."}
	}
	c, err := a.compatibleClient(ctx, server)
	if err != nil {
		return flow.Installed{}, err
	}
	if expectServerID != "" {
		id, err := c.ServerID(ctx)
		if err != nil {
			return flow.Installed{}, &flow.CodedError{Message: fmt.Sprintf("cannot reach %s: %v", server, err)}
		}
		if id != expectServerID {
			return flow.Installed{}, &flow.CodedError{Code: "server-changed",
				Message: server + " now answers as a different HyperDrop server than the one listed here, so the password was not sent. Check the server on the list first."}
		}
	}
	token, me, err := c.Login(ctx, user, password, "Server Management", code)
	switch {
	case errors.Is(err, api.ErrTOTPRequired):
		return flow.Installed{}, &flow.CodedError{Code: "totp-required",
			Message: "This account has two-factor turned on: enter the code from its authenticator app."}
	case errors.Is(err, api.ErrTOTPInvalid):
		return flow.Installed{}, &flow.CodedError{Code: "totp-invalid", Message: err.Error()}
	case err != nil:
		return flow.Installed{}, &flow.CodedError{Message: err.Error()}
	}
	in := flow.Installed{BaseURL: server, APIBase: server, Username: me.Username, Password: password, Token: token,
		TwoFactor: me.TwoFactorEnabled || code != ""}
	if me.Role != "admin" {
		_ = a.SignOut(ctx, in)
		return flow.Installed{}, &flow.CodedError{Code: "not-admin",
			Message: me.Username + " is not an administrator of this server. Sign in with an administrator's account, or use SSH."}
	}
	return in, nil
}

// overTLS reports whether server is an https URL, or plain http to this
// machine itself (a development server), the only addresses a password is
// sent to.
func overTLS(server string) bool {
	u, err := url.Parse(server)
	if err != nil {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	if u.Scheme != "http" {
		return false
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

// AutoUpdateAsAdmin reads GET /api/server/settings, or turns the switch
// with PATCH when set is not nil. The PATCH carries the held password and
// code (stepUpFor).
func (a *Actions) AutoUpdateAsAdmin(ctx context.Context, in flow.Installed, set *bool, code string) (flow.AutoUpdateState, error) {
	c, err := a.client(apiBase(in), in.Token)
	if err != nil {
		return flow.AutoUpdateState{}, err
	}
	var s api.ServerSettings
	if set != nil {
		s, err = c.SetAutoUpdate(ctx, *set, stepUpFor(in, code))
	} else {
		s, err = c.ServerSettings(ctx)
	}
	if err != nil {
		var he *api.HTTPError
		if errors.As(err, &he) && he.Code == "self-update-unavailable" {
			return flow.AutoUpdateState{Unavailable: unavailableText(he.Message)}, nil
		}
		if errors.As(err, &he) && he.Code == "two-factor-setup-required" {
			return flow.AutoUpdateState{}, &flow.CodedError{Code: he.Code, Message: he.Message}
		}
		switch {
		case errors.Is(err, api.ErrTOTPRequired):
			return flow.AutoUpdateState{}, &flow.CodedError{Code: "totp-required", Message: "Enter a new code from the authenticator app."}
		case errors.Is(err, api.ErrTOTPInvalid):
			return flow.AutoUpdateState{}, &flow.CodedError{Code: "totp-invalid", Message: err.Error()}
		}
		return flow.AutoUpdateState{}, &flow.CodedError{Message: err.Error()}
	}
	st := flow.AutoUpdateState{On: s.AutoUpdate}
	switch s.SelfUpdate {
	case "nas":
		st.Unavailable = unavailableText("this server is updated in Package Center")
	case "manual":
		st.Unavailable = unavailableText("this server cannot install updates on its own")
	}
	return st, nil
}

// stepUpFor is the step-up proof for a gated change signed in as an
// administrator: the password the run holds and code, the fresh authenticator
// code of an account with a second factor (empty without one). The server
// verifies what it is sent.
func stepUpFor(in flow.Installed, code string) api.StepUp {
	return api.StepUp{CurrentPassword: in.Password, TOTP: code}
}

// unavailableText is the server's reason as a sentence.
func unavailableText(reason string) string {
	if reason == "" {
		return "This server cannot install updates on its own."
	}
	return strings.ToUpper(reason[:1]) + reason[1:] + "."
}

// AutoUpdateOverSSH runs provision.AutoUpdate on f's box. A box the server
// list holds is held to the identity its row recorded.
func (a *Actions) AutoUpdateOverSSH(ctx context.Context, f flow.ConnectForm, set *bool, onEvent func(flow.Event)) (flow.AutoUpdateState, error) {
	auth, err := a.auth(f)
	if err != nil {
		return flow.AutoUpdateState{}, err
	}
	p, err := a.plan(f, nil, false)
	if err != nil {
		return flow.AutoUpdateState{}, err
	}
	expect := ""
	if rows, err := a.Servers.Load(); err == nil {
		port := f.Port
		if port == 0 {
			port = 22
		}
		if row, ok := servers.Find(rows, net.JoinHostPort(f.Host, strconv.Itoa(port))); ok {
			expect = row.ServerID
		}
	}
	res, err := provision.AutoUpdate(a.dialer(p), provision.AutoUpdateOptions{Ctx: ctx,
		Host: f.Host, Port: f.Port, User: f.User, Auth: auth, Set: set, ExpectServerID: expect,
		OnStep: numbered([]string{"connect", "check", "switch", "notify"}, onEvent),
	})
	if errors.Is(err, provision.ErrAutoUpdateUnavailable) {
		return flow.AutoUpdateState{Version: res.Version, Unavailable: unavailableText(strings.TrimPrefix(err.Error(), provision.ErrAutoUpdateUnavailable.Error()+": "))}, nil
	}
	if err != nil {
		return flow.AutoUpdateState{}, p.sshError(err)
	}
	st := flow.AutoUpdateState{On: res.On, Version: res.Version}
	if res.Unavailable != "" {
		st.Unavailable = unavailableText(res.Unavailable)
	}
	return st, nil
}

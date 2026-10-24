package native

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"

	"hyperdrop/core/api"
	"hyperdrop/core/provision"
	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/servers"
)

// AdminSignIn signs in as SignIn does, with the authenticator code an
// account with a second factor needs, and keeps the sign-in only for an
// administrator: anyone else's is signed out at once.
func (a *Actions) AdminSignIn(ctx context.Context, server, user, password, code string) (flow.Installed, error) {
	c, err := a.compatibleClient(ctx, server)
	if err != nil {
		return flow.Installed{}, err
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
	in := flow.Installed{BaseURL: server, APIBase: server, Username: me.Username, Token: token}
	if me.Role != "admin" {
		_ = a.SignOut(ctx, in)
		return flow.Installed{}, &flow.CodedError{Code: "not-admin",
			Message: me.Username + " is not an administrator of this server. Sign in with an administrator's account, or use SSH."}
	}
	return in, nil
}

// AutoUpdateAsAdmin reads GET /api/server/settings, or turns the switch
// with PATCH when set is not nil.
func (a *Actions) AutoUpdateAsAdmin(ctx context.Context, in flow.Installed, set *bool) (flow.AutoUpdateState, error) {
	c, err := a.client(apiBase(in), in.Token)
	if err != nil {
		return flow.AutoUpdateState{}, err
	}
	var s api.ServerSettings
	if set != nil {
		s, err = c.SetAutoUpdate(ctx, *set)
	} else {
		s, err = c.ServerSettings(ctx)
	}
	if err != nil {
		var he *api.HTTPError
		if errors.As(err, &he) && he.Code == "self-update-unavailable" {
			return flow.AutoUpdateState{Unavailable: unavailableText(he.Message)}, nil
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
	if err != nil {
		return flow.AutoUpdateState{}, p.sshError(err)
	}
	return flow.AutoUpdateState{On: res.On, Version: res.Version}, nil
}

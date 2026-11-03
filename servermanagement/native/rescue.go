package native

import (
	"context"
	"errors"

	"hyperdrop/core/provision"
	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/servers"
)

// rowServerID is the identity the listed row for host and port records, or
// "" when the host is not listed or the list cannot be read. A port of 0 is
// 22.
func (a *Actions) rowServerID(host string, port int) string {
	rows, err := a.Servers.Load()
	if err != nil {
		return ""
	}
	if row, ok := servers.Find(rows, targetKey(host, port)); ok {
		return row.ServerID
	}
	return ""
}

// ListAccounts runs provision.ListAccounts on f's box. A box the server list
// holds is held to the identity its row recorded.
func (a *Actions) ListAccounts(ctx context.Context, f flow.ConnectForm, onEvent func(flow.Event)) (flow.AccountList, error) {
	auth, err := a.auth(f)
	if err != nil {
		return flow.AccountList{}, err
	}
	p, err := a.plan(f, nil, false)
	if err != nil {
		return flow.AccountList{}, err
	}
	list, err := provision.ListAccounts(a.dialer(p), provision.RescueTarget{Ctx: ctx,
		Host: f.Host, Port: f.Port, User: f.User, Auth: auth, ExpectServerID: a.rowServerID(f.Host, f.Port),
		OnStep: numbered([]string{"connect", "check"}, onEvent),
	})
	if err != nil {
		return flow.AccountList{}, rescueError(p, err)
	}
	out := flow.AccountList{Version: list.Version, ServerID: list.ServerID, AdminsOnly: list.AdminsOnly,
		Accounts: []flow.RescueAccount{}}
	if list.AdminsOnly {
		out.Note = provision.AdminsOnlyText(list.Version)
	}
	if list.Unrescuable > 0 {
		out.Hidden = provision.UnrescuableText(list.Unrescuable)
	}
	for _, acct := range list.Accounts {
		out.Accounts = append(out.Accounts, rescueAccount(acct))
	}
	return out, nil
}

// RescueAccount runs provision.RescueAccount on f's box, held to
// r.ExpectServerID, else to the identity a listed row records.
func (a *Actions) RescueAccount(ctx context.Context, f flow.ConnectForm, r flow.RescueRequest, onEvent func(flow.Event)) (flow.RescueResult, error) {
	auth, err := a.auth(f)
	if err != nil {
		return flow.RescueResult{}, err
	}
	p, err := a.plan(f, nil, false)
	if err != nil {
		return flow.RescueResult{}, err
	}
	expect := r.ExpectServerID
	if expect == "" {
		expect = a.rowServerID(f.Host, f.Port)
	}
	res, err := provision.RescueAccount(a.dialer(p), provision.RescueOptions{
		RescueTarget: provision.RescueTarget{Ctx: ctx, Host: f.Host, Port: f.Port, User: f.User, Auth: auth,
			ExpectServerID: expect,
			OnStep:         numbered([]string{"connect", "check", "stop", "edit", "start", "verify"}, onEvent)},
		Account: r.Account, NewPassword: r.NewPassword, ClearTwoFactor: r.ClearTwoFactor,
	})
	out := flow.RescueResult{Account: rescueAccount(res.Account), Version: res.Version, AdminsOnly: res.AdminsOnly,
		PasswordSet: res.PasswordSet, TwoFactorCleared: res.TwoFactorCleared}
	if err != nil {
		return out, rescueError(p, err)
	}
	return out, nil
}

func rescueAccount(a provision.RescueAccountInfo) flow.RescueAccount {
	return flow.RescueAccount{Name: a.Name, Role: a.Role, Standing: a.Standing, TwoFactor: a.TwoFactor}
}

// rescueError is err as the flow places it: sshError's codes, and the
// rescue's own refusals coded.
func rescueError(p dialPlan, err error) error {
	var refused *provision.PasswordRefusedError
	switch {
	case errors.As(err, &refused):
		return &flow.CodedError{Code: refused.Code, Message: refused.Error()}
	case errors.Is(err, provision.ErrWrongServer):
		return &flow.CodedError{Code: "server-changed", Message: err.Error() +
			". Nothing was changed. If the box was reinstalled on purpose, run Check on its row first."}
	case errors.Is(err, provision.ErrAdminsOnly):
		return &flow.CodedError{Code: "admins-only", Message: err.Error()}
	case errors.Is(err, provision.ErrNoAccount):
		return &flow.CodedError{Code: "no-account", Message: err.Error()}
	case errors.Is(err, provision.ErrUnitNotBack):
		return &flow.CodedError{Code: "unit-not-back", Message: err.Error()}
	case errors.Is(err, provision.ErrVersionChanged):
		return &flow.CodedError{Code: "version-changed", Message: err.Error()}
	case errors.Is(err, provision.ErrUpdating):
		return &flow.CodedError{Code: "server-updating", Message: err.Error()}
	}
	return p.sshError(err)
}

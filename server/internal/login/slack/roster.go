package slack

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"

	"hyperdrop/server/internal/login"
)

// user is the part of a Web API user object (users.info, users.list) the membership rule reads.
// A field of the wrong type fails the decode, so the answer reads as unknown.
type user struct {
	ID                string `json:"id"`
	TeamID            string `json:"team_id"`
	Name              string `json:"name"`
	RealName          string `json:"real_name"`
	Deleted           bool   `json:"deleted"`
	IsBot             bool   `json:"is_bot"`
	IsRestricted      bool   `json:"is_restricted"`
	IsUltraRestricted bool   `json:"is_ultra_restricted"`
	IsInvitedUser     bool   `json:"is_invited_user"`
	Profile           struct {
		DisplayName string `json:"display_name"`
		RealName    string `json:"real_name"`
		Email       string `json:"email"`
	} `json:"profile"`
	EnterpriseUser *struct {
		EnterpriseID string   `json:"enterprise_id"`
		Teams        []string `json:"teams"`
	} `json:"enterprise_user"`
}

// slackbotID is Slack's own bot, which users.list lists in every workspace with is_bot false and
// the workspace's team_id.
const slackbotID = "USLACKBOT"

// status applies the membership rule to u: a member is not deleted, not a bot (Slackbot
// included), not a guest of either kind, not an invite still unaccepted, and in a tenant. On a
// plain workspace the tenant is u's team_id; on an Enterprise organisation it is one of the
// workspaces enterprise_user.teams names. is_stranger is never read: false does not prove a
// member.
func (s *Slack) status(u user) login.Status {
	switch {
	case u.Deleted:
		return login.StatusDeactivated
	case u.IsBot, u.ID == slackbotID, u.IsInvitedUser:
		return login.StatusNotInTenant
	case u.IsRestricted, u.IsUltraRestricted:
		return login.StatusGuest
	}
	if s.cfg.EnterpriseID == "" {
		if slices.Contains(s.cfg.Tenants, u.TeamID) {
			return login.StatusMember
		}
		return login.StatusNotInTenant
	}
	eu := u.EnterpriseUser
	if eu == nil || (eu.EnterpriseID != "" && eu.EnterpriseID != s.cfg.EnterpriseID) {
		return login.StatusNotInTenant
	}
	for _, t := range eu.Teams {
		if slices.Contains(s.cfg.Tenants, t) {
			return login.StatusMember
		}
	}
	return login.StatusNotInTenant
}

// Home asks auth.test where the bot token is installed: nil for an install across the
// provider's Enterprise organisation or in one of its tenants, login.ErrForeignCredentials for
// one anywhere else. A token of another workspace can still see some of this workspace's people
// through a shared channel, so finding a person proves nothing about the token's home.
func (s *Slack) Home(ctx context.Context) error {
	var auth struct {
		TeamID              string `json:"team_id"`
		EnterpriseID        string `json:"enterprise_id"`
		IsEnterpriseInstall bool   `json:"is_enterprise_install"`
	}
	if err := s.api.call(ctx, "auth.test", nil, &auth); err != nil {
		return err
	}
	if auth.IsEnterpriseInstall {
		if auth.EnterpriseID != "" && auth.EnterpriseID == s.cfg.EnterpriseID {
			return nil
		}
		return login.ErrForeignCredentials
	}
	if auth.TeamID != "" && slices.Contains(s.cfg.Tenants, auth.TeamID) {
		return nil
	}
	return login.ErrForeignCredentials
}

// Check asks users.info about idn's user and applies the membership rule (Person).
func (s *Slack) Check(ctx context.Context, idn login.Identity) (login.Status, error) {
	_, status, err := s.Person(ctx, idn.Subject)
	return status, err
}

// Person asks users.info about the user subject and answers who the directory says they are, with
// the membership rule's answer about them. A user Slack does not find (user_not_found) is
// deactivated, with login.ErrNotFound; any other failure, an answer about another user, and on a
// plain workspace a user without a team_id, is StatusUnknown with the error.
func (s *Slack) Person(ctx context.Context, subject string) (login.Member, login.Status, error) {
	var out struct {
		User user `json:"user"`
	}
	err := s.api.call(ctx, "users.info", url.Values{"user": {subject}}, &out)
	if apiErr := (*APIError)(nil); errors.As(err, &apiErr) && apiErr.Code == "user_not_found" {
		return login.Member{}, login.StatusDeactivated, login.ErrNotFound
	}
	if err != nil {
		return login.Member{}, login.StatusUnknown, err
	}
	if out.User.ID == "" || out.User.ID != subject {
		return login.Member{}, login.StatusUnknown, errors.New("slack: users.info answered about another user")
	}
	status, err := s.classify(out.User)
	if err != nil {
		return login.Member{}, status, fmt.Errorf("slack: users.info: %w", err)
	}
	return member(out.User, ""), status, nil
}

// errNoTeam is a user object of a plain workspace without a team_id, which the membership rule
// cannot place in a tenant.
var errNoTeam = errors.New("the answer names a user without a team_id")

// classify is the membership rule as Person and Sweep apply it to a user object Slack answered:
// on a plain workspace a user without a team_id is StatusUnknown with errNoTeam; anyone else is
// what status says.
func (s *Slack) classify(u user) (login.Status, error) {
	if s.cfg.EnterpriseID == "" && u.TeamID == "" {
		return login.StatusUnknown, errNoTeam
	}
	return s.status(u), nil
}

// member is u as a directory entry of tenant ("" for u's own team).
func member(u user, tenant string) login.Member {
	m := login.Member{Subject: u.ID, DisplayName: u.Profile.DisplayName, RealName: u.Profile.RealName,
		Email: u.Profile.Email, Tenant: tenant}
	if m.DisplayName == "" {
		m.DisplayName = u.Name
	}
	if m.RealName == "" {
		m.RealName = u.RealName
	}
	if m.Tenant == "" {
		m.Tenant = u.TeamID
	}
	return m
}

// List reads one page of users.list (the workspace tenant's, on an Enterprise organisation) and
// answers the members on it, with the cursor of the next page.
func (s *Slack) List(ctx context.Context, tenant, cursor string) ([]login.Member, string, error) {
	params := url.Values{"limit": {"200"}}
	if cursor != "" {
		params.Set("cursor", cursor)
	}
	if s.cfg.EnterpriseID != "" {
		params.Set("team_id", tenant)
	}
	var page struct {
		Members []user `json:"members"`
		Meta    struct {
			NextCursor string `json:"next_cursor"`
		} `json:"response_metadata"`
	}
	if err := s.api.call(ctx, "users.list", params, &page); err != nil {
		return nil, "", err
	}
	var out []login.Member
	for _, u := range page.Members {
		if u.ID == "" || s.status(u) != login.StatusMember {
			continue
		}
		out = append(out, member(u, tenant))
	}
	return out, page.Meta.NextCursor, nil
}

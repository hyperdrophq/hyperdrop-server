package slack

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"

	"hyperdrop/server/internal/login"
)

// groupScope is the bot scope the user group methods need.
const groupScope = "usergroups:read"

// groupRefusals maps the Web API errors of the user group methods to what they mean.
var groupRefusals = map[string]error{
	"plan_upgrade_required": login.ErrGroupsPlan,
	"paid_teams_only":       login.ErrGroupsPlan,
	"missing_scope":         login.ErrGroupsScope,
	"no_such_subteam":       login.ErrGroupGone,
}

// groupCall makes a user group method's call, paced when ctx is login.Paced and once otherwise,
// and reads what its answer means: a refusal groupRefusals names is that error, wrapped with
// Slack's code; an answer whose x-oauth-scopes header does not grant groupScope is
// login.ErrGroupsScope.
func (s *Slack) groupCall(ctx context.Context, method string, params url.Values, out any) error {
	var granted scopes
	var err error
	if login.IsPaced(ctx) {
		granted, err = s.paced(ctx, method, params, out)
	} else {
		granted, err = s.api.callScoped(ctx, method, params, out)
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		if meant, ok := groupRefusals[apiErr.Code]; ok {
			return fmt.Errorf("%w: %w", apiErr, meant)
		}
	}
	if granted.lacks(groupScope) {
		return fmt.Errorf("slack: %s: the token is not granted %s: %w", method, groupScope, login.ErrGroupsScope)
	}
	return err
}

// userCount is a user_count, which Slack answers as a number or as a string of digits.
type userCount int

func (c *userCount) UnmarshalJSON(b []byte) error {
	if bytes.Equal(b, []byte("null")) {
		return nil
	}
	if s, err := strconv.Unquote(string(b)); err == nil {
		b = []byte(s)
	}
	n, err := strconv.Atoi(string(b))
	if err != nil {
		return fmt.Errorf("slack: user_count %s is not a number", b)
	}
	*c = userCount(n)
	return nil
}

// UserGroups asks usergroups.list, without disabled groups, of each tenant in turn (with team_id
// on an Enterprise organisation) and answers each group once, under the first tenant that lists
// it, sorted by handle. The first tenant that cannot be read fails the whole answer; no tenant at
// all is login.ErrNoTenants.
func (s *Slack) UserGroups(ctx context.Context, tenants []string) ([]login.UserGroup, error) {
	if len(tenants) == 0 {
		return nil, login.ErrNoTenants
	}
	var out []login.UserGroup
	seen := map[string]bool{}
	for _, tenant := range tenants {
		params := url.Values{"include_disabled": {"false"}, "include_count": {"true"}, "include_users": {"false"}}
		if s.cfg.EnterpriseID != "" {
			params.Set("team_id", tenant)
		}
		var answer struct {
			Groups []struct {
				ID        string    `json:"id"`
				Handle    string    `json:"handle"`
				Name      string    `json:"name"`
				UserCount userCount `json:"user_count"`
			} `json:"usergroups"`
		}
		if err := s.groupCall(ctx, "usergroups.list", params, &answer); err != nil {
			return nil, err
		}
		for _, g := range answer.Groups {
			if g.ID == "" || g.Handle == "" {
				return nil, errors.New("slack: usergroups.list names a group without its id or handle")
			}
			if seen[g.ID] {
				continue
			}
			seen[g.ID] = true
			out = append(out, login.UserGroup{ID: g.ID, Tenant: tenant, Handle: g.Handle, Name: g.Name, Members: int(g.UserCount)})
		}
	}
	slices.SortFunc(out, func(a, b login.UserGroup) int {
		return cmp.Or(cmp.Compare(a.Handle, b.Handle), cmp.Compare(a.ID, b.ID))
	})
	return out, nil
}

// UserGroupMembers asks usergroups.users.list about the group id (with team_id tenant on an
// Enterprise organisation) and answers its people's user IDs.
func (s *Slack) UserGroupMembers(ctx context.Context, tenant, id string) ([]string, error) {
	params := url.Values{"usergroup": {id}, "include_disabled": {"false"}}
	if s.cfg.EnterpriseID != "" {
		params.Set("team_id", tenant)
	}
	var answer struct {
		Users []string `json:"users"`
	}
	if err := s.groupCall(ctx, "usergroups.users.list", params, &answer); err != nil {
		return nil, err
	}
	for _, u := range answer.Users {
		if u == "" {
			return nil, errors.New("slack: usergroups.users.list names an empty user")
		}
	}
	return answer.Users, nil
}

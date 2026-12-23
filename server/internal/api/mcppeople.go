package api

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"hyperdrop/server/internal/metadb"
)

// Keep names distinct from stable identifiers. A name must resolve uniquely
// through the signed-in account's picker before any change is made.
type mcpPerson struct {
	Kind string `json:"kind"`
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

type mcpWith struct {
	mcpPerson
	Level    string `json:"level,omitempty"`
	CanShare bool   `json:"can_share,omitempty"`
}

type mcpRights struct {
	Add   *bool `json:"add,omitempty"`
	Edit  *bool `json:"edit,omitempty"`
	Share *bool `json:"share,omitempty"`
}

type mcpGrant struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	mcpRights
}

func personSchema(with bool) map[string]any {
	p := map[string]any{"kind": str("user or group"), "id": str("Exact username or group id from find_people"), "name": str("Exact visible name instead of id. Ambiguous names are refused.")}
	if with {
		p["level"] = str("view (default), add or edit")
		p["can_share"] = flag("Can share with others")
	}
	return obj(p, "kind")
}

func peopleSchema(with bool) map[string]any {
	return map[string]any{"type": "array", "items": personSchema(with), "minItems": 1, "maxItems": peopleAddMax}
}

func rightsSchema() map[string]any {
	return obj(map[string]any{"add": flag("Add files"), "edit": flag("Edit and delete files. Includes Add."), "share": flag("Share with others")})
}

type mcpPick struct {
	Kind        string `json:"kind"`
	ID          string `json:"id"`
	DisplayName string `json:"display_name"`
	MemberCount *int   `json:"member_count,omitempty"`
}
type mcpDirectory struct {
	People     []mcpPick `json:"people"`
	Groups     []mcpPick `json:"groups"`
	MorePeople bool      `json:"more_people,omitempty"`
	MoreGroups bool      `json:"more_groups,omitempty"`
}

func (c *mcpCall) directory(query string) (mcpDirectory, error) {
	var pick struct {
		People []personOut `json:"people"`
		Groups []groupOut  `json:"groups"`
	}
	var out mcpDirectory
	if err := c.call("GET /api/people", "/api/people", url.Values{"q": {query}}, nil, &pick); err != nil {
		return out, err
	}
	out.People = make([]mcpPick, 0, len(pick.People))
	out.Groups = make([]mcpPick, 0, len(pick.Groups))
	for _, p := range pick.People {
		out.People = append(out.People, mcpPick{Kind: "user", ID: p.Username, DisplayName: p.DisplayName})
	}
	for _, g := range pick.Groups {
		out.Groups = append(out.Groups, mcpPick{Kind: "group", ID: g.ID, DisplayName: g.Name, MemberCount: &g.MemberCount})
	}
	out.MorePeople = len(pick.People) >= 50
	out.MoreGroups = len(pick.Groups) >= 50
	return out, nil
}

func (c *mcpCall) resolvePerson(p mcpPerson) (string, error) {
	p.Name = strings.TrimSpace(p.Name)
	if !validKind(p.Kind) || (p.Name == "") == (p.ID == "") {
		return "", errors.New("give kind user or group and exactly one of name and id")
	}
	if p.ID != "" {
		if !validGrantee(p.Kind, p.ID) {
			return "", errors.New("invalid recipient id")
		}
		return p.ID, nil
	}
	dir, err := c.directory(p.Name)
	if err != nil {
		return "", err
	}
	rows := dir.People
	if p.Kind == "group" {
		rows = dir.Groups
	}
	if len(rows) != 1 || !(strings.EqualFold(rows[0].DisplayName, p.Name) || p.Kind == "user" && strings.EqualFold(rows[0].ID, p.Name)) {
		return "", fmt.Errorf("%q does not identify exactly one visible %s. Use find_people and pass an exact id", p.Name, p.Kind)
	}
	return rows[0].ID, nil
}

// Resolve the whole list before creating a share or applying grants.
func (c *mcpCall) grants(with []mcpWith) ([]mcpGrant, error) {
	if len(with) > peopleAddMax {
		return nil, errors.New("too many recipients")
	}
	seen := map[string]bool{}
	grants := make([]mcpGrant, 0, len(with))
	for _, w := range with {
		id, err := c.resolvePerson(w.mcpPerson)
		if err != nil {
			return nil, err
		}
		if w.Kind == "user" && id == c.caller.user.Username {
			return nil, errors.New("cannot share with yourself")
		}
		key := w.Kind + " " + id
		if seen[key] {
			return nil, errors.New("duplicate recipient")
		}
		seen[key] = true
		switch w.Level {
		case "", "view", "add", "edit":
		default:
			return nil, errors.New("level must be view, add or edit")
		}
		edit := w.Level == "edit"
		add := edit || w.Level == "add"
		grants = append(grants, mcpGrant{Kind: w.Kind, Name: id, mcpRights: mcpRights{Add: &add, Edit: &edit, Share: &w.CanShare}})
	}
	return grants, nil
}

func grantOperand(kind, name string) string {
	if kind == "group" {
		return "group:" + name
	}
	return name
}

func (c *mcpCall) grantPeople(id string, grants []mcpGrant, notify *bool) (map[string]any, error) {
	body := map[string]any{"people": grants}
	if notify != nil {
		body["notify"] = *notify
	}
	var reply struct {
		Results []addResult `json:"results"`
	}
	if err := c.call("POST /api/shares/{id}/people", sharePath(id, "people"), nil, body, &reply); err != nil {
		return nil, err
	}
	rows := []map[string]any{}
	missed := []string{}
	for _, r := range reply.Results {
		rows = append(rows, map[string]any{"kind": r.Kind, "id": r.Name, "status": r.Status})
		if r.Status != metadb.GrantAdded && r.Status != metadb.GrantUpdated {
			missed = append(missed, grantOperand(r.Kind, r.Name))
		}
	}
	return map[string]any{"id": id, "results": rows, "not_added": missed}, nil
}

// The share exists even if the follow-up grant fails. Return its links
// and the failure so a client does not accidentally create it twice.
func (c *mcpCall) shareCreated(s apiShare, grants []mcpGrant, notify *bool) map[string]any {
	row := c.shareRow(s, false, 0, "")
	if len(grants) > 0 {
		outcome, err := c.grantPeople(s.ID, grants, notify)
		if err != nil {
			missed := make([]string, 0, len(grants))
			for _, g := range grants {
				missed = append(missed, grantOperand(g.Kind, g.Name))
			}
			outcome = map[string]any{"error": err.Error(), "results": []any{}, "not_added": missed}
		}
		row["people"] = outcome
	}
	return row
}

func mcpGrantRow(p personRow) map[string]any {
	row := map[string]any{"kind": p.Kind, "id": p.Name, "display_name": p.DisplayName}
	if p.MemberCount != nil {
		row["member_count"] = *p.MemberCount
	}
	if p.Add != nil {
		row["rights"] = mcpRights{Add: p.Add, Edit: p.Edit, Share: p.Share}
	}
	if p.GrantedBy != "" {
		row["granted_by"] = p.GrantedBy
	}
	if p.GrantedAt != nil {
		row["granted_at"] = p.GrantedAt
	}
	if p.CanChange != nil {
		row["can_change"] = *p.CanChange
	}
	if len(p.AlsoThrough) > 0 {
		row["also_through"] = p.AlsoThrough
	}
	return row
}

func (c *mcpCall) sharePeople(id string) (map[string]any, error) {
	var list struct {
		Owner  ownerOut    `json:"owner"`
		People []personRow `json:"people"`
		Others int         `json:"others"`
	}
	if err := c.call("GET /api/shares/{id}/people", sharePath(id, "people"), nil, nil, &list); err != nil {
		return nil, err
	}
	rows := make([]map[string]any, 0, len(list.People))
	for _, p := range list.People {
		rows = append(rows, mcpGrantRow(p))
	}
	return map[string]any{"id": id, "owner": list.Owner.Username, "owner_name": list.Owner.DisplayName, "shared_with": rows, "others": list.Others}, nil
}

func findPeopleTool() mcpTool {
	return mcpTool{name: "find_people", title: "Find people and groups", readOnly: true,
		description: "Find visible accounts and groups by name prefix. Use the exact kind and id to share.",
		schema:      obj(map[string]any{"query": str("Prefix of a username, display name or group name")}),
		run: func(c *mcpCall, args []byte) (any, error) {
			var in struct {
				Query string `json:"query"`
			}
			if err := toolArgs(args, &in); err != nil {
				return nil, err
			}
			return c.directory(in.Query)
		}}
}
func showPeopleTool() mcpTool {
	return mcpTool{name: "show_share_people", title: "Show share access", readOnly: true,
		description: "Show the owner, visible recipients and any rights the account can see.",
		schema:      obj(map[string]any{"id": str("The share id")}, "id"),
		run: func(c *mcpCall, args []byte) (any, error) {
			var in struct {
				ID string `json:"id"`
			}
			if err := toolArgs(args, &in); err != nil {
				return nil, err
			}
			return c.sharePeople(in.ID)
		}}
}

func grantTool() mcpTool {
	return mcpTool{name: "share_with_people", title: "Share with people or groups", destructive: true,
		description: "Grant or replace named recipients' rights. Defaults to view only and notifies newly reached people. Check results for each recipient.",
		schema:      obj(map[string]any{"id": str("The share id"), "people": peopleSchema(false), "notify": flag("Notify new recipients, default true"), "rights": rightsSchema()}, "id", "people"),
		run: func(c *mcpCall, args []byte) (any, error) {
			var in struct {
				ID     string      `json:"id"`
				People []mcpPerson `json:"people"`
				Rights mcpRights   `json:"rights"`
				Notify *bool       `json:"notify"`
			}
			if err := toolArgs(args, &in); err != nil {
				return nil, err
			}
			if len(in.People) == 0 || len(in.People) > peopleAddMax {
				return nil, errors.New("give 1 to 50 recipients")
			}
			with := make([]mcpWith, len(in.People))
			for i, p := range in.People {
				with[i].mcpPerson = p
			}
			grants, err := c.grants(with)
			if err != nil {
				return nil, err
			}
			for i := range grants {
				grants[i].mcpRights = in.Rights
			}
			return c.grantPeople(in.ID, grants, in.Notify)
		}}
}

func changePersonTool() mcpTool {
	return mcpTool{name: "change_share_person", title: "Change a recipient's access", destructive: true,
		description: "Change only the named rights for one recipient. Other rights stay unchanged.",
		schema:      obj(map[string]any{"id": str("Share id"), "person": personSchema(false), "rights": rightsSchema()}, "id", "person", "rights"),
		run: func(c *mcpCall, args []byte) (any, error) {
			var in struct {
				ID     string    `json:"id"`
				Person mcpPerson `json:"person"`
				Rights mcpRights `json:"rights"`
			}
			if err := toolArgs(args, &in); err != nil {
				return nil, err
			}
			if in.Rights == (mcpRights{}) {
				return nil, errors.New("give at least one right to change")
			}
			if in.Rights.Edit != nil && *in.Rights.Edit && in.Rights.Add == nil {
				in.Rights.Add = in.Rights.Edit
			}
			id, err := c.resolvePerson(in.Person)
			if err != nil {
				return nil, err
			}
			var row personRow
			if err = c.call("PATCH /api/shares/{id}/people/{kind}/{name}", sharePath(in.ID, "people", in.Person.Kind, url.PathEscape(id)), nil, in.Rights, &row); err != nil {
				return nil, err
			}
			return map[string]any{"id": in.ID, "person": mcpGrantRow(row)}, nil
		}}
}

func removePeopleTool() mcpTool {
	return mcpTool{name: "unshare_with_people", title: "Remove recipients", destructive: true,
		description: "Revoke the named direct grants. Group or public access can remain. Check removed and failed.",
		schema:      obj(map[string]any{"id": str("Share id"), "people": peopleSchema(false)}, "id", "people"),
		run: func(c *mcpCall, args []byte) (any, error) {
			var in struct {
				ID     string      `json:"id"`
				People []mcpPerson `json:"people"`
			}
			if err := toolArgs(args, &in); err != nil {
				return nil, err
			}
			if len(in.People) == 0 || len(in.People) > peopleAddMax {
				return nil, errors.New("give 1 to 50 recipients")
			}
			removed, failed := []mcpPerson{}, []map[string]any{}
			for _, p := range in.People {
				id, err := c.resolvePerson(p)
				if err == nil {
					err = c.call("DELETE /api/shares/{id}/people/{kind}/{name}", sharePath(in.ID, "people", p.Kind, url.PathEscape(id)), nil, nil, nil)
				}
				if err != nil {
					failed = append(failed, map[string]any{"kind": p.Kind, "id": p.ID, "name": p.Name, "error": err.Error()})
					continue
				}
				removed = append(removed, mcpPerson{Kind: p.Kind, ID: id})
			}
			out := map[string]any{"id": in.ID, "removed": removed, "failed": failed}
			if list, err := c.sharePeople(in.ID); err == nil {
				out["list"] = list
			} else {
				out["refresh_failed"] = err.Error()
			}
			return out, nil
		}}
}

func changeOwnerTool() mcpTool {
	return mcpTool{name: "change_share_owner", title: "Transfer a share", destructive: true,
		description: "Transfer a share you own to another account. You may lose access. Confirm the exact username first.",
		schema:      obj(map[string]any{"id": str("Share id"), "username": str("New owner's exact username")}, "id", "username"),
		run: func(c *mcpCall, args []byte) (any, error) {
			var in struct {
				ID       string `json:"id"`
				Username string `json:"username"`
			}
			if err := toolArgs(args, &in); err != nil {
				return nil, err
			}
			// The underlying route also serves administrators. Require ownership
			// here as well as its refusal of agent-initiated admin transfers.
			s, err := c.getShare(in.ID)
			if err != nil {
				return nil, err
			}
			if s.Rights != nil {
				return nil, errors.New("only the owner can transfer a share")
			}
			var out struct {
				Owner string `json:"owner"`
			}
			err = c.call("POST /api/shares/{id}/owner", sharePath(in.ID, "owner"), nil, map[string]string{"username": in.Username}, &out)
			return out, err
		}}
}

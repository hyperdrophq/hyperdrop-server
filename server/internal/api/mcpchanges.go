package api

import (
	"errors"
	"slices"
	"strings"

	"hyperdrop/core/mcpshare"
)

// mcpChanges contains only fields permitted for both individual and batch edits.
type mcpChanges struct {
	Expires        string `json:"expires"`
	RemoveExpires  bool   `json:"remove_expires"`
	RemovePassword bool   `json:"remove_password"`
	Pin            bool   `json:"pin"`
	Unpin          bool   `json:"unpin"`
	LinksEnabled   *bool  `json:"links_enabled"`
}

func (in mcpChanges) patch(patch map[string]any) error {
	switch {
	case in.RemoveExpires && in.Expires != "", in.Pin && in.Unpin:
		return errors.New("those two changes contradict each other")
	case in.RemoveExpires || strings.EqualFold(strings.TrimSpace(in.Expires), "never"):
		patch["expiresInSeconds"] = 0
	case in.Expires != "":
		secs, err := spanSeconds(in.Expires)
		if err != nil {
			return err
		}
		patch["expiresInSeconds"] = secs
	}
	if in.RemovePassword {
		patch["password"] = ""
	}
	if in.Pin || in.Unpin {
		patch["pinned"] = in.Pin
	}
	if in.LinksEnabled != nil {
		patch["linksOff"] = !*in.LinksEnabled
	}

	return nil
}

func batchTool(remove bool) mcpTool {
	ids := strs("The exact share ids")
	if remove {
		return mcpTool{name: "delete_shares", title: "Delete several shares", destructive: true,
			description: "Permanently delete the specified shares and their files. Ask first. Report each failure.",
			schema:      obj(map[string]any{"ids": ids}, "ids"),
			run: func(c *mcpCall, args []byte) (any, error) {
				var in struct {
					IDs []string `json:"ids"`
				}
				if err := toolArgs(args, &in); err != nil {
					return nil, err
				}
				var result struct {
					Deleted []string    `json:"deleted"`
					Failed  []batchFail `json:"failed"`
				}
				err := c.call("POST /api/shares/delete", "/api/shares/delete", nil, in, &result)
				return result, err
			}}
	}
	return mcpTool{name: "edit_shares", title: "Edit several shares", destructive: true,
		description: "Change expiry, pinning or link access, or remove passwords on the specified shares. Report each failure.",
		schema:      obj(map[string]any{"ids": ids, "expires": str(descExpires), "remove_expires": flag("Remove expiry"), "pin": flag("Pin"), "unpin": flag("Unpin"), "links_enabled": flag("Turn public links on or off"), "remove_password": flag("Remove passwords")}, "ids"),
		run: func(c *mcpCall, args []byte) (any, error) {
			var in struct {
				IDs []string `json:"ids"`
				mcpChanges
			}
			if err := toolArgs(args, &in); err != nil {
				return nil, err
			}
			body := map[string]any{"ids": in.IDs}
			if err := in.patch(body); err != nil {
				return nil, err
			}
			var result struct {
				Updated []apiShare  `json:"updated"`
				Failed  []batchFail `json:"failed"`
			}
			if err := c.call("POST /api/shares/edit", "/api/shares/edit", nil, body, &result); err != nil {
				return nil, err
			}
			rows := make([]map[string]any, 0, len(result.Updated))
			for _, s := range result.Updated {
				rows = append(rows, c.shareRow(s, false, 0, ""))
			}
			return map[string]any{"updated": rows, "failed": result.Failed}, nil
		}}
}

func editPageTool() mcpTool {
	return mcpTool{name: "edit_page", title: "Edit an HTML page", destructive: true,
		description: "Provide the complete revised HTML (up to 4 MiB). Read the page with read_file first and send its sha256 as base_sha256: a page changed since is refused, so nobody's change is lost. Only the current HTML entry or sole HTML file changes. Other assets and links are preserved. Use edit_text for plain notes. " + mcpshare.Video + mcpshare.Preview,
		schema:      obj(map[string]any{"id": str("The page share id"), "html": str("Complete HTML document"), "base_sha256": str(mcpshare.BaseSHA256), "overwrite": flag(mcpshare.Overwrite)}, "id", "html"),
		run: func(c *mcpCall, args []byte) (any, error) {
			var in struct {
				ID        string  `json:"id"`
				HTML      string  `json:"html"`
				Base      *string `json:"base_sha256"`
				Overwrite bool    `json:"overwrite"`
			}
			if err := toolArgs(args, &in); err != nil {
				return nil, err
			}
			if strings.TrimSpace(in.HTML) == "" || len(in.HTML) > pageMaxBytes {
				return nil, errors.New("provide non-empty HTML up to 4 MiB")
			}
			base, err := mcpshare.ReplacedVersion(in.Base, in.Overwrite)
			if err != nil {
				return nil, err
			}
			s, err := c.getShare(in.ID)
			if err != nil {
				return nil, err
			}
			if !s.Inbox && !s.Text && !s.Media && !s.Listing && !s.Copying && !s.Truncated {
				for _, f := range s.Files {
					path := strings.ToLower(f.Path)
					if (f.Path == s.Entry || s.Entry == "" && len(s.Files) == 1) && !f.Linked && !f.Pending && (strings.HasSuffix(path, ".html") || strings.HasSuffix(path, ".htm")) {
						return c.replaceContent(s.ID, f.Path, []byte(in.HTML), base)
					}
				}
			}
			return nil, errors.New("expected a stored HTML entry page or a single HTML file")
		}}
}

func folderTool(remove bool) mcpTool {
	name, title, desc := "make_folder", "Make a folder", "Create an empty folder inside an existing share."
	if remove {
		name, title, desc = "remove_folder", "Remove a folder", "Remove an empty folder inside a share. A nonempty folder is refused."
	}
	return mcpTool{name: name, title: title, description: desc, destructive: remove,
		schema: obj(map[string]any{"id": str("The share id"), "path": str("Folder path inside the share")}, "id", "path"),
		run: func(c *mcpCall, args []byte) (any, error) {
			var in struct {
				ID   string `json:"id"`
				Path string `json:"path"`
			}
			if err := toolArgs(args, &in); err != nil {
				return nil, err
			}
			var s apiShare
			var err error
			if remove {
				err = c.call("DELETE /api/shares/{id}/folders/{path...}", sharePath(in.ID, "folders", escapeRel(in.Path)), nil, nil, &s)
			} else {
				err = c.call("POST /api/shares/{id}/folders", sharePath(in.ID, "folders"), nil, map[string]string{"path": in.Path}, &s)
			}
			if err != nil {
				return nil, err
			}
			return c.shareRow(s, true, 0, ""), nil
		}}
}

func (c *mcpCall) patchSources(id string, body map[string]any) (any, error) {
	var s apiShare
	if err := c.call("PATCH /api/shares/{id}", sharePath(id), nil, body, &s); err != nil {
		return nil, err
	}
	return c.shareRow(s, true, 0, ""), nil
}

func addSourcesTool() mcpTool {
	return mcpTool{name: "add_server_folders", title: "Add server folders",
		description: "Add server sources to an existing share. Live sources follow changes, fixed sources keep their current selection.",
		schema:      obj(map[string]any{"id": str("Share id"), "server_paths": strs("Live source paths"), "fixed_paths": strs("Fixed source paths")}, "id"),
		run: func(c *mcpCall, args []byte) (any, error) {
			var in struct {
				ID          string   `json:"id"`
				ServerPaths []string `json:"server_paths"`
				FixedPaths  []string `json:"fixed_paths"`
			}
			if err := toolArgs(args, &in); err != nil {
				return nil, err
			}
			if len(in.ServerPaths)+len(in.FixedPaths) == 0 {
				return nil, errors.New("give at least one server folder")
			}
			s, err := c.getShare(in.ID)
			if err != nil {
				return nil, err
			}
			sources := s.Sources
			seen := make(map[string]bool, len(sources))
			for _, p := range sources {
				seen[p] = true
			}
			fixed := map[string]any{}
			for _, p := range in.FixedPaths {
				fixed[p] = map[string]bool{"fixed": true}
			}
			for _, p := range append(in.ServerPaths, in.FixedPaths...) {
				if !seen[p] {
					seen[p] = true
					sources = append(sources, p)
				}
			}
			return c.patchSources(in.ID, map[string]any{"sources": sources, "linked": fixed})
		}}
}

func editSourceTool() mcpTool {
	return mcpTool{name: "edit_server_folder", title: "Edit a linked folder", destructive: true,
		description: "Change what a server source shows. Removing a source permanently ends its file links. Ask before removing.",
		schema:      obj(map[string]any{"id": str("Share id"), "server_path": str("One of this share's server sources"), "fixed": flag("Fix the selection now"), "live": flag("Follow changes"), "hide": strs("Source-relative paths to hide"), "show": strs("Source-relative paths to restore"), "remove": flag("Detach this source, used alone")}, "id", "server_path"),
		run: func(c *mcpCall, args []byte) (any, error) {
			var in struct {
				ID         string   `json:"id"`
				ServerPath string   `json:"server_path"`
				Fixed      bool     `json:"fixed"`
				Live       bool     `json:"live"`
				Hide       []string `json:"hide"`
				Show       []string `json:"show"`
				Remove     bool     `json:"remove"`
			}
			if err := toolArgs(args, &in); err != nil {
				return nil, err
			}
			edit := in.Fixed || in.Live || len(in.Hide)+len(in.Show) > 0
			if in.Remove == edit || in.Fixed && in.Live {
				return nil, errors.New("give a filter change, fixed or live, or remove alone")
			}
			s, err := c.getShare(in.ID)
			if err != nil {
				return nil, err
			}
			idx := slices.Index(s.Sources, in.ServerPath)
			if idx < 0 {
				return nil, errors.New("not one of this share's server folders")
			}
			if in.Remove {
				if len(s.Sources) == 1 && len(s.Folders) == 0 && !slices.ContainsFunc(s.Files, func(f apiFile) bool { return !f.Pending && !f.Linked }) {
					return nil, errors.New("removing the last source would empty the share")
				}
				return c.patchSources(in.ID, map[string]any{"sources": slices.Delete(s.Sources, idx, idx+1)})
			}
			change := linkedSourceEdit{Hide: in.Hide, Show: in.Show}
			if in.Fixed || in.Live {
				change.Fixed = &in.Fixed
			}
			return c.patchSources(in.ID, map[string]any{"linked": map[string]linkedSourceEdit{in.ServerPath: change}})
		}}
}

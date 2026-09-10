package linked

import "strings"

func listed(roots []Root, name string) bool {
	for _, r := range roots {
		if r.Name == name {
			return true
		}
	}
	return false
}

func rootOf(rel string) string {
	name, _, _ := strings.Cut(rel, "/")
	return name
}

func under(rel, allow string) bool {
	return rel == allow || strings.HasPrefix(rel, allow+"/")
}

// Allowed answers whether an account may share from rel: admins may use any
// listed root; a user may use rel when it equals or lies below one of their
// allow entries whose root is listed.
func Allowed(isAdmin bool, allow []string, roots []Root, rel string) bool {
	if !ValidRel(rel) || !listed(roots, rootOf(rel)) {
		return false
	}
	if isAdmin {
		return true
	}
	for _, a := range allow {
		if ValidRel(a) && listed(roots, rootOf(a)) && under(rel, a) {
			return true
		}
	}
	return false
}

// VisibleRoots answers the roots an account may browse: every root for an
// admin, else the allow entries that resolve to a listed root.
func VisibleRoots(isAdmin bool, allow []string, roots []Root) []string {
	var out []string
	if isAdmin {
		for _, r := range roots {
			out = append(out, r.Name)
		}
		return out
	}
	for _, a := range allow {
		if ValidRel(a) && listed(roots, rootOf(a)) {
			out = append(out, a)
		}
	}
	return out
}

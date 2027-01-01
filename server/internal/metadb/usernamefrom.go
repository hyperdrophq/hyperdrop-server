package metadb

import "strings"

// usernameMax is the longest username ValidUsername accepts.
const usernameMax = 32

// UsernameFrom proposes a username for a person a company login names: the
// display name folded to the username alphabet, else the email's local part
// folded the same way, else "user". The answer always passes ValidUsername;
// whether an account already holds it is the caller's question.
func UsernameFrom(displayName, email string) string {
	if name := foldUsername(displayName); len(name) >= 3 {
		return name
	}
	local := email
	if i := strings.LastIndex(email, "@"); i >= 0 {
		local = email[:i]
	}
	if name := foldUsername(local); len(name) >= 3 {
		return name
	}
	return "user"
}

// foldUsername lowercases s, turns every run of characters outside
// [a-z0-9._-] into one "-", trims "-", "." and "_" at both ends and cuts the
// result to usernameMax bytes.
func foldUsername(s string) string {
	var b strings.Builder
	inRun := false
	for _, r := range strings.ToLower(s) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
			inRun = false
			continue
		}
		if !inRun {
			b.WriteByte('-')
			inRun = true
		}
	}
	out := strings.Trim(b.String(), "-._")
	if len(out) > usernameMax {
		out = out[:usernameMax]
	}
	return out
}

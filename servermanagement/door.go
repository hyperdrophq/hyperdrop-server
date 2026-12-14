package servermanagement

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
)

// Door is what a hyperdrop-server-management:// URL asks for: a flow and the
// values it may prefill. Every value is prefill only; the flow validates
// it as if typed. A "job" door instead names the id of an agent job to
// open a window on, in Launch["id"].
type Door struct {
	Flow   string
	Launch map[string]string
}

var doorFlows = map[string]bool{"setup": true, "synology": true, "recover": true, "remove": true, "job": true}

// ErrNotADoor is ParseDoor's answer to anything but a known door.
var ErrNotADoor = errors.New("not a Server Management door")

// jobDoorID is the id shape a job door names: the same one a Manager mints
// and jobs.ReadRecord requires.
var jobDoorID = regexp.MustCompile(`^[0-9a-f]{16}$`)

// ParseDoor reads hyperdrop-server-management://<flow>?host=...&account=..., or
// hyperdrop-server-management://job/<id>; only host, account and a job's id are
// kept.
func ParseDoor(raw string) (Door, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != Scheme || !doorFlows[u.Host] {
		return Door{}, ErrNotADoor
	}
	d := Door{Flow: u.Host, Launch: map[string]string{}}
	if u.Host == "job" {
		id := strings.TrimPrefix(u.Path, "/")
		if !jobDoorID.MatchString(id) {
			return Door{}, ErrNotADoor
		}
		d.Launch["id"] = id
		return d, nil
	}
	for _, k := range []string{"host", "account"} {
		if v := strings.TrimSpace(u.Query().Get(k)); v != "" {
			d.Launch[k] = v
		}
	}
	return d, nil
}

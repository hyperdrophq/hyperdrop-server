package dsmpage

// Admin rescue, for when no app can sign in as an administrator. GET
// /api/rescue lists the volume's administrators; POST /api/rescue resets
// one of them: a new password, which signs the account out everywhere, and,
// when asked, no second factor. The reset is a job of kind "rescue" for the
// worker Save uses, under the same lock: it stops the server, runs the
// server binary's own resetadmin (and reset2fa) against the data folder and
// starts the server again. Every subcommand runs as this process's user,
// the package user, so the files SQLite keeps beside the database stay
// writable by the server.
//
// The password travels from the request to the job file and from the job
// file to resetadmin's one-shot seed, each mode 0600 in the package's var
// directory and removed once read. It is never an argument, an environment
// variable, a log line or a reason in last-change.json.

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"hyperdrop/server/internal/conffile"
	"hyperdrop/server/internal/metadb"
)

const (
	// rescueJobKind is the job file's "job" for an admin rescue.
	rescueJobKind = "rescue"
	// subcommandLimit bounds one run of a server subcommand.
	subcommandLimit = 60 * time.Second
	// outputLimit bounds what is kept of a subcommand's output.
	outputLimit = 1 << 20
	// reasonLimit bounds the subcommand's error line a reason quotes.
	reasonLimit = 300
)

const (
	lockedText      = "The HyperDrop folder is locked or missing. Unlock it in Control Panel, Shared Folder."
	adminsText      = "HyperDrop could not read its administrators."
	notAdminSuffix  = " is not an administrator."
	tooShortText    = "A password needs at least 8 characters."
	tooLongText     = "A password can be at most 72 bytes long."
	seedText        = "HyperDrop could not write the new password down for the reset. Check free space on the volume."
	resetFailedText = "HyperDrop could not reset the password"
	factorText      = "The password was reset, but the second factor was not removed"
	tooSlowText     = "it did not finish in 60 seconds."
)

// RescueRequest is the body of POST /api/rescue: an administrator, its new
// password and whether to remove its second factor too.
type RescueRequest struct {
	Account  string `json:"account"`
	Password string `json:"password"`
	Clear2FA bool   `json:"clear2fa"`
}

// rescueJob is the job file of an admin rescue.
type rescueJob struct {
	Job string `json:"job"`
	RescueRequest
}

func (p *page) seedPath() string { return p.varPath(".dsmpage-admin.seed") }

// rescueDir resolves the data folder the conf names.
func (p *page) rescueDir() (string, bool) {
	return p.dataDir(readConf(p.deps.ConfPath)["SHARED_FOLDER"])
}

// serveAdmins answers {"admins": [...]}, the volume's administrators.
func (p *page) serveAdmins(w http.ResponseWriter, r *http.Request, user string) {
	dir, ok := p.rescueDir()
	if !ok {
		writeError(w, http.StatusConflict, lockedText)
		return
	}
	admins, err := p.admins(dir)
	if err != nil {
		writeError(w, http.StatusInternalServerError, adminsText)
		return
	}
	writeJSON(w, http.StatusOK, map[string][]string{"admins": admins})
}

// serveRescue checks the request and starts the worker that applies it.
func (p *page) serveRescue(w http.ResponseWriter, r *http.Request, user string) {
	var req RescueRequest
	if decodeBody(w, r, &req) != nil {
		writeError(w, http.StatusBadRequest, badRequestText)
		return
	}
	dir, ok := p.rescueDir()
	if !ok {
		writeError(w, http.StatusConflict, lockedText)
		return
	}
	if msg, code := p.rescueRefusal(req, dir); msg != "" {
		writeError(w, code, msg)
		return
	}
	p.startJob(w, rescueJob{Job: rescueJobKind, RescueRequest: req})
}

// rescueRefusal answers why req cannot run against the data folder dir, and
// the status code for it, or "": the account must be an administrator now,
// so a rescue never creates an account or resets a user's, and the password
// must pass the rule the server holds every chosen password to.
func (p *page) rescueRefusal(req RescueRequest, dir string) (string, int) {
	admins, err := p.admins(dir)
	if err != nil {
		return adminsText, http.StatusInternalServerError
	}
	if !slices.Contains(admins, req.Account) {
		return req.Account + notAdminSuffix, http.StatusBadRequest
	}
	switch err := metadb.CheckChosenPassword(req.Password); {
	case errors.Is(err, metadb.ErrPasswordTooShort):
		return tooShortText, http.StatusBadRequest
	case err != nil:
		return tooLongText, http.StatusBadRequest
	}
	return "", 0
}

// Rescue resets an administrator and answers the outcome, which it also
// records: it checks req against the volume before anything stops, stops
// the server, runs resetadmin and, when asked, reset2fa, then starts the
// server and waits for it as Save does. The server is started again
// whatever the reset did; a reset that failed is "failed" with the
// subcommand's reason.
func (p *page) Rescue(req RescueRequest, svc Service, clk Clock) LastChange {
	failed := func(reason string) LastChange {
		return p.record(LastChange{State: "failed", Reason: reason, At: clk.Now().Unix()})
	}
	dir, ok := p.rescueDir()
	if !ok {
		return failed(lockedText)
	}
	if msg, _ := p.rescueRefusal(req, dir); msg != "" {
		return failed(msg)
	}
	p.record(LastChange{State: "applying", At: clk.Now().Unix()})

	if err := svc.Stop(); err != nil {
		svc.Start()
		return failed(notStoppedText)
	}
	resetReason := p.reset(dir, req)
	upReason, up := p.startAndWait(svc, clk)
	done := "Reset " + req.Account + "."
	switch {
	case resetReason != "":
		return failed(resetReason)
	case !up:
		return failed(done + " " + upReason)
	}
	return p.record(LastChange{State: "done", Reason: done, At: clk.Now().Unix()})
}

// reset runs resetadmin with the password in its seed file and, when asked,
// reset2fa, against the data folder dir of a stopped server. It answers ""
// or why it failed.
func (p *page) reset(dir string, req RescueRequest) string {
	seed := p.seedPath()
	// resetadmin removes the seed once it has read it; one it never read
	// goes here.
	defer os.Remove(seed)
	if err := conffile.Write(seed, req.Password); err != nil {
		return seedText
	}
	if _, err := p.runServer(dir, []string{
		"HYPERDROP_ADMIN_USER=" + req.Account,
		"HYPERDROP_ADMIN_PASSWORD_FILE=" + seed,
	}, "resetadmin"); err != nil {
		return resetFailedText + ": " + hide(err.Error(), req.Password)
	}
	if req.Clear2FA {
		if _, err := p.runServer(dir, nil, "reset2fa", req.Account); err != nil {
			return factorText + ": " + hide(err.Error(), req.Password)
		}
	}
	return ""
}

// admins answers the administrators on the volume in dir, from the server
// binary's admins subcommand, which reads the volume as it is and so runs
// beside a running server.
func (p *page) admins(dir string) ([]string, error) {
	out, err := p.runServer(dir, nil, "admins")
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, line := range strings.Split(out, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			names = append(names, line)
		}
	}
	return names, nil
}

// runServer runs the server binary with args against the data folder dir
// and answers its output. Its environment is PATH, HYPERDROP_DATA and env,
// its standard input /dev/null, and it has subcommandLimit to finish. A
// failure's error is the first line of what it wrote to standard error.
func (p *page) runServer(dir string, env []string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), subcommandLimit)
	defer cancel()
	cmd := exec.CommandContext(ctx, p.deps.ServerBinary, args...)
	cmd.Dir = "/"
	cmd.Env = append([]string{"PATH=" + scriptPATH, "HYPERDROP_DATA=" + dir}, env...)
	var stdout, stderr capped
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return "", errors.New(args[0] + ": " + tooSlowText)
		}
		if line := firstLine(stderr.b); line != "" {
			return "", errors.New(line)
		}
		return "", errors.New(args[0] + ": " + err.Error())
	}
	return string(stdout.b), nil
}

// capped keeps the first outputLimit bytes written to it.
type capped struct{ b []byte }

func (c *capped) Write(b []byte) (int, error) {
	if room := outputLimit - len(c.b); room > 0 {
		c.b = append(c.b, b[:min(len(b), room)]...)
	}
	return len(b), nil
}

func (c *capped) String() string { return string(c.b) }

// firstLine answers the first non-blank line of b, trimmed and cut to
// reasonLimit bytes on a character boundary.
func firstLine(b []byte) string {
	for _, line := range bytes.Split(b, []byte("\n")) {
		s := strings.TrimSpace(strings.ToValidUTF8(string(line), "?"))
		if s == "" {
			continue
		}
		if len(s) > reasonLimit {
			cut := reasonLimit
			for cut > 0 && !utf8.RuneStart(s[cut]) {
				cut--
			}
			s = s[:cut] + "…"
		}
		return s
	}
	return ""
}

// hide replaces every occurrence of secret in s.
func hide(s, secret string) string {
	if secret == "" {
		return s
	}
	return strings.ReplaceAll(s, secret, "[hidden]")
}

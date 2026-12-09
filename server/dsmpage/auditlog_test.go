//go:build unix

package dsmpage

import (
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// auditSentence is the line under the page's audit log checkbox.
const auditSentence = "The audit log records who opens each share, including visitors' IP addresses."

// auditRig is a saveRig whose server binary answers `audit-log
// on|off|status` from a switch kept in a file, and records each run's
// arguments and HYPERDROP_DATA. The switch starts as on ("on" or "off").
// A file "refuse" holding on or off makes that run fail storing nothing,
// and "fail-after" makes it fail after storing the switch.
type auditRig struct {
	*saveRig
	switchFile, calls string
}

func newAuditRig(t *testing.T, on string) *auditRig {
	t.Helper()
	r := &auditRig{saveRig: newSaveRig(t, freeConf)}
	r.switchFile = filepath.Join(r.root, "audit-switch")
	r.calls = filepath.Join(r.root, "calls")
	r.write("audit-switch", on+"\n")
	r.deps.ServerBinary = writeScript(t, `printf '%s data=%s\n' "$*" "$HYPERDROP_DATA" >> '`+r.calls+`'
[ "$1" = audit-log ] || exit 2
case "$2" in
status) cat '`+r.switchFile+`' ;;
on | off) [ "$(cat '`+r.root+`/refuse' 2>/dev/null)" != "$2" ] || { echo "audit-log: the database is locked" >&2; exit 1; }
    echo "$2" > '`+r.switchFile+`'
    [ "$(cat '`+r.root+`/fail-after' 2>/dev/null)" != "$2" ] || { echo "audit-log: closing the database" >&2; exit 1; }
    echo "$2" ;;
*) exit 2 ;;
esac
`)
	return r
}

// sets answers the audit-log runs that set the switch, in order.
func (r *auditRig) sets() []string {
	b, _ := os.ReadFile(r.calls)
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.HasPrefix(line, "audit-log on ") || strings.HasPrefix(line, "audit-log off ") {
			out = append(out, line)
		}
	}
	return out
}

func (r *auditRig) switchIs() string {
	b, _ := os.ReadFile(r.switchFile)
	return strings.TrimSpace(string(b))
}

func (r *auditRig) data() string {
	d, err := filepath.EvalSymlinks(filepath.Join(r.root, "real"))
	if err != nil {
		r.t.Fatal(err)
	}
	return d
}

func ptr(b bool) *bool { return &b }

// The Settings tab reads the switch with the server's own `audit-log
// status` against the data folder, and leaves it out when that cannot run.
func TestStateReadsTheAuditLogSwitch(t *testing.T) {
	for _, on := range []string{"on", "off"} {
		r := newAuditRig(t, on)
		s := r.get()
		if s.AuditLog == nil || *s.AuditLog != (on == "on") {
			t.Fatalf("switch %s: state %v", on, s.AuditLog)
		}
		b, _ := os.ReadFile(r.calls)
		if want := "audit-log status data=" + r.data() + "\n"; string(b) != want {
			t.Fatalf("ran %q, want %q", b, want)
		}
	}
	r := newStateRig(t, freeConf)
	r.deps.ServerBinary = writeScript(t, "echo 'audit-log: no HyperDrop database' >&2; exit 1\n")
	if s := r.get(); s.AuditLog != nil {
		t.Fatalf("an unreadable switch answered %v", *s.AuditLog)
	}
}

// A Save with the box ticked turns the switch on while the server is
// stopped: after the stop and the conf, before the start.
func TestSaveTurnsTheAuditLogOnWhileTheServerIsStopped(t *testing.T) {
	r := newAuditRig(t, "off")
	atStop, atStart := "", ""
	r.svc.onStop = func() { atStop = r.switchIs() }
	r.svc.onStart = func() { atStart = r.switchIs() }
	req := newPorts
	req.AuditLog = ptr(true)
	if res := r.save(req); res.State != "done" {
		t.Fatalf("result %+v", res)
	}
	if atStop != "off" || atStart != "on" {
		t.Fatalf("the switch was %q at the stop and %q at the start", atStop, atStart)
	}
	if got := r.sets(); !slices.Equal(got, []string{"audit-log on data=" + r.data()}) {
		t.Fatalf("set runs %q", got)
	}
	if r.svc.confs[0] != newPortsConf {
		t.Fatalf("started on %q", r.svc.confs[0])
	}

	r.svc.calls = nil
	req.AuditLog = ptr(false)
	if res := r.save(req); res.State != "done" || r.switchIs() != "off" {
		t.Fatalf("result %+v, switch %s", res, r.switchIs())
	}
}

// A Save that leaves the switch as it is, or does not name it, runs no
// audit-log change.
func TestSaveLeavesAnUnchangedAuditLogAlone(t *testing.T) {
	r := newAuditRig(t, "on")
	req := newPorts
	req.AuditLog = ptr(true)
	if res := r.save(req); res.State != "done" {
		t.Fatalf("result %+v", res)
	}
	req.AuditLog = nil
	if res := r.save(req); res.State != "done" {
		t.Fatalf("result %+v", res)
	}
	if got := r.sets(); len(got) != 0 || r.switchIs() != "on" {
		t.Fatalf("set runs %q, switch %s", got, r.switchIs())
	}
}

// A change HyperDrop cannot start on is undone with the switch it had.
func TestSaveUndoRestoresTheAuditLogSwitch(t *testing.T) {
	r := newAuditRig(t, "off")
	r.svc.starts = []startOutcome{{lastError: "Port 8443 is already in use by another app."}, {runs: true, healthy: true}}
	req := newPorts
	req.AuditLog = ptr(true)
	if res := r.save(req); res.State != "undone" {
		t.Fatalf("result %+v", res)
	}
	if r.switchIs() != "off" || r.read("var/hyperdrop.conf") != freeConf {
		t.Fatalf("switch %s, conf\n%s", r.switchIs(), r.read("var/hyperdrop.conf"))
	}
	if got := r.sets(); len(got) != 2 || !strings.HasPrefix(got[0], "audit-log on ") || !strings.HasPrefix(got[1], "audit-log off ") {
		t.Fatalf("set runs %q", got)
	}
}

// A switch the server binary refuses to turn changes nothing: the conf is
// put back and the server started on it.
func TestSaveFailsWhenTheAuditLogCannotChange(t *testing.T) {
	r := newAuditRig(t, "off")
	r.write("refuse", "on")
	req := newPorts
	req.AuditLog = ptr(true)
	res := r.save(req)
	if res.State != "failed" || res.Reason != auditText {
		t.Fatalf("result %+v", res)
	}
	if r.read("var/hyperdrop.conf") != freeConf || r.switchIs() != "off" {
		t.Fatalf("switch %s, conf\n%s", r.switchIs(), r.read("var/hyperdrop.conf"))
	}
	if !slices.Equal(r.svc.calls, []string{"stop", "start"}) || r.svc.confs[0] != freeConf {
		t.Fatalf("calls %v, started on %q", r.svc.calls, r.svc.confs)
	}
}

// A command that stored the switch and then failed is undone like one that
// stored nothing: the switch is put back with the conf.
func TestSaveUndoesASwitchStoredByAFailedCommand(t *testing.T) {
	r := newAuditRig(t, "off")
	r.write("fail-after", "on")
	req := newPorts
	req.AuditLog = ptr(true)
	res := r.save(req)
	if res.State != "failed" || res.Reason != auditText {
		t.Fatalf("result %+v", res)
	}
	if r.switchIs() != "off" || r.read("var/hyperdrop.conf") != freeConf {
		t.Fatalf("switch %s, conf\n%s", r.switchIs(), r.read("var/hyperdrop.conf"))
	}
	if got := r.sets(); len(got) != 2 || !strings.HasPrefix(got[0], "audit-log on ") || !strings.HasPrefix(got[1], "audit-log off ") {
		t.Fatalf("set runs %q", got)
	}
}

// A Save that does not name the switch reads none and turns none, so a
// switch that cannot be read never fails a port or proxy change.
func TestSaveWithoutTheAuditLogRunsNoAuditLogCommand(t *testing.T) {
	r := newAuditRig(t, "on")
	if res := r.save(newPorts); res.State != "done" {
		t.Fatalf("result %+v", res)
	}
	if b, _ := os.ReadFile(r.calls); len(b) != 0 {
		t.Fatalf("ran %q", b)
	}
	r.deps.ServerBinary = writeScript(t, "echo 'audit-log: no HyperDrop database' >&2; exit 1\n")
	if res := r.save(newPorts); res.State != "done" {
		t.Fatalf("an unreadable switch failed a save that does not name it: %+v", res)
	}
	req := newPorts
	req.AuditLog = ptr(false)
	if res := r.save(req); res.State != "failed" || res.Reason != auditText {
		t.Fatalf("a save naming an unreadable switch: %+v", res)
	}
}

// The settings request carries the box, and the job the worker runs keeps it.
func TestSettingsPostCarriesTheAuditLog(t *testing.T) {
	r := newAuditRig(t, "off")
	w := r.post(`{"kind":"free","address":"alice","httpPort":8080,"httpsPort":8443,"proxy":"","auditLog":true}`)
	if w.Code != http.StatusAccepted || len(r.workers) != 1 {
		t.Fatalf("POST: %d %s", w.Code, w.Body)
	}
	b, err := os.ReadFile(r.workers[0])
	if err != nil {
		t.Fatal(err)
	}
	var job SettingsRequest
	if err := json.Unmarshal(b, &job); err != nil || job.AuditLog == nil || !*job.AuditLog {
		t.Fatalf("job %s: %v", b, err)
	}
	if res := r.page().apply(r.workers[0], r.svc, r.clk); res.State != "done" || r.switchIs() != "on" {
		t.Fatalf("result %+v, switch %s", res, r.switchIs())
	}
}

// The page draws the switch as a checkbox labelled "Audit log" whose one
// description line is the sentence, sends it with the settings, and asks
// nothing first: Save and restart confirms.
func TestThePageDrawsTheAuditLogCheckbox(t *testing.T) {
	js, err := assets.ReadFile("assets/page.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(js)
	for _, want := range []string{
		`"` + auditSentence + `"`,
		"'Audit log'",
		"typeof state.auditLog === 'boolean'",
		"if (box && box.checked !== shown) body.auditLog = box.checked;",
		"withAuditLog(body, state.auditLog, audit);",
		"auditRow.classList.add('check')",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("page.js lacks %q", want)
		}
	}
	if strings.Count(text, "auditLog = ") != 1 {
		t.Error("page.js sets auditLog outside withAuditLog")
	}
	for _, dialog := range []string{"confirm(", "alert(", "<dialog"} {
		if strings.Contains(text, dialog) {
			t.Errorf("page.js holds %q", dialog)
		}
	}
}

// withAuditLog, run: the body names the box only when the person changed it
// from the switch the page showed, and never when no box was drawn.
func TestThePageSendsTheAuditLogOnlyWhenTheBoxChanged(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed; TestThePageDrawsTheAuditLogCheckbox pins the rule by its text")
	}
	js, err := assets.ReadFile("assets/page.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(js)
	start := strings.Index(text, "function withAuditLog(")
	end := strings.Index(text[max(start, 0):], "\n}\n")
	if start < 0 || end < 0 {
		t.Fatal("page.js has no withAuditLog")
	}
	fn := text[start : start+end+3]
	prog := fn + `
const out = [];
for (const [shown, box] of [[false, {checked: false}], [true, {checked: true}], [false, {checked: true}], [true, {checked: false}], [true, null]]) {
  out.push(JSON.stringify(withAuditLog({proxy: ''}, shown, box)));
}
console.log(out.join('\n'));
`
	out, err := exec.Command(node, "-e", prog).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	want := `{"proxy":""}
{"proxy":""}
{"proxy":"","auditLog":true}
{"proxy":"","auditLog":false}
{"proxy":""}`
	if got := strings.TrimSpace(string(out)); got != want {
		t.Fatalf("bodies\n%s\nwant\n%s", got, want)
	}
}

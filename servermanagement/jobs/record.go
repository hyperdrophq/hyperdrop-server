package jobs

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"hyperdrop/servermanagement/page"
	"hyperdrop/servermanagement/serve"
)

// Record is how a window finds a job's page: the loopback port it is served
// on and the one-time token that opens it, with the job's kind, host and
// requesting agent for the window's title. It lives at
// <configDir>/jobs/<id>.json, mode 0600, while the job's page is up, and
// holds no secret beyond that token.
type Record struct {
	ID    string `json:"id"`
	Port  int    `json:"port"`
	Token string `json:"token"`
	PID   int    `json:"pid"`
	Kind  Kind   `json:"kind"`
	Host  string `json:"host"`
	Agent string `json:"agent"`
}

// jobID is the shape of every id a Manager mints, and the only shape a
// record is read for: an id arrives in a hyperdrop-server-management:// link.
var jobID = regexp.MustCompile(`^[0-9a-f]{16}$`)

func recordPath(configDir, id string) string {
	return filepath.Join(configDir, "jobs", id+".json")
}

// ReadRecord reads the record of job id under configDir. A missing record
// answers an error matching fs.ErrNotExist; an id that is not a job id is
// refused before any file is named.
func ReadRecord(configDir, id string) (Record, error) {
	if !jobID.MatchString(id) {
		return Record{}, fmt.Errorf("jobs: %q is not a job id", id)
	}
	raw, err := os.ReadFile(recordPath(configDir, id))
	if err != nil {
		return Record{}, err
	}
	var r Record
	if err := json.Unmarshal(raw, &r); err != nil {
		return Record{}, fmt.Errorf("jobs: record %s: %w", id, err)
	}
	if r.ID != id {
		return Record{}, fmt.Errorf("jobs: record %s names job %q", id, r.ID)
	}
	return r, nil
}

// writeRecord replaces r's record in one rename, so a reader sees the old
// record or the new one and never a partial file. os.CreateTemp creates the
// file 0600, inside the 0700 jobs directory.
func writeRecord(configDir string, r Record) error {
	dir := filepath.Join(configDir, "jobs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, r.ID+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, recordPath(configDir, r.ID)); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// errPageEnded is Serve's and Reopen's answer for a job that has ended.
var errPageEnded = errors.New("jobs: the job has ended")

// Serve starts the job's page on a loopback port, writes the job's record
// and answers the page URL with its one-time token. The page draws Screen
// and posts to Act, and every change to the job is pushed to it. Serve on a
// job whose page is up answers the page's current URL and changes nothing,
// so a window still opening with the record's token keeps a token that
// works; only Reopen mints a new one. Serve on a job that has ended is
// refused.
func (j *Job) Serve() (string, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.pageEnded || j.ended() {
		return "", errPageEnded
	}
	if j.page != nil {
		return j.pageURL, nil
	}
	p := serve.New(page.Assets, j.Screen, j.Act, serve.Options{})
	u, err := p.Start()
	if err != nil {
		return "", err
	}
	if err := j.record(u); err != nil {
		p.Close()
		return "", err
	}
	j.page, j.pageURL = p, u
	return u, nil
}

// Reopen mints a fresh one-time token for the job's page, the page already
// open keeping its session, rewrites the record with it and answers the
// URL carrying it.
func (j *Job) Reopen() (string, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.pageEnded {
		return "", errPageEnded
	}
	if j.page == nil {
		return "", errors.New("jobs: the job's page is not served")
	}
	u := j.page.Reissue()
	j.pageURL = u
	if err := j.record(u); err != nil {
		return "", err
	}
	return u, nil
}

// record writes the job's record for the page URL u. The caller holds j.mu,
// which keeps a record from being written once endPage has run.
func (j *Job) record(u string) error {
	parsed, err := url.Parse(u)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(parsed.Port())
	if err != nil {
		return fmt.Errorf("jobs: page url %q names no port", parsed.Host)
	}
	token, ok := strings.CutPrefix(parsed.Fragment, "t=")
	if !ok || token == "" {
		return errors.New("jobs: page url carries no token")
	}
	return writeRecord(j.configDir, Record{
		ID:    j.id,
		Port:  port,
		Token: token,
		PID:   os.Getpid(),
		Kind:  j.kind,
		Host:  j.target.Host,
		Agent: j.agent,
	})
}

// endPage runs once the job has ended: it pushes the final screen, removes
// the record and closes the page, which delivers that screen before its
// streams end. No page is served or record written for the job afterward.
func (j *Job) endPage() {
	j.changed()
	j.mu.Lock()
	p := j.page
	j.pageEnded = true
	j.mu.Unlock()
	if p == nil {
		return
	}
	os.Remove(recordPath(j.configDir, j.id))
	p.Close()
}

// changed pushes the job's screen to its page, when one is served.
func (j *Job) changed() {
	j.pushMu.Lock()
	defer j.pushMu.Unlock()
	j.mu.Lock()
	p := j.page
	sc := j.render()
	j.mu.Unlock()
	if p != nil {
		p.Push(sc)
	}
}

package agents

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// checkTimeout bounds one self-check: starting the entry's command,
// initializing and listing its tools.
var checkTimeout = 10 * time.Second

// errNoAnswer is a self-check whose command did not start, initialize or
// list its tools in time.
var errNoAnswer = errors.New("the command did not answer")

// List reports every agent's row, in registry order, reading each agent's
// own file and running no agent CLI. A row with our entry reads
// needs-repair when the entry's command is missing, is not a file or is
// not the same file as s.Bin, or its args are not s.Args; nothing is run
// for it. Otherwise it reads verified when the self-check of s.Bin with
// s.Args passes (run once per List), and written, with Detail saying why,
// when it does not. UsedAt is the last session the agent's
// MCP client started (e.UsePath), and a written or verified row carries
// the agent's Restart step while no session has started since Apply last
// wrote its entry; with no such write recorded, Restart is empty (the
// agents rewrite their own files, so a file's time says nothing). Rows are
// worked out concurrently.
func List(ctx context.Context, e Env, s Server) []Status {
	uses := usesByAgent(e.UsePath)
	wrote := readTimes(connectionsPath(e.UsePath))
	checks := &selfChecks{check: e.CheckServer, done: map[string]*selfCheck{}}
	reg := registry()
	out := make([]Status, len(reg))
	var wg sync.WaitGroup
	for i, a := range reg {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = status(ctx, e, s, a, uses, wrote, checks)
		}()
	}
	wg.Wait()
	return out
}

func status(ctx context.Context, e Env, s Server, a agent, uses, wrote map[string]time.Time, checks *selfChecks) Status {
	_, installed := a.detect(e)
	st := Status{ID: a.id(), Name: a.name(), How: a.how(), Installed: installed,
		ConfigPath: a.entryPath(e), AsksToConfirm: asksToConfirm(a), State: "not-connected"}
	if installed && a.how() == HowManual {
		st.State = "manual"
		st.Snippet = manualSnippet(a, e, s)
	}
	if t, ok := uses[a.id()]; ok {
		st.UsedAt = &t
	}
	ent, err := readEntry(e, s, a)
	if err != nil {
		st.Detail = err.Error()
		return st
	}
	if !ent.found {
		return st
	}
	if why := repairReason(e, ent, s); why != "" {
		st.State, st.Detail = "needs-repair", why
		return st
	}
	st.State = "written"
	if err := checks.run(ctx, s.Bin, argsOf(s)); err != nil {
		st.Detail = err.Error()
	} else {
		st.State = "verified"
	}
	if w, ok := wrote[a.id()]; ok && (st.UsedAt == nil || st.UsedAt.Before(w)) {
		st.Restart = a.restart(e)
	}
	return st
}

// usesByAgent is each agent's latest session in the use record at path.
func usesByAgent(path string) map[string]time.Time {
	out := map[string]time.Time{}
	for name, t := range ReadUse(path) {
		if id := agentForClient(name); id != "" && t.After(out[id]) {
			out[id] = t
		}
	}
	return out
}

// repairReason says why ent does not run s, or "" when it does: its
// command is the same file as s.Bin (os.SameFile, so a symlink, a hard
// link, a case difference or a Windows short name all match) and its args
// are exactly s's. A command with no path separator is a name the agent
// finds on its PATH, so it is resolved through e.LookPath first and the
// reason names what it resolved to.
func repairReason(e Env, ent entryState, s Server) string {
	command := ent.command
	if command == "" {
		return "the entry has no command"
	}
	shown := command
	if !strings.ContainsAny(command, `/\`) {
		resolved := ""
		if e.LookPath != nil {
			resolved, _ = e.LookPath(command)
		}
		if resolved == "" {
			return "points at " + command + ", which is not on PATH"
		}
		command, shown = resolved, command+" ("+resolved+")"
	}
	fi, err := os.Stat(command)
	switch {
	case err != nil:
		return "points at " + shown + ", which is missing"
	case fi.IsDir():
		return "points at " + shown + ", which is not a file"
	}
	if !sameFile(e, fi, command, s.Bin) {
		return "points at " + shown
	}
	if !slices.Equal(ent.args, argsOf(s)) {
		return "runs other arguments"
	}
	return ""
}

// sameFile reports whether command (whose Stat is fi) is bin. When bin
// cannot be read, the paths are compared with symlinks resolved, without
// case on Windows.
func sameFile(e Env, fi os.FileInfo, command, bin string) bool {
	if bi, err := os.Stat(bin); err == nil {
		return os.SameFile(fi, bi)
	}
	a, b := resolvePath(command), resolvePath(bin)
	return a == b || (e.GOOS == "windows" && strings.EqualFold(a, b))
}

func resolvePath(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return filepath.Clean(p)
}

// selfChecks runs each distinct command line's self-check once.
type selfChecks struct {
	check func(ctx context.Context, command string, args []string) error
	mu    sync.Mutex
	done  map[string]*selfCheck
}

type selfCheck struct {
	once sync.Once
	err  error
}

func (c *selfChecks) run(ctx context.Context, command string, args []string) error {
	if c.check == nil {
		return errors.New("the command was not checked")
	}
	key := strings.Join(append([]string{command}, args...), "\x00")
	c.mu.Lock()
	sc := c.done[key]
	if sc == nil {
		sc = &selfCheck{}
		c.done[key] = sc
	}
	c.mu.Unlock()
	sc.once.Do(func() { sc.err = c.check(ctx, command, args) })
	return sc.err
}

// checkServer starts command with args as an MCP server over stdio,
// initializes as CheckClient and lists its tools, within checkTimeout. It
// answers nil when at least one tool is listed. The process is owned here
// alone: whatever the outcome, its input is closed, it gets a second to
// exit before it is killed, and it is reaped before checkServer returns.
func checkServer(ctx context.Context, command string, args []string) error {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, command, args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return errNoAnswer
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return errNoAnswer
	}
	if err := cmd.Start(); err != nil {
		return errNoAnswer
	}
	defer reap(cmd, stdin)
	cs, err := mcp.NewClient(&mcp.Implementation{Name: CheckClient, Version: "1"}, nil).
		Connect(ctx, &mcp.IOTransport{Reader: stdout, Writer: stdin}, nil)
	if err != nil {
		return errNoAnswer
	}
	defer cs.Close()
	res, err := cs.ListTools(ctx, nil)
	if err != nil {
		return errNoAnswer
	}
	if len(res.Tools) == 0 {
		return errors.New("the command answered no tools")
	}
	return nil
}

// reap closes a started server's input, waits a second for it to exit,
// kills it if it has not, and waits for it.
func reap(cmd *exec.Cmd, stdin io.Closer) {
	stdin.Close()
	done := make(chan struct{})
	go func() {
		cmd.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		cmd.Process.Kill()
		<-done
	}
}

// GenericCommand is the command line any other agent runs to start s, in the
// quoting of e.GOOS.
func GenericCommand(e Env, s Server) string {
	return commandLine(e.GOOS, append([]string{s.Bin}, argsOf(s)...))
}

package agents

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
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
// needs-repair when the entry's command is missing or is not s.Bin
// (symlinks resolved); otherwise verified when the entry's command answers
// the self-check (run once per distinct command line per List); otherwise
// written, with Detail saying why. UsedAt is the last session the agent's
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
	if a.how() == HowManual {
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
	if why := repairReason(e, ent.command, s.Bin); why != "" {
		st.State, st.Detail = "needs-repair", why
		return st
	}
	st.State = "written"
	if err := checks.run(ctx, ent.command, ent.args); err != nil {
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

// repairReason says why an entry whose command is command does not run
// bin, or "" when it does: the same file once symlinks are resolved
// (compared without case on Windows).
func repairReason(e Env, command, bin string) string {
	if command == "" {
		return "the entry has no command"
	}
	if !isFile(command) {
		return "points at " + command + ", which is missing"
	}
	a, b := resolvePath(command), resolvePath(bin)
	if a == b || (e.GOOS == "windows" && strings.EqualFold(a, b)) {
		return ""
	}
	return "points at " + command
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
// answers nil when at least one tool is listed.
func checkServer(ctx context.Context, command string, args []string) error {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	t := &mcp.CommandTransport{Command: exec.CommandContext(ctx, command, args...), TerminateDuration: time.Second}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: CheckClient, Version: "1"}, nil).Connect(ctx, t, nil)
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

// GenericCommand is the command line any other agent runs to start s.
func GenericCommand(s Server) string {
	return shellJoin(append([]string{s.Bin}, argsOf(s)...))
}

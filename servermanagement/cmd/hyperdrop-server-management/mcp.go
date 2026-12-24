package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	servermanagement "hyperdrop/servermanagement"
	"hyperdrop/servermanagement/jobs"
	"hyperdrop/servermanagement/mcpserver"
	"hyperdrop/servermanagement/native"
	"hyperdrop/servermanagement/servers"
	"hyperdrop/servermanagement/window"
)

// mcpUsage is `mcp --help`.
const mcpUsage = `Usage: hyperdrop-server-management mcp

Serves Server Management's MCP server on stdin and stdout for an AI agent, until
stdin closes. Its tools install, check, reset and remove HyperDrop servers
as jobs; every secret (the SSH password, a key's passphrase, an
authenticator code, the removal's confirmation, the admin password and join
code) is asked for or shown in a Server Management window, never in the agent's
chat. Jobs still running when it exits are cancelled. Logs go to stderr.

Connect it, for example: claude mcp add --scope user hyperdrop-server-management -- <path to hyperdrop-server-management> mcp
`

// jobsWait bounds how long the MCP server waits, once its stream has
// closed, for the jobs it cancels to end and clean up.
const jobsWait = 10 * time.Second

// mcpArgs checks mcp's arguments: -h or --help writes mcpUsage on w and
// answers 0, any other argument answers 2, and none answers -1 (serve).
func mcpArgs(args []string, w io.Writer) int {
	if len(args) == 0 {
		return -1
	}
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help" || args[0] == "-help") {
		fmt.Fprint(w, mcpUsage)
		return 0
	}
	fmt.Fprintf(w, "mcp takes no arguments\n\n%s", mcpUsage)
	return 2
}

// runMCP is `hyperdrop-server-management mcp`: the MCP server on stdio. SIGINT
// or SIGTERM ends it as stdin closing does; the second one exits 130. It
// never touches the terminal, and stdout carries the MCP protocol alone.
func runMCP(args []string) int {
	if code := mcpArgs(args, os.Stderr); code >= 0 {
		return code
	}
	home, configDir, err := configPaths()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sig := make(chan os.Signal, 2)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)
	go handleSignals(sig, cancel, func() {}, os.Exit)

	s, m, stop := newMCP(ctx, configDir, home, mcpserver.WatchUpdate(ctx, configDir))
	defer stop()
	if err := serveMCP(ctx, s, &mcp.StdioTransport{}, m, stop); err != nil {
		fmt.Fprintln(os.Stderr, "hyperdrop-server-management mcp:", err)
		return 1
	}
	return 0
}

// newMCP is the MCP server over configDir and home: its jobs.Manager (the
// MCP server's runners over native, the context ended by stop or ctx) and the tools.
// Each client's session is recorded in configDir's mcp-clients.json.
// update answers a newer Server Management for every tool result.
func newMCP(ctx context.Context, configDir, home string, update func() *mcpserver.UpdateNotice) (*mcp.Server, *jobs.Manager, context.CancelFunc) {
	jctx, stop := context.WithCancel(ctx)
	a := native.New(configDir, home, servermanagement.Build)
	list := servers.Store{Path: filepath.Join(configDir, "servers.json")}
	m := jobs.NewManager(jctx, configDir, nil)
	m.SetRunners(mcpserver.Runners(jobs.Deps{Actions: a, Servers: list, Home: home}))
	m.OpenLink = window.OpenInBrowser
	m.AppInstalled = window.CanOpenScheme("hyperdrop")
	return mcpserver.NewServer(m, a, list, servermanagement.Version, native.MCPUsePath(configDir), update), m, stop
}

// serveMCP runs s over t until the client closes the stream or ctx ends,
// then ends the jobs' context (stop), which cancels every job still
// running or waiting, and waits up to jobsWait for them to end, their
// records removed and their targets released. The stream closing, even
// with requests still in flight (they go unanswered), and ctx ending are
// clean ends (streamClosed).
func serveMCP(ctx context.Context, s *mcp.Server, t mcp.Transport, m *jobs.Manager, stop context.CancelFunc) error {
	err := s.Run(ctx, t)
	stop()
	if !m.Wait(jobsWait) {
		return errors.New("a job did not end within " + jobsWait.String() + " of the stream closing")
	}
	if streamClosed(err) {
		return nil
	}
	return err
}

// serverClosing is the JSON-RPC code the SDK answers a request with once
// its connection is closing.
const serverClosing = -32004

// streamClosed reports whether err, from Server.Run, is only the stream
// ending: nil, a cancelled context, end of input, a closed connection, or
// a request cut off by the close (serverClosing).
func streamClosed(err error) bool {
	var we *jsonrpc.Error
	switch {
	case err == nil, errors.Is(err, context.Canceled), errors.Is(err, io.EOF), errors.Is(err, mcp.ErrConnectionClosed):
		return true
	case errors.As(err, &we):
		return we.Code == serverClosing
	}
	return false
}

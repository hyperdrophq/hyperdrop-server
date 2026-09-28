package agents

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// testServerEnv, set in this process's environment, makes the test binary
// a tiny MCP server when it runs again as an entry's command. Its first
// argument picks the variant: "serve" answers one tool, "notools" answers
// none, "exit" exits at once, "hang" never answers, "badproto PIDFILE"
// writes its pid to PIDFILE, answers initialize with a protocol version no
// client supports and then waits for its input to close, and "spawn
// PIDFILE" starts a "hang" child that inherits its output, writes the
// child's pid to PIDFILE and exits.
const testServerEnv = "HYPERDROP_AGENTS_TEST_SERVER"

func TestMain(m *testing.M) {
	if os.Getenv(testServerEnv) == "1" {
		os.Exit(runTestServer(os.Args[1:]))
	}
	os.Setenv(testServerEnv, "1")
	// Lock files land in a scratch cache directory, not this user's own.
	cache, err := os.MkdirTemp("", "agents-cache-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	userCacheDir = func() (string, error) { return cache, nil }
	code := m.Run()
	os.RemoveAll(cache)
	os.Exit(code)
}

func runTestServer(args []string) int {
	variant := ""
	if len(args) > 0 {
		variant = args[0]
	}
	switch variant {
	case "exit":
		return 0
	case "badproto":
		return badProtocolServer(args[1:])
	case "spawn":
		child := exec.Command(os.Args[0], "hang")
		child.Stdout, child.Stderr = os.Stdout, os.Stderr
		if err := child.Start(); err != nil {
			return 1
		}
		os.WriteFile(args[1], []byte(strconv.Itoa(child.Process.Pid)), 0o600)
		return 0
	case "hang":
		time.Sleep(time.Minute)
		return 0
	}
	s := mcp.NewServer(&mcp.Implementation{Name: "agents-test", Version: "0"}, nil)
	if variant == "serve" {
		mcp.AddTool(s, &mcp.Tool{Name: "ping", Description: "answers pong"},
			func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, struct{}, error) {
				return nil, struct{}{}, nil
			})
	}
	if err := s.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		return 1
	}
	return 0
}

// testBin is this test binary's absolute path, symlinks resolved: an entry
// whose command it is runs the test server.
func testBin(t *testing.T) string {
	t.Helper()
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if r, err := filepath.EvalSymlinks(bin); err == nil {
		bin = r
	}
	return bin
}

func badProtocolServer(args []string) int {
	if len(args) > 0 {
		os.WriteFile(args[0], []byte(strconv.Itoa(os.Getpid())), 0o600)
	}
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if json.Unmarshal(in.Bytes(), &req) == nil && req.Method == "initialize" {
			fmt.Printf(`{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"1999-01-01","capabilities":{},"serverInfo":{"name":"x","version":"0"}}}`+"\n", req.ID)
		}
	}
	return 0
}

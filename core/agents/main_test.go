package agents

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// testServerEnv, set in this process's environment, makes the test binary
// a tiny MCP server when it runs again as an entry's command. Its first
// argument picks the variant: "serve" answers one tool, "notools" answers
// none, "exit" exits at once and "hang" never answers.
const testServerEnv = "HYPERDROP_AGENTS_TEST_SERVER"

func TestMain(m *testing.M) {
	if os.Getenv(testServerEnv) == "1" {
		os.Exit(runTestServer(os.Args[1:]))
	}
	os.Setenv(testServerEnv, "1")
	os.Exit(m.Run())
}

func runTestServer(args []string) int {
	variant := ""
	if len(args) > 0 {
		variant = args[0]
	}
	switch variant {
	case "exit":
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

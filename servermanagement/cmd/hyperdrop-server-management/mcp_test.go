package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hyperdrop/core/agents"
	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/jobs"
	"hyperdrop/servermanagement/mcpserver"
)

func TestMCPIsRoutedAwayFromTheWindow(t *testing.T) {
	if !route([]string{"mcp"}) {
		t.Fatal("mcp was not routed")
	}
	if !strings.Contains(usageText, "mcp") {
		t.Fatal("the usage text does not name mcp")
	}
}

func TestMCPTakesNoArguments(t *testing.T) {
	if code := mcpArgs([]string{"--help"}, io.Discard); code != 0 {
		t.Fatalf("--help exit = %d, want 0", code)
	}
	if code := mcpArgs([]string{"extra"}, io.Discard); code != 2 {
		t.Fatalf("an argument exit = %d, want 2", code)
	}
	if code := mcpArgs(nil, io.Discard); code != -1 {
		t.Fatalf("no arguments exit = %d, want -1 (serve)", code)
	}
}

// The MCP server answers initialize and tools/list on its stream, writes
// nothing else there, and once the client closes the stream it ends every
// job: a job still running is cancelled and its record removed before
// serveMCP returns.
func TestServeMCPListsTheToolsAndEndsItsJobsWhenStdinCloses(t *testing.T) {
	dir, home := t.TempDir(), t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s, m, stop := newMCP(ctx, dir, home, func() *mcpserver.UpdateNotice { return nil })

	m.SetRunners(map[jobs.Kind]jobs.RunFunc{jobs.KindRemove: func(ctx context.Context, j *jobs.Job) error {
		<-ctx.Done()
		return ctx.Err()
	}})
	j, err := m.Start(jobs.KindRemove, flow.ConnectForm{Host: "box.example.com", Port: 22, Auth: "agent"}, jobs.Params{}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.Serve(); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(dir, "jobs", j.ID()+".json")
	if _, err := os.Stat(record); err != nil {
		t.Fatalf("no record: %v", err)
	}

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	served := make(chan error, 1)
	go func() { served <- serveMCP(ctx, s, &mcp.IOTransport{Reader: inR, Writer: outW}, m, stop) }()

	lines := bufio.NewScanner(outR)
	lines.Buffer(make([]byte, 1<<20), 1<<20)
	send := func(msg string) {
		if _, err := io.WriteString(inW, msg+"\n"); err != nil {
			t.Fatal(err)
		}
	}
	recv := func() map[string]any {
		t.Helper()
		if !lines.Scan() {
			t.Fatalf("stream ended: %v", lines.Err())
		}
		var msg map[string]any
		if err := json.Unmarshal(lines.Bytes(), &msg); err != nil || msg["jsonrpc"] != "2.0" {
			t.Fatalf("stdout carried %q, not a JSON-RPC message", lines.Text())
		}
		return msg
	}
	send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`)
	init := recv()
	if res, _ := init["result"].(map[string]any); res == nil {
		t.Fatalf("initialize answered %v", init)
	}
	send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	send(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	list := recv()
	res, _ := list["result"].(map[string]any)
	tools, _ := res["tools"].([]any)
	if len(tools) != 12 {
		t.Fatalf("tools/list answered %d tools: %v", len(tools), list)
	}

	inW.Close()
	go io.Copy(io.Discard, outR)
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("serveMCP = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serveMCP did not return once stdin closed")
	}
	if st := j.State(); st.Status != jobs.StatusCancelled {
		t.Fatalf("the job outlived the server: %+v", st)
	}
	if _, err := os.Stat(record); !os.IsNotExist(err) {
		t.Fatalf("the record outlived the server: %v", err)
	}
	usePath := filepath.Join(dir, "mcp-clients.json")
	deadline := time.Now().Add(2 * time.Second)
	for agents.ReadUse(usePath)["test"].IsZero() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if agents.ReadUse(usePath)["test"].IsZero() {
		t.Fatalf("the client's session was not recorded in %s", usePath)
	}
}

// A client that closes stdin with requests still in flight ends the
// server cleanly: those requests go unanswered, and serveMCP answers nil.
func TestServeMCPEndsCleanlyWhenStdinClosesMidRequest(t *testing.T) {
	for i := 0; i < 20; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		s, m, stop := newMCP(ctx, t.TempDir(), t.TempDir(), func() *mcpserver.UpdateNotice { return nil })
		in := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}` + "\n" +
			`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n" +
			`{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n")
		err := serveMCP(ctx, s, &mcp.IOTransport{Reader: io.NopCloser(in), Writer: nopWriteCloser{io.Discard}}, m, stop)
		cancel()
		if err != nil {
			t.Fatalf("run %d: serveMCP = %v", i, err)
		}
	}
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

func TestAnyOtherRunErrorIsNotAStreamClose(t *testing.T) {
	if streamClosed(errors.New("write /dev/stdout: broken pipe")) {
		t.Fatal("a write failure counted as the stream closing")
	}
}

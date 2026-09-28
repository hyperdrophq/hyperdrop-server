package agents

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCursorConnectOpensTheInstallLink(t *testing.T) {
	for _, s := range []Server{desktopServer, setupServer} {
		e, rec := testEnv(t)
		mkdir(t, filepath.Join(e.Home, ".cursor"))
		c, err := Plan(e, s, "cursor", "connect")
		if err != nil {
			t.Fatal(err)
		}
		config := base64.StdEncoding.EncodeToString([]byte(`{"command":"` + s.Bin + `","args":["mcp"]}`))
		want := "cursor://anysphere.cursor-deeplink/mcp/install?name=" + s.Name + "&config=" + config
		if c.How != HowLink || c.Display != want || !c.AsksToConfirm || len(c.Command) != 0 {
			t.Fatalf("change %+v\nwant display %s", c, want)
		}
		if err := Apply(context.Background(), e, s, c); err != nil {
			t.Fatal(err)
		}
		if len(rec.opened) != 1 || rec.opened[0] != want {
			t.Fatalf("opened %v", rec.opened)
		}
		if _, err := os.Stat(filepath.Join(e.Home, ".cursor", "mcp.json")); !os.IsNotExist(err) {
			t.Fatal("the link install writes nothing itself")
		}
		if len(rec.runs) != 0 {
			t.Fatalf("ran %v", rec.runs)
		}
	}
}

func TestCursorLinkEscapesTheName(t *testing.T) {
	e, _ := testEnv(t)
	mkdir(t, filepath.Join(e.Home, ".cursor"))
	s := desktopServer
	s.Name = "a b&c"
	c, err := Plan(e, s, "cursor", "connect")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(c.Display, "?name=a+b%26c&config=") {
		t.Fatalf("display %s", c.Display)
	}
}

func TestCursorDetectedByApp(t *testing.T) {
	e, _ := testEnv(t)
	mkdir(t, filepath.Join(e.sysRoot, "Applications", "Cursor.app"))
	if _, ok := (cursor{}).detect(e); !ok {
		t.Fatal("/Applications/Cursor.app should mark Cursor installed")
	}
}

func TestCursorReconnectReplacesTheEntry(t *testing.T) {
	e, rec := testEnv(t)
	path := filepath.Join(e.Home, ".cursor", "mcp.json")
	writeFile(t, path, `{"mcpServers":{"hyperdrop":{"command":"/old","args":["mcp"]},"other":{"command":"/o"}}}`)
	c, err := Plan(e, desktopServer, "cursor", "connect")
	if err != nil {
		t.Fatal(err)
	}
	if c.How != HowConfig || c.File != path {
		t.Fatalf("change %+v", c)
	}
	if err := Apply(context.Background(), e, desktopServer, c); err != nil {
		t.Fatal(err)
	}
	got := readFile(t, path)
	if strings.Contains(got, "/old") || !strings.Contains(got, desktopServer.Bin) || !strings.Contains(got, `"other"`) {
		t.Fatalf("file %s", got)
	}
	if len(rec.opened) != 0 {
		t.Fatal("a replace opens no link")
	}
}

func TestCursorDisconnectRemovesOnlyOurKey(t *testing.T) {
	e, _ := testEnv(t)
	path := filepath.Join(e.Home, ".cursor", "mcp.json")
	writeFile(t, path, "{\n  \"mcpServers\": {\n    \"other\": {\"command\": \"/o\"},\n    \"hyperdrop-server-management\": {\"command\": \"/x\"}\n  }\n}\n")
	c, err := Plan(e, setupServer, "cursor", "disconnect")
	if err != nil {
		t.Fatal(err)
	}
	if c.How != HowConfig || c.File != path || !c.Backup {
		t.Fatalf("change %+v", c)
	}
	if err := Apply(context.Background(), e, setupServer, c); err != nil {
		t.Fatal(err)
	}
	got := readFile(t, path)
	if strings.Contains(got, "hyperdrop-server-management") || !strings.Contains(got, `"other": {"command": "/o"}`) {
		t.Fatalf("file %s", got)
	}
}

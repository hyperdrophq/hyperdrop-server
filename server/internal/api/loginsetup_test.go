package api

import (
	"strings"
	"testing"

	"hyperdrop/server/internal/metadb"
)

func TestThePickMessageNamesTheAccountAndTheAppsButton(t *testing.T) {
	got := pickMessage("Chris", "files.example.com", metadb.LoginProvider{Kind: "slack", Label: "Acme"}, "https://files.example.com/app/sign-in")
	want := "Hi Chris, you can now sign in to files.example.com with your Acme Slack account: https://files.example.com/app/sign-in\n" +
		"In the HyperDrop app on your phone or computer, enter files.example.com as the server address and choose Continue with Slack."
	if got != want {
		t.Fatalf("the pick message\n got %q\nwant %q", got, want)
	}
	for _, label := range []string{"", "Slack"} {
		got := pickMessage("", "h", metadb.LoginProvider{Kind: "slack", Label: label}, "u")
		if !strings.HasPrefix(got, "Hi, you can now sign in to h with your Slack account: u\n") {
			t.Fatalf("the pick message of a login labelled %q = %q", label, got)
		}
	}
}

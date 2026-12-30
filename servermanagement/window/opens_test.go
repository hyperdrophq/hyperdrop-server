package window

import "testing"

func TestOnlyWebPagesAndTheAppLinkAreOpened(t *testing.T) {
	for u, want := range map[string]bool{
		"https://hyperdrop.link/approve?x=1":  true,
		"http://127.0.0.1:4821/#t=abc":        true,
		"hyperdrop://join?code=abc":           true,
		"http://example.com/":                 false,
		"http://localhost.evil.example/":      false,
		"file:///Applications/Calculator.app": false,
		"file://host/share/approve.exe":       false,
		"smb://host/share":                    false,
		"ms-msdt:/id":                         false,
		"javascript:alert(1)":                 false,
		"https://":                            false,
		"C:\\Windows\\System32\\calc.exe":     false,
		"":                                    false,
	} {
		if got := opens(u); got != want {
			t.Errorf("opens(%q) = %v, want %v", u, got, want)
		}
	}
	if err := OpenInBrowser("file:///etc/passwd"); err != ErrNotOpened {
		t.Errorf("OpenInBrowser(file) = %v, want ErrNotOpened", err)
	}
}

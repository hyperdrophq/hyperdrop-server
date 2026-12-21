package links

import "testing"

func TestForFileComposesBothForms(t *testing.T) {
	for _, base := range []string{"https://d.test", "https://d.test/", "https://d.test:8443/"} {
		want := base
		for want[len(want)-1] == '/' {
			want = want[:len(want)-1]
		}
		got := ForFile(base, "k3y")
		if got.View != want+"/f/k3y" || got.Download != want+"/f/k3y/download" {
			t.Errorf("%s: %+v", base, got)
		}
	}
}

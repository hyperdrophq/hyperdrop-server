// Command webinput runs on the build machine, from server/. It supplies a
// verified input to go:embed without modifying the source or the public export.
// No server reads a remote release list to decide which client is bundled.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"hyperdrop/core/compatwindow"
	"hyperdrop/core/webbundle"
	"hyperdrop/server/internal/webapp"
)

const pinPath = "internal/webapp/pin.json"
const downloads = "../website/downloads/web"

func main() {
	pin := flag.Bool("pin", false, "record a reviewed local web release in the server source")
	flag.Parse()
	if err := run(*pin, flag.Arg(0)); err != nil {
		fmt.Fprintln(os.Stderr, "webinput:", err)
		os.Exit(1)
	}
}

// Standalone clients can serve an older contract. A server release must
// explicitly pin a client built for its own major and minor.
func sameMinor(contract string) bool {
	return webbundle.Serves(contract, compatwindow.Contract) && webbundle.Serves(compatwindow.Contract, contract)
}

func run(record bool, out string) error {
	if record {
		return recordPin(out)
	}
	if out == "" {
		return errors.New("usage: webinput OUTPUT_DIRECTORY or webinput -pin VERSION")
	}
	contents, err := os.ReadFile(pinPath)
	if err != nil {
		return err
	}
	var pin webapp.Pin
	if err = json.Unmarshal(contents, &pin); err != nil {
		return err
	}
	if !sameMinor(pin.Contract) {
		return errors.New("pinned web contract is incompatible")
	}
	name := "hyperdrop-web-" + pin.Version + ".tar.gz"
	if filepath.Base(name) != name {
		return errors.New("bad web archive name")
	}
	archive, err := load(name)
	if err != nil {
		return err
	}
	if err = webbundle.Verify(webbundle.TrustedKeys, []byte(pin.Signature), pin.Version, pin.Build, pin.Contract, archive); err != nil {
		return err
	}
	// Supply the checked bytes themselves, even if the original path changes.
	target, err := filepath.Abs(filepath.Join(out, "web.archive"))
	if err != nil {
		return err
	}
	if err = os.WriteFile(target, archive, 0600); err != nil {
		return err
	}
	source, err := filepath.Abs("internal/webapp/web.archive")
	if err != nil {
		return err
	}
	data, err := json.Marshal(map[string]map[string]string{"Replace": {source: target}})
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(out, "overlay.json"), data, 0600)
}

func load(name string) ([]byte, error) {
	if file := os.Getenv("HYPERDROP_WEB_ARCHIVE"); file != "" {
		return os.ReadFile(file)
	}
	data, err := os.ReadFile(filepath.Join(downloads, name))
	if !errors.Is(err, os.ErrNotExist) {
		return data, err
	}
	// A public source checkout omits the separately distributed web artifact.
	// The release signature pinned in this checkout authenticates the result.
	client := http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(webapp.DefaultBase + name)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetching %s: %s", name, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 64<<20))
}

func recordPin(version string) error {
	data, err := os.ReadFile(filepath.Join(downloads, "releases.json"))
	if err != nil {
		return err
	}
	manifest, err := webbundle.ParseManifest(data)
	if err != nil {
		return err
	}
	for _, r := range manifest.Releases {
		if r.Version != version {
			continue
		}
		if !sameMinor(r.Contract) || filepath.Base(r.URL) != r.URL || r.URL != "hyperdrop-web-"+version+".tar.gz" || r.Sig != r.URL+".sig" {
			return errors.New("incompatible release or invalid file name")
		}
		archive, err := os.ReadFile(filepath.Join(downloads, r.URL))
		if err != nil {
			return err
		}
		if int64(len(archive)) != r.Size || fmt.Sprintf("%x", sha256.Sum256(archive)) != r.SHA256 {
			return errors.New("web archive does not match its release")
		}
		sig, err := os.ReadFile(filepath.Join(downloads, r.Sig))
		if err != nil {
			return err
		}
		if err = webbundle.Verify(webbundle.TrustedKeys, sig, r.Version, r.Build, r.Contract, archive); err != nil {
			return err
		}
		pin := webapp.Pin{Version: r.Version, Build: r.Build, Contract: r.Contract, Signature: string(sig)}
		contents, err := json.MarshalIndent(pin, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(pinPath, append(contents, '\n'), 0644)
	}
	return fmt.Errorf("no local web release %q", version)
}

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
	"hyperdrop/core/pqsig"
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
	var pin webbundle.Pin
	if err = json.Unmarshal(contents, &pin); err != nil {
		return err
	}
	name, err := pin.ArchiveName(compatwindow.Contract)
	if err != nil {
		return fmt.Errorf("incompatible web pin: %w", err)
	}
	archive, err := load(name)
	if err != nil {
		return err
	}
	sigs, err := pin.Signatures()
	if err != nil {
		return err
	}
	if _, err := webbundle.Check(webbundle.ReleaseKeys(), sigs, pin.Version, pin.Build, pin.Contract, archive); err != nil {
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
		pin := webbundle.Pin{Version: r.Version, Build: r.Build, Contract: r.Contract}
		name, err := pin.ArchiveName(compatwindow.Contract)
		if err != nil || r.URL != name || r.Sig != r.URL+".sig" {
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
		pin.Signature = string(sig)
		second, err := os.ReadFile(filepath.Join(downloads, r.URL+pqsig.Suffix))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err == nil {
			if _, err := pqsig.ParseFile(second); err != nil {
				return fmt.Errorf("%s%s: %w", r.URL, pqsig.Suffix, err)
			}
		}
		pin.SignatureMLDSA = string(second)
		sigs, err := pin.Signatures()
		if err != nil {
			return err
		}
		if _, err = webbundle.Check(webbundle.ReleaseKeys(), sigs, r.Version, r.Build, r.Contract, archive); err != nil {
			return err
		}
		contents, err := json.MarshalIndent(pin, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(pinPath, append(contents, '\n'), 0644)
	}
	return fmt.Errorf("no local web release %q", version)
}

package serverbin

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"hyperdrop/core/serversig"
	"hyperdrop/core/webbundle"
)

// A checkout can be inferred from the caller's working directory. Treat
// its pin and archive as data. Never run a helper from that checkout.
func prepareWebInput(dir, sourceDir, tmp string) error {
	root, err := filepath.Abs(filepath.Join(dir, "internal", "webapp"))
	if err != nil {
		return err
	}
	var pin webbundle.Pin
	raw, err := os.ReadFile(filepath.Join(root, "pin.json"))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, &pin); err != nil {
		return err
	}
	contract, err := serversig.SourceVersion(dir)
	if err != nil {
		return err
	}
	name, err := pin.ArchiveName(contract)
	if err != nil {
		return err
	}
	archive := os.Getenv("HYPERDROP_WEB_ARCHIVE")
	if archive == "" {
		archive = filepath.Join(sourceDir, "..", "website", "downloads", "web", name)
	}
	f, err := os.Open(archive)
	if err != nil {
		return fmt.Errorf("provide the pinned archive via HYPERDROP_WEB_ARCHIVE: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, (64<<20)+1))
	if err != nil {
		return err
	}
	sigs, err := pin.Signatures()
	if err != nil {
		return err
	}
	if _, err := webbundle.Check(webbundle.ReleaseKeys(), sigs, pin.Version, pin.Build, pin.Contract, data); err != nil {
		return err
	}
	target, err := filepath.Abs(filepath.Join(tmp, "web.archive"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(target, data, 0600); err != nil {
		return err
	}
	overlay, err := json.Marshal(map[string]map[string]string{"Replace": {filepath.Join(root, "web.archive"): target}})
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(tmp, "overlay.json"), overlay, 0600)
}

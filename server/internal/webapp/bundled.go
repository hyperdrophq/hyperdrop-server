package webapp

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"hyperdrop/core/webbundle"
)

// Official builds supply the signed archive through Go's build overlay.
// The source tree contains just the pin and an empty archive placeholder.
//
//go:embed web.archive
var archiveBytes []byte

//go:embed pin.json
var pinBytes []byte

// Pin identifies the exact signed web client selected for this server.
type Pin struct {
	Version   string `json:"version"`
	Build     int    `json:"build"`
	Contract  string `json:"contract"`
	Signature string `json:"signature"`
}

// LoadBundled prepares the server's own copy before serving any requests.
// Never trust the existing volume's "current" pointer as a bundled copy.
// Plain source builds without an overlay support offline manual installation.
func (s *Store) LoadBundled() error {
	if len(archiveBytes) == 0 {
		return nil
	}
	var pin Pin
	if err := json.Unmarshal(pinBytes, &pin); err != nil {
		return err
	}
	return s.loadBundled(pin, archiveBytes)
}

func (s *Store) loadBundled(pin Pin, archive []byte) error {
	if err := s.Check(archive, []byte(pin.Signature), pin.Version, pin.Build, pin.Contract); err != nil {
		return err
	}
	// Keep this copy for the process lifetime. Open removes it on the next
	// boot, including after an interrupted extraction. Independent installs
	// never write or prune hidden directories.
	dir, err := os.MkdirTemp(s.root, bundledStart)
	if err != nil {
		return err
	}
	if err := extract(archive, dir); err != nil {
		return fmt.Errorf("unpacking the bundled client: %w", err)
	}
	s.bundled = &Installed{Version: pin.Version, Build: pin.Build, Contract: pin.Contract, Dir: dir}
	return nil
}

func (s *Store) BundledVersion() string {
	if s == nil || s.bundled == nil {
		return ""
	}
	return s.bundled.Version
}

func (s *Store) Automatic() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.automatic
}

func (s *Store) setAutomatic(on bool) {
	s.install.Lock()
	defer s.install.Unlock()
	s.mu.Lock()
	s.automatic = on
	s.mu.Unlock()
}

// ErrPinned refuses a manual replacement while pinned, and prevents an
// older independent installation from overriding a newer server release.
var ErrPinned = errors.New("the server's bundled web client takes precedence over this installation")

func (s *Store) AllowInstall(version string, build int) error {
	if b := s.bundled; b != nil && (!s.Automatic() || !webbundle.Newer(version, build, b.Version, b.Build)) {
		return ErrPinned
	}
	return nil
}

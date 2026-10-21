package main

import (
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"hyperdrop/server/internal/ddns"
)

// confAddressLimit bounds how much of the conf is read: a few short lines.
const confAddressLimit = 64 << 10

// confAddress keeps the address lines of the Synology package's conf
// (HYPERDROP_CONF) naming the server's current address, so the wizard, the
// DSM page and the next start read the truth whichever path changed it: a
// free name is HYPERDROP_DDNS_NAME=<name> with HYPERDROP_DOMAIN empty, an own
// domain the reverse. It edits the conf the way the package's conf_set does.
// A zero path (every server but the package) does nothing.
type confAddress struct {
	path string
	mu   sync.Mutex
}

// Sync writes d's address lines into the conf when they differ. An empty d
// (no address yet) changes nothing; a failure is logged, never fatal.
func (c *confAddress) Sync(d string) {
	if c == nil || c.path == "" || d == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := writeConfAddress(c.path, d); err != nil {
		log.Printf("conf: recording the address %s in %s: %v", d, c.path, err)
	}
}

// confAddressValues is what the conf's two address keys hold for d.
func confAddressValues(d string) (domainValue, ddnsName string) {
	if name, ok := strings.CutSuffix(d, "."+ddns.Zone); ok && ddns.ValidName(name) {
		return "", name
	}
	return d, ""
}

// writeConfAddress rewrites the conf at path with d's address lines. The
// conf is read only when it is a regular file with one link and no link is
// followed; the new text is written beside it, mode 0600, and renamed over
// it, so a failure leaves the conf as it was.
func writeConfAddress(path, d string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !fi.Mode().IsRegular() || (ok && st.Nlink != 1) {
		return errors.New("the conf is not a plain file")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(f, confAddressLimit+1))
	f.Close()
	if err != nil {
		return err
	}
	if len(b) > confAddressLimit {
		return errors.New("the conf is too large")
	}
	domainValue, ddnsName := confAddressValues(d)
	text := string(b)
	next := confSet(confSet(text, "HYPERDROP_DOMAIN", domainValue), "HYPERDROP_DDNS_NAME", ddnsName)
	if next == text {
		return nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".hyperdrop.conf-*")
	if err != nil {
		return err
	}
	_, werr := tmp.WriteString(next)
	serr := tmp.Sync()
	cerr := tmp.Close()
	if err := errors.Join(werr, serr, cerr, os.Chmod(tmp.Name(), 0o600)); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return nil
}

// confSet is the package's conf_set: the first line starting with key= is
// replaced by key=value (unquoted: the address values are validated names),
// later ones are dropped, the line is appended when absent, and every other
// line is kept byte for byte. Each line ends in a newline.
func confSet(text, key, value string) string {
	var b strings.Builder
	done := false
	if text != "" {
		for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
			if strings.HasPrefix(line, key+"=") {
				if !done {
					b.WriteString(key + "=" + value + "\n")
				}
				done = true
				continue
			}
			b.WriteString(line + "\n")
		}
	}
	if !done {
		b.WriteString(key + "=" + value + "\n")
	}
	return b.String()
}

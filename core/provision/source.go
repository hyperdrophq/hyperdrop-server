package provision

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// LocateSource finds the server-source tarball: HYPERDROP_SERVER_SRC env → next
// to the executable (app bundle) → ./server dev checkout.
func LocateSource(getenv func(string) string) ([]byte, error) {
	if p := getenv("HYPERDROP_SERVER_SRC"); p != "" {
		return os.ReadFile(p)
	}
	if exe, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(exe), "hyperdrop-server-src.tar.gz")
		if data, err := os.ReadFile(p); err == nil {
			return data, nil
		}
	}
	if fi, err := os.Stat("server"); err == nil && fi.IsDir() {
		return BuildTarball("server")
	}
	return nil, fmt.Errorf("server source tarball not found (set HYPERDROP_SERVER_SRC or run from a repo checkout)")
}

// BuildTarball packs dir into a tar.gz (paths relative to dir, .git excluded).
func BuildTarball(dir string) ([]byte, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil || rel == "." {
			return err
		}
		if d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(rel)
		if d.IsDir() {
			hdr.Name += "/"
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(tw, f)
		return err
	})
	if err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

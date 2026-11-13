//go:build !darwin

package volume

import "os"

// placeFile makes dst a hard link to blob: every path the server may stat
// or open is real, while the bytes are stored once.
func placeFile(blob, dst string) error { return os.Link(blob, dst) }

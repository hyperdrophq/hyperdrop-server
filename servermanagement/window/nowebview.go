//go:build nowebview || !(darwin || linux || windows)

package window

import "context"

func WebviewAvailable() bool { return false }

func Open(ctx context.Context, u, title string, icon []byte, external func(string)) error {
	return ErrNoWebview
}

//go:build nowebview

package window

import "context"

func WebviewAvailable() bool { return false }

func Open(ctx context.Context, u, title string, external func(string)) error { return ErrNoWebview }

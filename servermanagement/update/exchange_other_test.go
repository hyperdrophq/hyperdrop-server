//go:build !darwin

package update

import "testing"

// cannotExchange does nothing: only the macOS swap exchanges in one step.
func cannotExchange(*testing.T) {}

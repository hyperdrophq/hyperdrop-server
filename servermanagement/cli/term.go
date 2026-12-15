package cli

import (
	"fmt"
	"os"
	"time"

	"golang.org/x/term"
)

// TerminalEnv is the process's own Env: its standard streams, whether stdin
// and stdout are terminals, and, when stdin is one, a no-echo prompt that
// writes its question on stderr.
func TerminalEnv() Env {
	in := int(os.Stdin.Fd())
	env := Env{
		Stdin:     os.Stdin,
		Stdout:    os.Stdout,
		Stderr:    os.Stderr,
		StdinTTY:  term.IsTerminal(in),
		StdoutTTY: term.IsTerminal(int(os.Stdout.Fd())),
		Now:       time.Now,
	}
	env.Home, _ = os.UserHomeDir()
	if env.StdinTTY {
		env.ReadSecret = func(prompt string) (string, error) {
			fmt.Fprint(os.Stderr, prompt)
			b, err := term.ReadPassword(in)
			fmt.Fprintln(os.Stderr)
			return string(b), err
		}
	}
	return env
}

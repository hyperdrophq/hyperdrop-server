package window

import (
	"os/exec"
	"runtime"
)

func browserCommand(goos, u string) (string, []string) {
	switch goos {
	case "darwin":
		return "open", []string{u}
	case "windows":
		return "rundll32", []string{"url.dll,FileProtocolHandler", u}
	default:
		return "xdg-open", []string{u}
	}
}

// OpenInBrowser hands the URL to the default browser and returns at once.
// The opener is waited for in the background, so it leaves no zombie in a
// long-lived process.
func OpenInBrowser(u string) error {
	name, args := browserCommand(runtime.GOOS, u)
	cmd := exec.Command(name, args...)
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}

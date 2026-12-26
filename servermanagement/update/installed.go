package update

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// VersionTimeout bounds versionOf's run of an installed program.
const VersionTimeout = 5 * time.Second

// versionTimeout is the bound versionOf uses; tests replace it.
var versionTimeout = VersionTimeout

// maxVersionOutput bounds how much of a --version answer is kept.
const maxVersionOutput = 4096

// plistRelease reads the version and build of a bundle from its Info.plist
// (XML, as bundle.sh writes it): the CFBundleShortVersionString and
// CFBundleVersion strings of the top-level dict. A version that is not
// major.minor.patch or a build that is not a positive integer is an error.
func plistRelease(data []byte) (version string, build int, err error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	values := map[string]string{}
	depth := 0
	var key, text string
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			//lint:ignore ST1005 the message starts with a file's name
			return "", 0, fmt.Errorf("Info.plist: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			text = ""
		case xml.CharData:
			text += string(t)
		case xml.EndElement:
			// Depth 3 is a child of the top-level dict (plist, dict, child):
			// a key, then the value it names.
			if depth == 3 {
				switch t.Name.Local {
				case "key":
					key = strings.TrimSpace(text)
				case "string":
					if key != "" {
						values[key] = strings.TrimSpace(text)
					}
					key = ""
				default:
					key = ""
				}
			}
			depth--
		}
	}
	return checkRelease(values["CFBundleShortVersionString"], values["CFBundleVersion"])
}

// parseVersionOutput reads what `hyperdrop-server-management --version` prints:
// one line, "<version> <build>".
func parseVersionOutput(out []byte) (version string, build int, err error) {
	fields := strings.Fields(string(out))
	if len(fields) != 2 {
		return "", 0, fmt.Errorf("--version printed %q, not a version and a build", truncate(string(out)))
	}
	return checkRelease(fields[0], fields[1])
}

// checkRelease is version and build when version is major.minor.patch and
// build a positive integer.
func checkRelease(version, build string) (string, int, error) {
	if _, ok := parseVersion(version); !ok {
		return "", 0, fmt.Errorf("the version %q is not major.minor.patch", truncate(version))
	}
	b, err := strconv.Atoi(build)
	if err != nil || b <= 0 {
		return "", 0, fmt.Errorf("the build %q is not a positive integer", truncate(build))
	}
	return version, b, nil
}

func truncate(s string) string {
	if len(s) > 64 {
		return s[:64] + "..."
	}
	return s
}

// versionOf runs exe --version and reads its answer (parseVersionOutput).
// A program that exits with an error, or has not answered within
// versionTimeout, is an error.
func versionOf(exe string) (version string, build int, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), versionTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "--version")
	cmd.WaitDelay = time.Second
	var out boundedBuffer
	cmd.Stdout = &out
	err = cmd.Run()
	if ctx.Err() != nil {
		return "", 0, fmt.Errorf("%s --version did not answer within %s", exe, versionTimeout)
	}
	if err != nil {
		return "", 0, fmt.Errorf("%s --version: %w", exe, err)
	}
	return parseVersionOutput(out.Bytes())
}

// boundedBuffer keeps the first maxVersionOutput bytes written to it and
// accepts the rest unread.
type boundedBuffer struct{ bytes.Buffer }

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if room := maxVersionOutput - b.Len(); room > 0 {
		if len(p) > room {
			b.Buffer.Write(p[:room])
		} else {
			b.Buffer.Write(p)
		}
	}
	return len(p), nil
}

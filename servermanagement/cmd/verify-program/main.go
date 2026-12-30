// verify-program checks a Server Management program against the signature a
// release publishes for it. It is not part of any download: it exists so
// anyone can check that a program built from this source, or taken out of a
// download, is the one the release signed.
//
//	verify-program PROGRAM SIGFILE
//	    checks PROGRAM against SIGFILE
//	verify-program -archive [-out FILE] DOWNLOAD SIGFILE
//	    checks the program inside DOWNLOAD (a .zip, .deb or .rpm) and, with
//	    -out, writes that program to FILE whether or not it verifies, so it
//	    can be compared byte for byte with one built from the source
//
// SIGFILE is server-management-<version>-<build>-<target>.program.sig from the
// download page. Exit status 0 and one line on standard output when the
// signature verifies under the Server Management release keys
// (serversig.ManagementKeys); 1 and the reason on standard error when it does
// not; 2 for a wrong command line.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"

	"hyperdrop/core/serversig"
	"hyperdrop/servermanagement/programfile"
)

var trustedKeys = serversig.ManagementKeys

func main() {
	os.Exit(run(os.Args[1:], trustedKeys, os.Stdout, os.Stderr))
}

func run(args, keys []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify-program", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	archive := fs.Bool("archive", false, "the first argument is a download; check the program inside it")
	out := fs.String("out", "", "with -archive, write the program inside the download to this file")
	usage := func() int {
		fmt.Fprintln(stderr, "usage: verify-program PROGRAM SIGFILE\n       verify-program -archive [-out FILE] DOWNLOAD SIGFILE")
		return 2
	}
	if err := fs.Parse(args); err != nil || fs.NArg() != 2 || (*out != "" && !*archive) {
		return usage()
	}
	path, sigPath := fs.Arg(0), fs.Arg(1)
	fail := func(err error) int {
		fmt.Fprintf(stderr, "verify-program: %s: %v\n", path, err)
		return 1
	}
	program, err := os.ReadFile(path)
	if err != nil {
		return fail(err)
	}
	what := path
	if *archive {
		if program, err = programfile.Extract(path, program); err != nil {
			return fail(err)
		}
		what = path + ": the program inside"
		if *out != "" {
			if err := os.WriteFile(*out, program, 0o755); err != nil {
				return fail(err)
			}
		}
	}
	sig, err := os.ReadFile(sigPath)
	if err != nil {
		return fail(err)
	}
	if err := serversig.VerifyManagementProgram(keys, sig, program); err != nil {
		return fail(err)
	}
	sum := sha256.Sum256(program)
	fmt.Fprintf(stdout, "%s: signature valid (sha256 %s)\n", what, hex.EncodeToString(sum[:]))
	return 0
}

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
// download page. The ML-DSA signature of the same program, published as
// server-management-<version>-<build>-<target>.program.mldsa.sig, is checked too
// when it is beside SIGFILE, and the line says so. Exit status 0 and one line on standard output when the
// signature verifies under the Server Management release keys
// (serversig.ManagementKeys and ManagementKeysMLDSA); 1 and the reason on standard error when it does
// not; 2 for a wrong command line.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"hyperdrop/core/serversig"
	"hyperdrop/servermanagement/programfile"
)

var trustedKeys, trustedKeysMLDSA = serversig.ManagementKeys, serversig.ManagementKeysMLDSA

func main() {
	os.Exit(run(os.Args[1:], trustedKeys, trustedKeysMLDSA, os.Stdout, os.Stderr))
}

func run(args, keys, keysMLDSA []string, stdout, stderr io.Writer) int {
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
	mldsa, err := serversig.ReadMLDSA(strings.TrimSuffix(sigPath, ".sig"))
	if err != nil {
		return fail(err)
	}
	present, err := serversig.CheckManagementProgramMLDSA(keysMLDSA, mldsa, program)
	if err != nil {
		return fail(err)
	}
	valid := "signature valid"
	if present {
		valid = "both signatures valid"
	}
	sum := sha256.Sum256(program)
	fmt.Fprintf(stdout, "%s: %s (sha256 %s)\n", what, valid, hex.EncodeToString(sum[:]))
	return 0
}

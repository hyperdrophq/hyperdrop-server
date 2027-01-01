# Contributing

Bug reports, questions and ideas are welcome as
[issues](https://github.com/hyperdrophq/hyperdrop-server/issues), and so are pull requests. Security
problems are reported privately, as [SECURITY.md](SECURITY.md) describes.

## Pull requests

- **A small fix needs no introduction.** For a new feature, or a change to the API or the database,
  open an issue first: it may not fit, and it is better to learn that before you write it.
- **Run the checks below, and add a test that fails without your change.**
- **An accepted change is not merged here.** This repository is published from HyperDrop's main
  repository, so your change is applied there and comes back with the next publish. Your pull
  request is then closed with a link to it, and the release notes name you, unless you ask them not to.
- **Not every pull request is taken.** One person maintains HyperDrop, so an answer can take a while.

### Terms

You keep the copyright to what you write. By opening a pull request you confirm that you have the
right to submit it, and you agree that:

1. it is licensed to everyone under this repository's licence, `AGPL-3.0-only`;
2. Dmitry Eroshenko, the author of HyperDrop, may also use, change and license it under other terms,
   including in software that is not open source, for free and without a time limit.

The second point is there because HyperDrop's apps are not open source and share the code in `core/`
with this server. Without it, a fix there could not reach the apps.

## Checks

```sh
(cd core && go vet ./... && go test ./...)
(cd server && go mod tidy -diff && go vet ./... && go vet -tags acme ./... && TZ=UTC go test -race ./...)
(cd server && go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./... && go run golang.org/x/vuln/cmd/govulncheck@latest ./...)
shellcheck platforms/synology/build-spk.sh platforms/synology/scripts/*
shellcheck core/provision/provision.sh platforms/linux/install.sh.in platforms/linux/build-installer.sh
shellcheck platforms/linux/build-server.sh platforms/linux/verify-release.sh docker/context.sh
platforms/synology/build-spk.sh "$(mktemp -d)"
(cd servermanagement && go mod tidy -diff && go vet ./... && TZ=UTC go test -race ./...)
(cd servermanagement && go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./... && go run golang.org/x/vuln/cmd/govulncheck@latest ./...)
shellcheck servermanagement/build-program.sh servermanagement/verify-release.sh
```

Go 1.27.5 or newer (the `go` line of `server/go.mod`), shellcheck 0.9.0. Every change carries a
test that fails without it.

This repository is published from HyperDrop's main repository, and that project's own CI runs
these checks on the published tree before every publish. GitHub Actions runs them again here, in the
open, after each one and on every pull request ([`checks.yml`](.github/workflows/checks.yml)).

## Rules a change must keep

- **The wire is a contract with installed apps.** A server keeps serving every request and
  response of every client inside its version window (`docs/api.md`). A new route, or a field a client sends or
  reads, is a minor version; a new response field is `omitempty` and its absence means "off". The
  server refuses an unknown request field (`decodeRequest`), so a client never sends one to a
  server too old to know it. See `docs/api.md` § Versions and the client header.
- **A schema change must survive a rollback to the previous release.** An update path restarts
  the previous binary when the new one does not come healthy. A change the previous release
  ignores (a nullable column or a table no published statement names) is added at the same
  schema stamp in `metadb/additive.go`. From the second public release on, a rollback test checks
  it against the previous release's `metadb`, frozen by `metadb/prevrelease/freeze.sh`, which is
  generated and never edited.
- **A new public route** owes an entry in `server/internal/api/origins.go` (which origin serves
  it) and in `inboxcoverage_test.go` (proving a Receive Inbox stays hidden on it). Both tests fail
  open when forgotten, which is why they walk the router.
- **Code that reads bytes an outsider chose carries a fuzz target** (an upload's tar stream and
  path, a request body, a range header, a PROXY header, a staged archive or signature file), which
  asserts what must hold for any input, not only that nothing faults. `go test` replays each
  target's seeds; `go test ./internal/api -run '^$' -fuzz '^FuzzUploadBatch$' -fuzztime 60s`
  searches with one, and every target is run that way before a release.
- **Server Management links only the `core/` packages this repository carries.**
  `servermanagement/publiccore_test.go` lists them and fails on any other, on every system it is
  built for, so everything the tool runs on your box can be read here.
- **No Server Management MCP tool takes or answers a password, a passphrase or a code.** A job
  asks for each in its own window, and what a tool answers is scrubbed of the secrets the job
  holds.
- **Every id and path** goes through `shareid.ValidID` and `shareid.ValidRelPath` before a query
  or a path is composed from it. Relative paths on the wire are Unicode NFC.
- **Rows are the truth.** Create writes the row first; a commit renames the staged part, then
  writes the row; delete removes the rows, then the directory. A crash between the steps leaves
  something a sweep repairs, never a row pointing at nothing it cannot explain.

## Style

`gofmt`, and code that reads like the code around it. Comments describe how the code works now:
the behaviour, the contract, or a constraint the code cannot show. The history of a change belongs
in its commit message, not in a comment.

## How this project is developed

Almost all of the code is written by AI coding tools. One person, Dmitry Eroshenko, decides what is
built, checks the result and answers for it. Two habits follow from that, and both are deliberate.

**Comments are long.** A comment states the contract or the constraint the code cannot show: why
an order of writes matters, what a refused input would have reached. It is what the next change,
by a person or a tool, is checked against.

**What keeps the code maintainable is the checks, not the comments.** The server carries more
test code than server code, and a change without a failing test is not accepted. A forgotten rule
is a failing test rather than a silent gap: the coverage tests walk the router, so a new public
route without its origin and Receive Inbox entries does not build. A schema change is tested
against the previous release's database code, and every tagged release rebuilds byte for byte from
its source ([`docs/reproducible-builds.md`](docs/reproducible-builds.md)).

`SECURITY.md` names automated agents among its reviewers for the same reason: automated reviews
of this repository are common and report the same points, so the deliberate trade-offs are listed
once.

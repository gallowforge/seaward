# Contributing to Seaward

Seaward is one read-only command for a Linux server: it reads the firewall rules the kernel has loaded, follows a packet through them, and shows which ports can be reached from outside and which rule decides each one.

## What is welcome, and what is not

Welcome:

- A case Seaward gets wrong or cannot decide, sent as a scenario file in `internal/lab/scenarios/`, where the kernel settles it.
- A match, a target or an nftables statement the parsers do not model yet. Today it makes a port undecided; with a model and a scenario it gets an answer.
- A fix for a bug, with the test that shows it.
- A correction to the documents: every figure in the README is counted by a command, and one that no longer matches is a bug.

Not taken, because it would undo something the project promises:

- **A command that changes the machine.** The collector runs listings only, each for at most five seconds. The list is one variable in [internal/snapshot/collect.go](internal/snapshot/collect.go), and a new entry has to be a listing too.
- **A dependency.** `go.mod` requires nothing, there is no `go.sum`, and the binaries are static. The demo page ships one library, Preact.
- **Anything that collects more than the rules need.** No container environment, no `docker inspect` without a template that names its fields, no hardware address. [SECURITY.md](SECURITY.md) lists what a snapshot holds.
- **A guess.** What the model cannot decide is reported as undecided, with the rule named. A parser never drops a condition without a word.
- **Output copied from a real machine.** Samples and fixtures use the documentation addresses (`203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24`, `2001:db8::/32`) and invented names. [DESIGN.md](DESIGN.md) has the ground rules in full.

What Seaward does not see is listed under [Limits](README.md#limits) in the README. If you are not sure whether an idea fits, open an issue before you write it.

## What you need

- Go 1.24 or newer, and `make`. That builds the binary and runs the Go tests. CI builds with the current stable Go and also runs the tests on 1.24, the oldest that `go.mod` allows.
- For `make verify`: Node 22 or newer with npm, for the demo page (CI uses Node 24), and a C compiler, because the race detector needs cgo.
- For `make lab`: Linux with `iptables`, `nft`, `ip` and `unshare`.
- Optional: a Chromium that Playwright can launch, for `make shots`.

Reading a snapshot works on Linux and macOS, and the tests pass on both. A scan of the machine itself, and the lab, are Linux only.

## Your first change

```bash
git clone https://github.com/gallowforge/seaward && cd seaward
make                                               # bin/seaward
go test ./...                                      # the Go tests, a few seconds
bin/seaward scan -f samples/shop-1.snapshot        # the report for an invented server
bin/seaward why 5432 -f samples/shop-1.snapshot    # one port of it, rule by rule
```

Then make the change, write the test that fails without it, and run everything CI's first job runs:

```bash
make verify
```

One package, or one test, while you work:

```bash
go test ./internal/nft
go test -run TestPredFind ./internal/scan
```

## Where things are

| Folder | What it holds |
| --- | --- |
| `cmd/seaward` | The command line: `scan`, `why`, `snapshot`, and what each prints. |
| `cmd/seaward-wasm` | The entry point of the demo page, where the engine runs in a browser tab. |
| `internal/rules` | The firewall model: tables, chains, rules as lists of expressions. |
| `internal/host` | The machine model: interfaces, routes, listeners, Docker, the firewall manager. |
| `internal/ipt` | `iptables-save`, `ip6tables-save` and `ipset save` text into `rules`. |
| `internal/nft` | `nft -j list ruleset` JSON into `rules`, with nft's text listing beside it. |
| `internal/snapshot` | The snapshot bundle, the collector that produces it, and the parsers for everything that is not a firewall rule: `ss`, `ip`, `sysctl`, Docker, ufw, firewalld. |
| `internal/engine` | Walks one packet through the model and says how it ended, step by step. |
| `internal/scan` | Decides which packets to try, runs them and writes the report, one finding per port. Also the terminal rendering. |
| `internal/lab` | The proof: rulesets loaded into the real kernel in throwaway network namespaces, real packets, and a comparison with what the engine said. Scenarios are text files in `internal/lab/scenarios/`. |
| `samples/` | Invented machines as snapshots: the demo's examples, the README's pictures and test fixtures in one. |
| `web/` | The demo page: Preact and TypeScript, built with Vite, with its tests beside the sources. |
| `docs/` | [Mutation testing](docs/mutation-testing.md), and the README's pictures with the script that takes them. |

[DESIGN.md](DESIGN.md) describes each package, the snapshot format and the walk. `bin/`, `dist/` and `pages/` are built, and git ignores them.

## How the tests are organised

| Kind | Where | Command | Needs |
| --- | --- | --- | --- |
| Go tests | `*_test.go` beside the code they test. Parser tests read fixtures from `testdata/`. | `go test ./...`, or `make test` with the race detector and the page's tests | nothing: no root, no network, no container |
| Fuzz targets | `FuzzParseSave` and `FuzzParseIPSet` in `internal/ipt`, `FuzzParseJSON` in `internal/nft`, `FuzzParse`, `FuzzRoundTripBodies`, `FuzzParseSS` and `FuzzParseUFW` in `internal/snapshot`. Their saved inputs run as ordinary tests every time. | `go test ./internal/nft -fuzz FuzzParseJSON -fuzztime 30s`, one target at a time | nothing |
| The demo page | `web/src/*.test.ts`, run by Vitest, and a typecheck. | `cd web && npm test` | Node |
| The samples | Each snapshot in `samples/` has to end with the exit status its story calls for. | `make samples` | nothing |
| The engine against the real kernel | `internal/lab`, behind the build tag `kernel`. | `make lab` | Linux with `iptables`, `nft`, `ip` and `unshare`, and either unprivileged user namespaces or `SEAWARD_LAB_SUDO=1` |
| Whole machines | The job `machine` in [ci.yml](.github/workflows/ci.yml): ufw or firewalld switched on, a real Docker, real connections from outside. | CI only | root on a machine that may be changed |
| The collector on this machine | One test in `internal/snapshot` that runs the real listing commands. It is skipped unless asked for. | `SEAWARD_LIVE_COLLECT=1 go test ./internal/snapshot -run Live` | Linux |
| Mutation testing | Small changes to the code that reads rules and decides, each of which a test must notice. Tests written for it are in `mutation_test.go` and `mutation_internal_test.go`. | `make mutation` | Linux with bubblewrap |

`make lab` changes nothing outside its namespaces: every ruleset is built inside a new network namespace that starts with a loopback interface and nothing else. It does ask the kernel to load the netfilter modules its rulesets use. One scenario alone:

```bash
SEAWARD_LAB_ONLY='^ctstate-new$' SEAWARD_LAB_RANDOM=0 make lab
```

`go test ./internal/lab -run 'TestLabSize|TestLabMix' -v` counts the rulesets and packets of a kernel run without running it, on any Linux and without root.

`make mutation` builds Gremlins v0.10.1 into `.mutation/`, takes about a quarter of an hour, and fails when fewer than 96% of the mutants are killed. It runs the Go tests of seven packages and nothing that needs root: the kernel lab and the whole machines take no part in it. [docs/mutation-testing.md](docs/mutation-testing.md) has the last result and the reason for every mutant that is left. When a change adds logic, run it, and either kill what survives in your lines or add the reason to that page.

**A changed step can delete files.** The run executes code that nobody has read, with your rights. So it happens in a sandbox, [scripts/mutation-sandbox.sh](scripts/mutation-sandbox.sh): the file system is read-only, `/tmp` and every home folder are private and empty, there is no network, and the one folder it can change is a copy of the clone in `.mutation/tree/`. That needs Linux with bubblewrap installed. Where there is no sandbox, macOS included, `make mutation` refuses to start; run the `mutation` workflow in your fork instead. Do not run Gremlins without the sandbox.

## What CI runs

[`ci.yml`](.github/workflows/ci.yml) runs on every push to `main` and on every pull request:

| Job | What it does | Locally |
| --- | --- | --- |
| `test` | Formatting, `go vet`, the Go tests with the race detector, the page's typecheck and tests, every release target, the samples, the collector script's syntax and the demo build. Then the collector script is run without root and its snapshot is scanned. | `make verify` |
| the oldest Go that `go.mod` allows | `go vet ./...` and `go test -count=1 ./...` on Go 1.24. | `GOTOOLCHAIN=go1.24.0 go test -count=1 ./...` |
| the engine against the real kernel | Every scenario and the random rulesets, in private network namespaces made with `sudo`. | `make lab` |
| a real machine, twice | ufw on one runner and firewalld on another, Docker publishing a port past each, and real connections from outside compared with the report. | CI only |
| `macos` | `go vet ./...`, `go test -count=1 ./...` and a scan of a sample on `macos-latest`. | the same commands on a Mac |
| `gitleaks` | The whole history is searched for secrets. | CI only |

[`mutation.yml`](.github/workflows/mutation.yml) is separate: it runs `make mutation` once a week and when started by hand, never on a push. `pages.yml` publishes the demo page and `release.yml` builds a release from a tag.

## Before a change is merged

- **A test that fails without the change.** For a bug, the test comes first and reproduces it. For anything about what the kernel does with a packet, the test is a scenario in `internal/lab/scenarios/`.
- **`make verify` passes,** and the code is formatted with `gofmt`.
- **The documents say what the tool now does.** A new command the collector runs goes into the table under "What it reads" in the README and into [SECURITY.md](SECURITY.md). A change to a package's job, to the snapshot format or to the walk goes into [DESIGN.md](DESIGN.md).
- **The README's figures are still true.** The table under "How it is tested" gives exact numbers. After adding or removing a Go test, count again and correct the row:

  ```bash
  go test -race -count=1 -json ./... | grep -c '"Action":"pass".*"Test":'
  ```

  The figures about the lab are held by `go test ./internal/lab -run 'TestLabSize|TestLabMix'`, which fails when the README stops matching the scenarios.
- **A line in [CHANGELOG.md](CHANGELOG.md)** for anything a user of the binary would notice, written as what changed for them. Work that is not released yet goes under `## Unreleased` at the top of the file.
- **One subject per pull request,** with a title that says what changed.

## Bugs and security

Report a bug as a GitHub issue with the command you ran, what it printed, what you expected, and the output of `seaward version`. For a wrong answer about a port, `seaward why PORT` shows the rules its packet passed, and a snapshot of the machine (`seaward snapshot -o FILE`) lets the answer be reproduced elsewhere. Read [what a snapshot holds](SECURITY.md#what-a-snapshot-holds) before you attach one to a public issue.

A vulnerability is reported privately, as [SECURITY.md](SECURITY.md) describes. Please do not open a public issue for one.

## Licence

Seaward is under the [MIT licence](LICENSE). A contribution is accepted under the same licence.

# Mutation testing

A mutation run changes the code in one small way at a time (a `<` into a `<=`, an `&&` into an `||`, a `+` into a `-`) and runs the tests against each change. A change that no test notices, a surviving mutant, is either a gap in the tests or a change that makes no difference, and this page lists every one that is left and says which it is.

## The run

| | |
| --- | --- |
| Tool | [Gremlins](https://github.com/go-gremlins/gremlins) v0.10.1. `make mutation` builds it into `.mutation/` at that version; it is not a dependency of the module. |
| Command | `make mutation` |
| Scope | The packages that read rules and decide: `internal/engine`, `internal/ipt`, `internal/nft`, `internal/scan` and `internal/snapshot`, with `internal/rules` and `internal/host`, the two models they share, which are types and little else. |
| Not in scope | `internal/lab`, which is the harness of the kernel run and not part of the tool; `cmd/seaward` and `cmd/seaward-wasm`, the command line and the entry point of the demo; and the page under `web/`, which is TypeScript. |
| What judges a mutant | The Go tests of the mutated package that execute the changed line. The tests of other packages take no part, so a mutant in `internal/nft` that only a test of `internal/scan` would catch still counts as a survivor here. |
| Excluded tests | The engine against the real kernel (`make lab`, behind the build tag `kernel`) and the two whole machines of CI. They need root, or network namespaces, on a machine that may be changed, and a mutation run starts the tests three thousand times. So no mutant here is judged by the kernel: a line whose only proof is a lab scenario shows up below as a survivor. The one test that runs the collector's commands on the machine itself is skipped, as it is everywhere unless it is asked for. |
| Workers | 3, under `nice` |
| Limits | A mutant can turn a loop that ends into one that does not. Each run of the tests is stopped after two minutes at most (after 30 seconds for most), and when it holds more than 1 GB of memory; Go's collector is told to stay under 1 GiB (`GOMEMLIMIT`). |
| Time | 12 to 17 minutes on a desktop |
| The floor | The run fails when the score is under 96%. `make mutation MUTATION_FLOOR=90` sets another floor. |

**What keeps a mutant in bounds.** A mutant is code that nobody has read, running with your rights: a step that deletes a folder of its own can become one that deletes `/tmp`. [`scripts/mutation-sandbox.sh`](../scripts/mutation-sandbox.sh) runs Gremlins in a bubblewrap sandbox. The file system is read-only there, except for `.mutation/tree/`, a copy of the clone that stands in the clone's place. `/tmp`, `/var/tmp`, `/run` and every home folder are private and start empty. There is no network, no process but its own, and none of your environment variables but `PATH` and `TERM`. Without such a sandbox, on macOS included, `make mutation` refuses to start. On GitHub it runs directly, because the machine is thrown away afterwards. [`scripts/mutation-sandbox-test.sh`](../scripts/mutation-sandbox-test.sh) plants a step that deletes `/tmp`, the home folder, the folder above the clone and the clone, and checks that all four survive.

The report is written to `.mutation/mutation.json`, which the sandbox leaves in `.mutation/tree/`. One mutant can be run again alone with the id the report gives it:

```bash
make mutation MUTANT='internal/scan/vantage.go:within:CONDITIONALS_BOUNDARY#1' MUTATION_SCOPE=./internal/scan
```

## The result

| | Mutants | Killed | Survived | Cut off | Not covered | Score |
| --- | --- | --- | --- | --- | --- | --- |
| First run | 3,087 | 2,387 | 596 | 52 | 51 | 80.02% |
| Now | 3,136 | 2,998 | 83 | 52 | 2 | 97.31% |

The score is the one Gremlins calls test efficacy: killed, out of killed and survived. A mutant that was cut off, by the clock or by the memory limit, is not counted as killed, although its tests did not pass either. Of the 52, 21 ran out of time and 31 were stopped at the memory limit; in the first run it was 20 and 32. One mutant in each run does not compile and is in neither count.

Of the 596 survivors of the first run, 512 were real gaps, and so were 49 of the 51 lines no test reached. They were closed by 136 tests in five packages, in files named `mutation_test.go` (`mutation_internal_test.go` in `scan`). 135 of them are still there; the other held the engine to a wrong order, as told below, and went with the fix.

One survivor led to a wrong answer in the program. The run asked what happens to a chain at exactly the priority of connection tracking, and no test could say. Asking the kernel settled that, and showed that the engine had the order of equal priorities backwards: of two chains at one priority the kernel runs the one made last first. A test written to close another gap had even held the engine to the wrong order, because a test can only be as right as the belief it is written from. `engine/order.go` is the fix, nine lab scenarios named `tie-*` hold it against the kernel, and the row "Now" counts the engine as it is since then, run again on its own; the other packages did not change.

Why so many. The parsers were tested from fixtures, which are listings of rulesets as real tools print them, and from the kernel. Both prove that what is commonly written is read right. Neither says much about the edge of a range, about a field that is there and empty, or about the one word that makes a line unreadable, and that is where most of the 596 were. The report's layout was tested by whole reports, which pin the words and leave the widths free. What the new tests pin down:

- **Reading nftables.** Prefixes and ranges at their two ends, masked addresses, two keys compared together, `!=` against a set, the smaller-than and larger-than comparisons at the value itself, later fragments, the reverse-path check, the status of a connection, byte limits, a map of 256 targets and one of 257, a set or a verdict map with nothing in it named where a map of targets belongs, and the text of each rule as the report quotes it.
- **Reading iptables and ipset.** A rule that breaks off after an option, a `!` after the options of a match, what `iptables` itself would refuse, prefix lengths and masks at their ends, an ICMP type of 9, `connlimit` at one connection, the forms of `--to-destination` that are not read, what other rules put into a list or a set, the shortest lines a save text may have, and the line an error names.
- **Reading the rest of a snapshot.** Lines of `ufw status` and of `ss` at their edges, addresses of another family, a container with no network, why Docker did not answer, firewalld blocks and zones with nothing in them, two managers that are both off, a section that is there and empty, a table only one of the two listings has, and a collector command that is a file and no program.
- **The walk.** The far end of a two-address link, a range of addresses at both ends and with half of it missing, TCP flags asked of a UDP packet, a verdict map that is missing, unreadable or short of a verdict, a socket bound to one interface, and a socket with no address at all.
- **Where packets come from.** Which interfaces face outward (not one that is down, not one end of a pair, not a bridge with a container on it), the first and last address of a network, which no neighbour has, who counts as a peer of a tunnel, and that the ceiling on senders is noted on the place it was reached from.
- **What the firewall manager says.** A line for the other protocol, for one interface, for one network, for every port, for a range from port 0 on, a zone with no interface, a denial after an opening, and what each of them makes of the sentence in the report.
- **Which ports are asked about.** Exactly where a long range is cut, that a count says "at least" only for a port inside a range of its own protocol, and that the search for rewrites goes exactly as deep as the engine and looks at exactly as many rules as it says.
- **The report.** How a line breaks at each width, where a table stops fitting the terminal, how a sentence is balanced over two lines, the title of a port anyone can reach, and "IPv4 only" and "IPv6 only" in each place they can appear.

### By package

| Package | Mutants | Killed | Survived | Cut off | Not covered |
| --- | --- | --- | --- | --- | --- |
| `engine` | 364 | 345 | 17 | 1 | 0 |
| `ipt` | 383 | 359 | 7 | 17 | 0 |
| `nft` | 879 | 838 | 12 | 29 | 0 |
| `rules` | 1 | 0 | 0 | 0 | 1 |
| `scan` | 1,065 | 1,032 | 29 | 4 | 0 |
| `snapshot` | 444 | 424 | 18 | 1 | 1 |

`engine` has the one mutant that does not compile. `host` is types only and has nothing to change.

## The survivors that are left

All 83 were read one by one. Each is here with its reason.

### The changed comparison cannot come out differently (19)

The line is reached only when the two values differ, or the equal case was taken on the line before, so `<` and `<=` decide the same.

- `engine/engine.go:87`; `engine/run.go:289`; `scan/scan.go:113`, `:116`, `:118`, `:401`, `:403`, `:576`; `snapshot/build.go:106`: the order of two things in a sort, decided inside `if a != b`, or between keys of which no two are equal.
- `engine/order.go:39`: two chains of which one is asked to be older than the other are never the same chain, so their numbers differ.
- `engine/run.go:1120`: the first half of the condition has already taken every case in which the two halves of the changed one differ.
- `ipt/ipt.go:187`, `ipt/target.go:210`, `:217`, `snapshot/ss.go:63`, `:78`, `snapshot/ufw.go:93`, `:160`: a character is looked for in a text that cannot begin with it, so it is never found at the very start.
- `nft/text.go:82`: an index that the loop around it keeps below the length.

### At the limit itself both sides do the same (17)

- `engine/engine.go:168`, `snapshot/docker.go:165`, `:168`, `:191`: two container IDs of the same length are swapped before one is tested as the start of the other.
- `engine/run.go:109`: the rest of a list of one is nothing, as is no list.
- `engine/run.go:799`: a packet sent to the first port of a range keeps its port, or gets the first port of the range.
- `ipt/ipset.go:305`: a single address with a mask as long as the address.
- `ipt/names.go:76`: a port range with two equal ends is swapped.
- `scan/rewrites.go:62`: two port ranges that end on the same port; either may be left first.
- `scan/scan.go:462` (two mutants): the two ends of a long range are asked about anyway, so asking them again as cuts adds nothing.
- `scan/text.go:193`, `:599`, `:695`, `:749`: a width cut down to the least width it already is.
- `scan/text.go:683` (`w < width`): at the full width the text is wrapped as it was to begin with.
- `scan/vantage.go:579`: the end of a group of ranges is set to the value it has.

### A guard that only saves work, or a size that is only a hint (10)

- `scan/rewrites.go:84`, `scan/vantage.go:591` (two mutants): how much room a buffer starts with.
- `scan/rewrites.go:40`: the order of two port ranges that start alike. They are run together either way.
- `scan/text.go:683` (`- 1`): the width at which balancing starts to look. Started lower, it passes widths that need a line more and arrives at the same one. A random search over 300,000 sentences found no text where it differs.
- `engine/order.go:160`: the last of the chains that may run first is asked about too, although it is the only one left. The answer comes out the same, one walk later.
- `scan/scan.go:389`: a line of the firewall manager for every port is skipped before its ports are asked about. Not skipped, it names a range that ends before it starts, and that is dropped one step later.
- `scan/scan.go:448`: a port of the other protocol is refused one step later.
- `snapshot/build.go:110`, `:143`: a section that is there and blank is skipped. Read instead, it holds no rules.

### Nothing reads the difference (15)

- `engine/run.go:716`, `:840`: a counter of the effects a rule had is only compared with what it was before. Counted down, it still changed.
- `engine/run.go:852`: the three kinds of value a field can have stay three different numbers.
- `nft/nft.go:267`, `:276`: the number of rules in a chain that is off the packet's way is only compared with zero.
- `nft/settle.go:294` (two mutants): flag bits collected for a rule that is then given up; only whether it could be settled is read.
- `nft/stmt.go:15`: the first value of a position that is always set before it is read.
- `nft/listing.go:153`: where the reader picks up after a block it skipped moves by one word, and that word is a closing brace.
- `scan/scan.go:87`: port 65535 is the last one, so it stands for no ports after it whatever the test says.
- `scan/text.go:353`, `:567`: a count of zero adds nothing to a line, and no line begins with a space.
- `scan/vantage.go:678`: a key that only has to be different for different positions.
- `scan/vantage.go:212`: a local network is named when it has a name. One without a name has no sender either, so it never gets as far.
- `snapshot/firewalld.go:209`: the default of a zone counts as set, and set it always has a value.

### It takes input that no tool writes (19)

Each of these differs only for a listing that the program it comes from does not print, or for a model that no parser builds. The fuzz targets feed the parsers such input and hold them to not crashing, not to an answer.

- `engine/engine.go:250` (two mutants): the broadcast address of an interface is asked for only when the address is already known to be the machine's own or a broadcast address somewhere. To differ, it would also have to be the far end of a two-address link.
- `engine/engine.go:307`, `scan/vantage.go:742`: the name of a set is cut out of a key that always has a family and a table before it.
- `engine/run.go:971`: a network compared with a field that holds no address.
- `ipt/ipt.go:185`: a line of `iptables-save` with no word in it gets this far. Blank lines are dropped before.
- `ipt/ipt.go:296`: an error line of `iptables` that begins with a quote.
- `nft/expr.go:115` (two mutants): a protocol named by a number above 255.
- `nft/expr.go:171`, `:173`: an element of a set with no value in it.
- `nft/stmt.go:397`: a number in the listing that is not a number. It reads as 0 and fails the next test either way.
- `snapshot/docker.go:78`: an empty address in Docker's own output. It does not parse either way.
- `snapshot/ss.go:53`, `:91`: a line of `ss` whose address has no port, or whose process has no name.
- `snapshot/ufw.go:103`, `:163`, `:175`: a line of `ufw status` with nothing before `(v6)`, or a port with no number.
- `snapshot/version.go:12`: what the binary calls itself depends on how it was built, and is decided before any test starts.

### A limit that could lie one further (3)

- `engine/run.go:205`: how many ways through the rules are followed before the engine says it did not follow them all.
- `engine/run.go:654`: how deep chains may jump into each other. No test holds the engine to 64 and not 65. The search in `scan` that has to go as deep is held to the same number.
- `scan/rewrites.go:183`: a chain entered when the search has just used up its rules gives up at its first rule instead of at its door.

## Not covered (2)

- `rules/rules.go:209`: the first value of a list of constants. It is no statement, so no test "executes" it, though changing it changes what every verdict means.
- `snapshot/collect.go:181`: inside the function that starts the real listing commands. The tests drive the collector through a stand-in for the machine; the one test that runs the commands themselves is off unless asked for (`SEAWARD_LIVE_COLLECT=1`).

## Cut off (52)

Each of these makes a loop that never ends, or one that fills memory, so the tests neither pass nor fail: they hang until Gremlins stops them. That is a mutant the tests notice, and Gremlins still keeps it out of the score. Which of the two limits stops a mutant first can change from run to run, and so can whether a test's own failure gets there before either: two of them changed sides between the last two runs.

All of them are loops whose step or end the mutant took away. In the program itself each of these loops moves forward on every turn and ends with its input, so none of them points at a loop without a bound.

- **The reader of nft's text listing** (`nft/listing.go`, 28 mutants) and **the reader of an nftables value** (`nft/expr.go:751`, 1): a loop over the characters or the words of a listing that stops advancing. Most of them collect the same word again on every turn and reach 1 GB in seconds.
- **The reader of `iptables-save` options** (`ipt/match.go`, 12) and **of `ipset save`** (`ipt/ipset.go`, 5): the same, over the words of a rule and the bits of a mask.
- **The engine** (`engine/run.go:137`): an interface that is looked up under itself without end.
- **The scan** (`scan/scan.go:454`, `scan/text.go:683`, `scan/vantage.go:519`, two mutants): the loop over the ports of a short range, the widths tried when a sentence is balanced, and the bits of an address.
- **The collector** (`snapshot/collect.go:263`): the loop over the interfaces whose `route_localnet` setting is read.

## In CI

[`mutation.yml`](../.github/workflows/mutation.yml) runs `make mutation` once a week and whenever it is started by hand, with the same limits and the same floor as the local run. It is a workflow of its own, so the checks that run on every push are no slower for it.

The one difference from the local run: in CI it is two jobs side by side. A runner is three to four times slower than a desktop, and all seven packages in one job took 53 minutes of the hour a job is allowed. So one job takes `engine`, `host`, `ipt`, `nft` and `rules`, and the other `scan` and `snapshot`, each with `make mutation MUTATION_SCOPE="..."`. Every package is in one of them. Each half is held to the floor of the whole, 96%; with the result above the halves stand at 97.58% and 96.87%. Each keeps its `.mutation/mutation.json` as an artifact, `mutation-report-engine` and `mutation-report-scan`.

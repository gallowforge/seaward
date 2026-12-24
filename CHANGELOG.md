# Changelog

## 0.1.5

A safer `make mutation` for people who work on Seaward. What a scan reads and decides is unchanged.

- **`make mutation` runs only in a sandbox.** This concerns only people who run `make mutation` in a
  clone; using Seaward was never affected. That command runs the tests against the code with one
  step changed at a time, and in 0.1.4 nothing kept a changed step from deleting or overwriting
  files outside the tests. No such change is known in this project; in another one, Verbatim, a run
  deleted everything its user had in `/tmp`. The run now sees a read-only file system, a private
  `/tmp` and home folder and no network, and can change only a copy of the clone. It needs Linux
  with bubblewrap. Without a sandbox, on macOS included, it refuses to start and says why.

## 0.1.4

Seaward had the order of two chains with the same priority backwards. That is fixed, and held
against the kernel. The tests are held to a harder measure, and there is a guide for contributors.

- **Fixed: chains of equal priority.** Seaward ran them in the order of the listing. The kernel puts
  a new chain in front of the ones already at its priority, so the one made last runs first. Where
  two such chains both rewrote one port, or one marked what the other judged, a port could be
  reported with the wrong program behind it, as open when it was not, or as closed when it was open.
  Chains that only accept and drop were never affected. Inside one table the listing shows the
  order. Across tables it does not, and there Seaward now follows every order: when they end
  differently the port is `undecided` and both chains are named. The same holds for a chain at -200,
  the priority of connection tracking.
- **Nine more rulesets on the real kernel**, for exactly this, make it 90 written ones and 2,136
  packets. 12 of those packets are left undecided on purpose, because the rules do not hold the
  answer.

- **Mutation testing.** `make mutation` changes the code that reads rules and decides in one small
  way at a time, 3,136 ways in all, and runs the tests against each. The first run found 596
  changes that no test noticed. 512 of them were gaps in the tests, mostly at the edges of ranges
  and in listings that are there and empty. 136 new tests close them, and the score went from
  80.02% to 97.31%. A change no test could judge is what led to the fault above. [docs/mutation-testing.md](docs/mutation-testing.md)
  has the run and the reason for each of the 83 changes that are left. The workflow `mutation`
  repeats it once a week.
- **[CONTRIBUTING.md](CONTRIBUTING.md)** says what is welcome and what is not, what a first change
  needs, how the tests are organised, what CI runs, and what has to be true before a change is
  merged.

## 0.1.3

No change to the tool or to what a scan decides. Three statements in the documents said more
than the code does, and two of them are tests now.

- **The README's split of the written rulesets adds up.** It read "57 are in iptables syntax, 22
  in nftables and 3 use both at once", which counts the three mixed ones twice and makes 82 of 81
  files. The split is 55 in iptables syntax alone, 19 in nftables alone, 3 in both and 4 that load
  no rules at all. `go test ./internal/lab -run TestLabMix` counts it, with the 15 that send IPv6
  packets and the 12 that have containers, and fails when the README stops being true.
- **DESIGN.md says one thing about the lab's snapshot.** One paragraph said the lab takes it "with
  the real collector" and another that it uses a copy of the listings. The second is right: the
  lab's script runs the collector's commands for the rules, the sockets, the addresses, the routes
  and the sysctls, and writes Docker's sections itself. A test now holds each of those commands to
  the collector's own script, word for word.
- **`SEAWARD_LAB_KEEP` keeps the snapshot.** DESIGN.md said it keeps "each scenario's script,
  snapshot and results". It keeps each scenario's snapshot, as `<name>.snapshot`, in a directory
  that has to exist.

## 0.1.2

No change to what a scan decides about a port. One exit status is fixed, and the build, the
checks and the README are brought up to date.

- **`seaward scan --check` no longer exits 0 when nothing was asked.** On a machine whose
  interfaces could not be listed (no `ip`, or one that prints no JSON, as BusyBox's) the report
  said "No outside network interface was found, so nothing was asked." and the status was 0, which
  a cron job reads as clean. It is 4 now, like every other answer that is not whole.
- **A binary made with `go install` knows its version.**
  `go install github.com/gallowforge/seaward/cmd/seaward@v0.1.2` printed "seaward dev"; it now
  prints the version of the module it was built from.
- **Release binaries are built with the current Go.** `go.mod` still allows Go 1.24, and a CI job
  of its own keeps that true.
- **`make verify`** runs in one command what CI's first job checks: formatting, vet, the Go tests
  with the race detector, the page's tests, all four release targets, the samples, the collector
  script and the demo build.
- **The kernel run's size is a test.** `go test ./internal/lab -run TestLabSize` counts the
  scenarios, the random rulesets and the packets without running them: 81, 40 and 2,111.
- **CI names the system it compares with.** The jobs that use the system's nftables, iptables and
  Docker run on Ubuntu 24.04 by name and no longer on whatever "latest" is that day.
- **The demo page** has a picture for its link card, and its build lost a plugin it did not use.
- **The README** shows the running demo in straight captures and terminal sessions as text, and
  its Limits section lists every command a scan runs, what is understood and how each part is
  proven, and what is not seen.

## 0.1.1

An independent review of 0.1.0 found ten defects. All ten are fixed here. A second review, of
the fixes, found one more of the same kind (a rewrite behind a jump), a long range whose ports
did not all fare alike, and a report that claimed too much when a scan stopped at a ceiling;
those are fixed here too. Several of these could make a reachable port look closed, so a server
scanned with 0.1.0 is worth scanning again.

What a scan gets right now:

- **Chains on the ingress hook are followed.** nftables can drop a packet as it arrives on an
  interface, before every other chain (`hook ingress`, in a netdev or an inet table). 0.1.0 left
  those chains out, so a port they drop was reported as reachable.
- **An ingress chain is followed on an older nftables too.** nft 1.0.9, which Ubuntu 24.04
  ships, leaves the interface of a chain out of its JSON listing, and such a chain was taken for
  one attached to nothing: a port it drops was called open. The interface is now read from nft's
  text listing, which a snapshot holds beside the JSON one. In a snapshot without it the chain
  is listed under "not followed" and every port it could stop is undecided, with the reason.
  The project's own CI found this, on a runner with that nftables, before 0.1.1 was tagged.
- **A chain Seaward does not follow is named, and decides nothing.** An egress chain, a chain of a
  bridge table, an ingress chain underneath a bridge, a bond or a VLAN: a port whose packets pass
  one is undecided and the report lists the chain under "not followed". When all such a chain can
  do is drop packets, the report still says how the packet ends in the rules that were followed.
- **DNAT and REDIRECT to a range of ports** work as in the kernel: a packet keeps the port it came
  for when that lies in the range, and gets the first port of the range when it does not. 0.1.0
  always took the first port. A port picked at random, or a range of addresses, makes the port
  undecided and says why.
- **Addresses the machine holds on other interfaces are asked about**: a spare address on the
  loopback or on a dummy interface, a bridge's address. Linux answers for every address it holds,
  whichever interface the packet arrives on. 0.1.0 asked only about the addresses of the interface
  itself, so a service bound to a floating address looked closed.
- **Every port a rule sends somewhere else is asked about.** 0.1.0 looked at the first four ports
  of such a rule and at 48 of them in all, at the two ends of a range only, never into a named
  set, and only at the rule that does the rewriting. Now every port counts, in the rule or in a
  set it looks up, and the scan goes the way a packet goes before routing: from the rule that
  names the port through every jump, goto and verdict map to the chain that rewrites, which is
  how Kubernetes, firewalld and many hand-written rulesets are laid out. A port named again in
  the chain jumped to has to pass both rules. A statement Seaward cannot follow in that place
  (TPROXY) is asked about as well, and is undecided. What remains: a scan has rows for TCP and
  UDP ports only, and the ceiling is 4,096 ports.
- **A long range of ports is asked where something changes.** A range of more than 16 ports is
  asked at its two ends and at every port inside it that a rule, a listener or the target range
  of a rewrite sets apart, and the report names the range. A port asked there stands for the
  ports up to the next one asked, so a count that includes one reads "at least 3 ports".
  `seaward why PORT` answers for any port of such a range, not only for the ones in the report,
  and for a port the scan did not come to before its ceiling of ports.
- **Every sender the rules single out is asked about.** 0.1.0 told at most twelve groups of
  senders apart, looked at the first six ranges of a set and at the first sixteen entries of a
  verdict map, all without a word: of sixteen addresses let in by sixteen rules it found eleven.
  Now every stretch of addresses the rules tell apart is covered, a set of thousands of addresses
  is searched as fast as a small one, and the ceiling is 1,024 groups of senders from one place.
- **A scan that stopped at a ceiling says so first and claims nothing beyond it.** The report
  lists what was not asked at its top ("not asked"; `partial` in `--json`; a box of its own in
  the demo). The headline reads "Nothing was found reachable from outside, but not every sender
  was asked." or "At least 3 ports can be reached from outside." A port that no sender that was
  asked reaches is undecided and reached by "nobody that was asked"; a port some senders reach
  is reached by "at least" those. `seaward scan --check` exits with status 4, never 0.
- **A long list of senders stays readable.** More than four are written as the first three and how
  many others: "198.51.100.8, 198.51.100.16, 198.51.100.24 and 13 more only". `--json` still has
  a packet for every one. In a narrow terminal, who reaches a port goes on to a second line; it is
  no longer cut off.
- **An undecided packet lists the ways it can end only when all of them are known.** One that
  stopped at a rule Seaward cannot follow no longer reads as "can only be dropped", and when a
  packet may leave by one of two interfaces, a chain that was not followed on either is named.

Snapshots and the command line:

- **Snapshots mask hardware (MAC) addresses** in the interface list: addresses, bridge ids,
  alternative names made from an address, UUID device ids. A snapshot taken by 0.1.0 holds them as
  printed.
- **Snapshots hold nft's text listing** (`nft list ruleset`, the section `nft-text`) beside the
  JSON one. A snapshot taken by 0.1.0 has none and still reads.
- **Two rules no nft writes are read as unknown**, where they made a rule of unsound shape: a
  jump to a chain with no name, and a comparison of a key made of no field. The fuzzer found both.
- **A failing `iptables-legacy-save` is written down**, and that family of rules counts as unread.
- **`seaward why` refuses a malformed port.** `22/tcp/udp` used to be read as udp; `tcp/5432` and
  `udp 53` are no longer accepted and get a message with the right spelling.
- **`seaward why PORT --json`** prints that port's packets as JSON, with `--from` as well. An
  option given to a command that has no use for it (`--check` with `why`) is an error and no
  longer passed over in silence.
- **The terminal report** uses the full width, breaks a long rule before an option, lists what the
  firewall manager was told under its own name ("ufw's list"), and quotes a file name that needs
  it in the command it suggests. That command keeps the protocol that was asked for.

The demo, the proof and the build:

- **The demo** shows the chains that were not followed and how a packet ends otherwise. A long
  rule wraps inside its box, and the boxes are measured again when the window changes size. A
  lane that many named senders reach says how many they are; their names stand in its row.
- **Checked against the real kernel**: 81 scenarios (67 before) and 40 random rulesets, 2,111 real
  packets, 0 disagreements, with nft 1.0.9 and with a current nft alike. The fourteen new
  scenarios cover ingress chains, an egress chain, rewrites to a range of ports, a rewrite behind
  a jump, a goto and a verdict map, a target range inside a long range of ports, addresses on
  the loopback and on a bridge, many senders let in one by one, and senders told apart by a set. The lab now holds the scan to the kernel as well as the engine:
  a port the kernel answers on has to be a port the scan asks about and calls reachable.
  1,212 automated tests (964 before).
- **CI** runs every step with `pipefail`.

## 0.1.0

The first release.

- **`seaward scan`**: every port on the machine, who can reach it (the internet, the local network,
  VPN peers, one address range, nobody) and the rule or policy that decides it. Ports that are
  reachable although the firewall manager does not allow them come first.
- **`seaward why PORT`**: one packet followed through the kernel's path rule by rule, from the
  interface it arrives on to the program or container that answers. `--from ADDR` follows a packet
  from one sender.
- **Reads what is really loaded**: iptables rules (nf_tables and legacy), native nftables with
  sets, maps and verdict maps, ipsets, Docker's chains and published ports, ufw and firewalld.
- **Snapshots**: `seaward snapshot` saves what a scan reads as one text file, and
  `seaward snapshot --script` prints the collector as a shell script, so a server can be read
  without installing anything on it. A snapshot reads on Linux and macOS. One taken with sudo is
  written as whoever ran sudo, after root has been given up, and holds no container command lines,
  environments or labels.
- **Says when it does not know**: a rule beyond the model makes the port undecided, with the reason.
  Rules that could not be read (no root) decide nothing.
- **`--check`** for CI and cron: exit status 3 when a port is exposed, 4 when something is undecided.
- **`--json`**: the full report, with every step of every packet.
- **Checked against the real kernel**: 67 scenarios and 40 random rulesets are built in private
  network namespaces, real packets are sent through them, and the result is compared with the
  engine's answer on every change.
- **Checked on whole machines**: on every change a CI machine turns ufw on, and another firewalld,
  lets Docker publish a port neither allows, and compares what Seaward says with what real
  connections from outside do.
- **A live demo** that runs the engine in the browser on sample machines or a snapshot of your own.

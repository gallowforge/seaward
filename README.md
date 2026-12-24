# Seaward

One read-only command for a Linux server: it reads the firewall rules the kernel has really loaded, follows a packet through them, and shows which ports can be reached from outside and which rule decides each one.

[![CI](https://github.com/gallowforge/seaward/actions/workflows/ci.yml/badge.svg)](https://github.com/gallowforge/seaward/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/gallowforge/seaward)](https://github.com/gallowforge/seaward/releases/latest)
[![Licence](https://img.shields.io/github/license/gallowforge/seaward)](LICENSE)
[![Go Reference](https://pkg.go.dev/badge/github.com/gallowforge/seaward.svg)](https://pkg.go.dev/github.com/gallowforge/seaward)

<a href="https://gallowforge.dev/seaward/">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/readme/hero-dark.webp">
    <img src="docs/readme/hero-light.webp" alt="The Seaward demo page reading a sample server: its headline says 7 ports can be reached from outside and ufw allows only 4 of them, beside a panel that counts 13 ports, 7 reachable and 3 exposed." width="840">
  </picture>
</a>

<p align="center"><a href="https://gallowforge.dev/seaward/"><b>Live demo</b></a> &nbsp;·&nbsp; <a href="#quickstart"><b>Quickstart</b></a> &nbsp;·&nbsp; <a href="#how-it-works">How it works</a> &nbsp;·&nbsp; <a href="#how-it-is-tested">How it is tested</a> &nbsp;·&nbsp; <a href="#limits">Limits</a> &nbsp;·&nbsp; <a href="DESIGN.md">Design notes</a> &nbsp;·&nbsp; <a href="SECURITY.md">Security</a></p>

A firewall manager shows you a list: these ports are allowed, the rest are denied. The kernel never reads that list. It reads the rules that are loaded, and other programs load rules of their own. Docker is the best-known case: a container started with `-p 5432:5432` answers the whole internet on a server where ufw denies everything but ssh, because Docker's rules rewrite the packet's destination to the container. From there it is forwarded, and the INPUT chain, where ufw keeps its list, never sees it.

**Seaward reads the rules that are really loaded, follows a packet through them the way the kernel does, and says for every port who can reach it and which rule decides that.** It only reads. It changes no rule and puts no packet on the network: the packets it follows are worked out from the rules, not sent.

## The firewall says closed. The kernel says open.

`seaward scan` puts first the ports that can be reached although your firewall manager never allowed them. On the sample server below, seven ports can be reached and ufw allows only four of them: Docker publishes the database, the cache and an admin page, and each one is shown with the rule that rewrites the packet and the rule that lets it through. After those comes one line a port: who can reach it (the internet, the local network, VPN peers, one address range, nobody) and what the firewall manager says about it.

```console
$ seaward scan -f shop-1.snapshot
seaward  shop-1

7 ports can be reached from outside. ufw allows only 4 of them.
Docker publishes the other 3 with rules of its own, which never pass ufw's list.

EXPOSED  tcp 5432  postgres in container db (postgres:16)
  Reachable from the internet. ufw does not allow it.
  reached by  the internet (IPv4 only)
  why         A rule in chain DOCKER of table nat sends it on to 172.18.0.2:5432, container db. From
              there it is forwarded, not delivered to this machine, so the INPUT chain, where ufw
              keeps its list, never sees it.
  rewritten   nat DOCKER
              -A DOCKER ! -i br-4c2f9a71d0e3 -p tcp -m tcp --dport 5432 -j DNAT
                --to-destination 172.18.0.2:5432
  decided by  filter DOCKER
              -A DOCKER -d 172.18.0.2/32 ! -i br-4c2f9a71d0e3 -o br-4c2f9a71d0e3 -p tcp -m tcp
                --dport 5432 -j ACCEPT

[two more exposed ports follow in the same form, tcp 6379 and tcp 8081, then one that ufw allows and nothing listens on]

           PORT      SERVICE          REACHED BY            UFW SAYS
  open     tcp 22    sshd             the internet          allowed, with a rate limit
  open     tcp 80    nginx            the internet          allowed
  open     tcp 443   nginx            the internet          allowed
  open     tcp 9100  node_exporter    198.51.100.0/24 only  allowed only from 198.51.100.0/24
  blocked  tcp 111   rpcbind          nobody                not allowed
  blocked  udp 111   rpcbind          nobody                not allowed
  local    tcp 53    systemd-resolve  this machine only     not allowed
  local    udp 53    systemd-resolve  this machine only     not allowed
  local    tcp 8125  statsd           this machine only     not allowed

seen from   the internet
            the local network on eth0 (203.0.113.0/24, 2001:db8:1::/64)
ufw's list  22/tcp, 80/tcp, 443/tcp, 9100/tcp from 198.51.100.0/24, 8443/tcp

Read from this machine's own rules. Anything in front
of it (a cloud firewall, a router) is not seen.
To follow a packet rule by rule: seaward why 5432 -f shop-1.snapshot
```

The same report in the demo page, where every port is a lane drawn from open water to the service behind it and the shoreline is the firewall:

<a href="https://gallowforge.dev/seaward/">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/readme/chart-dark.webp">
    <img src="docs/readme/chart-light.webp" alt="The chart of the sample server: ports 5432, 6379 and 8081 are drawn as lanes that cross the shoreline although ufw says not allowed, followed by the ports ufw allows, one that only one address range reaches, one nothing listens on and one the firewall stops." width="840">
  </picture>
</a>

## Every answer names its rule

`seaward why 5432` follows one packet from the interface it arrives on to the program that answers: every chain it enters, the rule that matched there, where its destination was rewritten, how it was routed and the rule or policy that settled it, in the kernel's own order. Each rule is printed as it is loaded, so you can find it and change it. Add `--from` to follow a packet from one sender:

```console
$ seaward why 9100 --from 198.51.100.20 -f shop-1.snapshot
tcp 9100

gets through  198.51.100.20 -> 203.0.113.10
  Accepted by a rule in chain ufw-user-input of table filter.

  1  route                             for this machine: 203.0.113.10 is one of its own addresses
  2  input    filter INPUT             to chain ufw-before-input
              -A INPUT -j ufw-before-input
  3  input    filter ufw-before-input  to chain ufw-user-input
              -A ufw-before-input -j ufw-user-input
  4  input    filter ufw-user-input    accept
              -A ufw-user-input -s 198.51.100.0/24 -p tcp -m tcp --dport 9100 -j ACCEPT
> 5  deliver                           node_exporter is listening on [::]:9100
```

In the page, opening a lane draws the same passage. This is port 5432, the database Docker publishes past ufw: the rule that rewrites the destination, the routing decision that forwards the packet, and the rule that accepts it.

<a href="https://gallowforge.dev/seaward/#tcp-5432">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/readme/passage-dark.webp">
    <img src="docs/readme/passage-light.webp" alt="The passage of one packet to port 5432 in eight numbered steps: a rule in Docker's nat chain rewrites the destination to 172.18.0.2:5432, the packet is forwarded, a rule in the filter chain DOCKER accepts it and the container receives it. Each rule is quoted as it is loaded." width="840">
  </picture>
</a>

## When it cannot know, it says so

Some rules look inside the packet, and some hang on a set that could not be read. Seaward does not guess at those. It follows both answers: when they end the same way the result stands, and when they do not the port is reported as undecided, with the rule it hangs on. Run without root, it says the rules could not be read and decides nothing. It does not show you an empty firewall.

<a href="https://gallowforge.dev/seaward/">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/readme/unread-dark.webp">
    <img src="docs/readme/unread-light.webp" alt="The same server read without root. The headline says the firewall rules could not be read, so nothing is decided, and the panel counts 12 ports, 0 reachable and 12 undecided." width="840">
  </picture>
</a>

## Not only Docker and ufw

The rules are read as rules, whoever wrote them. This sample is a gateway with no firewall manager at all: nftables written by hand, a WireGuard tunnel, a LAN behind it and two ports passed on to machines inside. Seaward tells the senders apart the way the rules do: one port answers a named set of addresses only, one answers VPN peers only, two are handed to another machine.

```console
$ seaward scan -f edge-1.snapshot
seaward  edge-1

8 ports can be reached from outside.

           PORT       SERVICE                            REACHED BY
  limited  tcp 22     sshd                               the set admins only
  open     tcp 53     dnsmasq                            the internet
  open     udp 53     dnsmasq                            the internet
  limited  udp 67     dnsmasq                            the local network on lan0 only
  open     tcp 8443   another machine, 10.20.0.50:443    the internet (IPv4 only)
  limited  tcp 9090   prometheus                         VPN peers only
  open     udp 27015  another machine, 10.20.0.61:27015  the internet (IPv4 only)
  open     udp 51820  the kernel                         the internet
  local    udp 323    chronyd                            this machine only
  local    tcp 9093   alertmanager                       this machine only

seen from   the internet
            the local network on wan0 (203.0.113.0/24, 2001:db8:2::/64)
            the local network on lan0 (10.20.0.0/24)
            VPN peers on wg0

Read from this machine's own rules. Anything in front
of it (a cloud firewall, a router) is not seen.
To follow a packet rule by rule: seaward why 22 -f edge-1.snapshot
```

<a href="https://gallowforge.dev/seaward/">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/readme/gateway-dark.webp">
    <img src="docs/readme/gateway-light.webp" alt="The chart of the gateway seen from the internet: ssh is a broken lane for the set admins only, the monitoring port is stopped at the shoreline and reached by VPN peers only, and two ports lead to another machine on the LAN." width="840">
  </picture>
</a>

## Checked against the real kernel

A model of a firewall is worth what the kernel says about it. Seaward's lab loads 90 written rulesets and 40 random ones into the real kernel, each inside a network namespace that is gone afterwards, sends 2,136 real packets through them and compares what happened with what the engine said. One difference fails the build, and so does a packet the engine leaves undecided, except for 12 whose fate a listing of the rules does not hold: they hang on which of two chains was loaded last ([what it does not see](#what-it-does-not-see)). The scan is held to the same packets: a port the kernel answers on has to be a port the scan found by itself and calls reachable.

Of the 90 written rulesets, 55 are in iptables syntax alone, 26 in nftables alone and 5 use both at once; the other 4 load no rules at all, one to show an empty ruleset and three to show where a listener is bound. 15 send IPv6 packets and 12 put containers behind Docker's kind of rules. Each also states what a person expects, so a wrong belief about the kernel fails the build as well as a wrong engine.

Then CI does the same on whole machines, one with ufw and one with firewalld, where a real Docker publishes a port neither allows: real connections from outside have to do what Seaward said they would. [How it is tested](#how-it-is-tested) has the counts and the commands.

## Read a server from your laptop

`seaward snapshot` saves what a scan reads as one text file: the rules, the listeners, the addresses and routes, Docker's published ports. Read it anywhere with `seaward scan -f`, on Linux or macOS, or drop it on the [demo page](https://gallowforge.dev/seaward/), where the same engine runs in your browser and the file never leaves it. For a server you would rather not put a binary on, `seaward snapshot --script` prints the collector as a plain shell script of about 140 lines, to read before you run it.

```bash
sudo seaward snapshot -o server.snapshot      # on the server
seaward scan -f server.snapshot               # anywhere, Linux or macOS
```

## Why it is different

| | The firewall manager's list | A port scan from outside | Seaward |
| --- | --- | --- | --- |
| What it reads | What the manager was told to allow | What answered, from one place at one moment | The rules loaded in the kernel, the listeners and Docker's published ports |
| A port Docker publishes | Not in the list | Open, with no reason given | Exposed, with the rule that lets it through |
| Who can reach a port | Not said | Only the place you scanned from | The internet, the local network, VPN peers or one address range, each named |
| Why | Not said | Not said | The packet's path, rule by rule |
| A firewall in front of the machine | Not seen | Seen | Not seen, and every scan report says so |
| What it does to the server | Nothing | Sends packets | Nothing: it reads |

A port scan and Seaward answer different questions and go well together. The scan shows what one outside address sees, through everything in between. Seaward shows what this machine would let in from anywhere, and the rule to change when that is too much.

## Quickstart

The quickest look is the [live demo](https://gallowforge.dev/seaward/): the real engine in a browser tab, on four sample machines or a snapshot of your own.

To run it on a server, take the binary for your system from the [releases page](https://github.com/gallowforge/seaward/releases/latest): `seaward-linux-amd64`, `seaward-linux-arm64`, `seaward-darwin-arm64` or `seaward-darwin-amd64`, with their checksums in `SHA256SUMS`.

```bash
base=https://github.com/gallowforge/seaward/releases/latest/download
curl -fsSLO $base/seaward-linux-amd64 && curl -fsSLO $base/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
sudo install -m 755 seaward-linux-amd64 /usr/local/bin/seaward

sudo seaward scan            # every port, who can reach it, and the rule that decides
sudo seaward why 5432        # one packet to one port, rule by rule
```

The kernel shows its packet rules to root only, which is why a scan wants `sudo`. With [Homebrew](https://brew.sh), on Linux or macOS, `brew install gallowforge/tap/seaward` installs the same release binary; `sudo` does not look in Homebrew's folder, so a scan is then `sudo "$(command -v seaward)" scan`. With Go 1.24 or newer, `go install github.com/gallowforge/seaward/cmd/seaward@latest` builds the same command.

### No server at hand

The sample machines are snapshots in this repository, and reading a snapshot needs no root:

```bash
curl -fsSLO https://raw.githubusercontent.com/gallowforge/seaward/main/samples/shop-1.snapshot
seaward scan -f shop-1.snapshot
seaward why 5432 -f shop-1.snapshot
seaward why 9100 --from 198.51.100.20 -f shop-1.snapshot
```

The first and the last of those print what the two sessions above show.

### A server you read from somewhere else

```bash
sudo seaward snapshot -o server.snapshot      # on the server
seaward scan -f server.snapshot               # anywhere, Linux or macOS
```

Or in one line, with nothing left on either disk:

```bash
ssh server sudo seaward snapshot | seaward scan -f -
```

Without the binary on the server:

```bash
seaward snapshot --script > seaward-snapshot.sh     # read it, then copy it over
sudo sh seaward-snapshot.sh > server.snapshot       # on the server
```

A snapshot holds rules, addresses, listening ports, and the name, image and published ports of each container. It holds no container environment, command line, label or mount, and no keys. Hardware (MAC) addresses are masked; [SECURITY.md](SECURITY.md) says what in a snapshot still points at one machine. Under `sudo`, `snapshot -o` gives up root before it writes, so the file is yours and readable by you alone.

### In cron or CI

```bash
seaward scan --check
```

`--check` exits with status 3 when a port is exposed, 4 when none is exposed but the answer is not whole (a port is undecided, some rules could not be read, the scan stopped at a ceiling before it had asked everything, or no network interface was found to ask from), and 0 otherwise. Exposed means reachable although the firewall manager does not allow it, so on a machine with no firewall manager there is no list to compare with and the status is 0. `--json` prints the whole report, with every step of every packet, and `seaward why 5432 --json` does the same for one port.

### Build from source

```bash
git clone https://github.com/gallowforge/seaward && cd seaward
make            # bin/seaward; needs Go 1.24 or newer, nothing else
make verify     # everything CI's first job checks; needs Node 22 or newer and a C compiler as well
make lab        # the engine against the real kernel, in private network namespaces
```

`make lab` needs Linux with `iptables`, `nft`, `ip` and `unshare`. It needs no root where unprivileged user namespaces are allowed; CI, where they are not, makes the namespaces with `sudo`. It does not touch the machine's own rules: every ruleset is built inside a new network namespace that starts with nothing but a loopback interface, and the launcher refuses to run anywhere else. It does ask the kernel to load the netfilter modules its rulesets use, as any firewall rule does, so run it on a machine where that is fine.

## How it works

1. **It collects.** A fixed list of listing commands, each with a five second limit: the packet rules (`iptables-save`, `nft list ruleset`, `ipset save`), what is listening (`ss`), interfaces and routes (`ip`), the forwarding sysctls, Docker's containers and published ports, and what ufw or firewalld say they allow. That is the whole snapshot. [Limits](#limits) lists every command.
2. **It reads both listings of the rules.** On a current system iptables and nft write into the same kernel tables, and neither listing is complete alone. iptables-save has no words for some of what nft can write and, as of version 1.8.13, prints it wrongly without a warning: the rule `tcp dport { 25, 587 } accept` comes out as `-A INPUT -p tcp -j ACCEPT`, and a lookup in a named set as a bare `-A INPUT -j ACCEPT`. Seaward settles the two listings rule by rule and takes each rule from the one that can say it.
3. **It walks a packet.** The first packet of a new connection goes through the hooks in the kernel's order: the ingress chains of the interface it arrives on; prerouting, where a rule may rewrite its destination; routing, which decides between this machine and somewhere else; then input and the listening sockets, or forward and the container behind it. Tables, priorities, jumps, returns, sets, verdict maps, marks and connection state behave as they do in the kernel.
4. **It asks from everywhere.** Each outside interface is a place a packet can come from: the internet, the local network, VPN peers. From each, packets go to every address the machine holds, including a spare one on the loopback or a bridge's, because Linux answers for all of them. The rules tell senders apart by address, so Seaward collects every such condition, cuts the address space wherever one of them starts or ends, and follows one packet for each group the rules single out, plus one for everybody else. Two senders no rule tells apart are treated alike by every rule, so this covers every sender the rules can tell apart and is not a sample, up to the ceiling of 1,024 groups, and it says so when the ceiling is reached. The ports asked about are everything that listens, everything Docker publishes, everything the firewall manager names and every TCP or UDP port whose packets can come as far as a rule that sends them somewhere else, whether that rule names the port itself or stands in a chain that the rule naming it jumps to. A range of more than 16 ports is asked at its ends and wherever a rule, a listener or the target of a rewrite sets a port apart, and a count that includes such a port reads "at least". The ceiling for ports is 4,096. A report that reaches a ceiling lists what was not asked at the top and claims nothing about it: "nothing was found reachable", "at least 3 ports", "nobody that was asked".
5. **It gives each port one finding**, with the reason in a sentence and the deciding rule:

| Finding | Meaning |
| --- | --- |
| `exposed` | Reachable from outside although the firewall manager does not allow it |
| `open` | Reachable from outside as the firewall manager allows, or by anyone when there is no manager |
| `limited` | No firewall manager, and the rules let only some senders in: one network, a set, VPN peers |
| `undecided` | Hangs on something Seaward cannot see, or the scan stopped before it had asked every sender; the reason is given |
| `local` | Reachable from this machine only |
| `blocked` | Something listens and the rules stop every packet |
| `shadowed` | The firewall manager allows it, yet an earlier rule stops it |
| `dead` | Allowed or published, and nothing answers |
| `closed` | Nothing listens and nothing is let through |

[DESIGN.md](DESIGN.md) has the model, the walk and what the kernel taught along the way.

## How it is tested

One command runs everything that needs no particular machine, and it is the command CI's first job runs:

```bash
make verify
```

| Suite | Count | Command | Where it runs |
| --- | --- | --- | --- |
| Go tests, with the race detector | 1,281 test cases pass in 7 packages; 1 more is skipped unless asked for, because it reads the machine it runs on | `go test -race ./...` | `make verify`, CI on Linux; without the race detector on macOS and on the oldest Go that `go.mod` allows |
| Fuzz targets | 7, for the parsers of iptables rules, ipsets, nftables JSON, sockets, ufw and the snapshot format; their saved inputs run as tests every time | `go test ./internal/nft -fuzz FuzzParseJSON` | on demand |
| The demo page | 78 tests in 6 files, and the TypeScript check | `cd web && npm test` | `make verify`, CI |
| The samples | 4 snapshots, each with the exit status its story calls for (3, 0, 0, 4) | `make samples` | `make verify`, CI |
| The engine against the real kernel | 90 written rulesets, 40 random ones, 2,136 packets, no disagreement, and 12 packets undecided where the rules do not say which chain was loaded last | `make lab` | CI job `kernel`, on a GitHub runner with `sudo` |
| Whole machines | 2 runners, one with ufw and one with firewalld, a real Docker publishing past each, 3 ports compared with real connections from outside | the job `machine` in [ci.yml](.github/workflows/ci.yml) | CI |
| No condition is dropped | every option of every rule in the fixtures has to be modelled or to surface as unknown | part of `go test ./internal/ipt ./internal/nft` | `make verify`, CI |

`go test ./internal/lab -run 'TestLabSize|TestLabMix' -v` counts the rulesets and the packets of a kernel run, and what the written rulesets are made of, without running it, on any Linux and without root, and fails when the figures above stop being true. The 78 page tests are counted by `npm test` in its last lines; the Go cases by `go test -race -count=1 -json ./... | grep -c '"Action":"pass".*"Test":'`.

The kernel run and the whole machines need root on a machine that may be changed, so they are CI's: the runner is Ubuntu 24.04 with its own nftables, iptables and Docker, and the kernel job prints the kernel and tool versions it ran against. The firewalld machine has to download firewalld first; when the runner cannot reach its package mirror that one job is allowed to fail without failing the run, and it still shows red.

Dependencies: none outside the Go standard library. `go.mod` has no requirement and there is no `go.sum`. The demo page ships one library, Preact.

## Limits

### What it reads

A scan runs these commands, each for at most five seconds, and nothing else. Every one is a listing. A tool that is not installed is skipped without a word; one that fails is noted in the report. The `ip` and `ss` it needs are iproute2's, which print JSON. Where `ip` is missing or is BusyBox's own, the report says no network interface was found and that nothing was asked, and `--check` exits with status 4.

| Command | What it is read for |
| --- | --- |
| `iptables -V`, `iptables-save`, `ip6tables-save`, `iptables-legacy-save`, `ip6tables-legacy-save` | the iptables rules, of both backends |
| `nft -j list ruleset`, `nft list ruleset` | the nftables rules, as JSON and as text |
| `ipset save` | the sets those rules look up |
| `ss -Htulpn` | what is listening, and which program |
| `ip -j -d addr show`, `ip -j -4 route show table main`, `ip -j -6 route show table main` | interfaces, addresses, routes |
| `sysctl` for `net.ipv4.ip_forward`, `net.ipv6.conf.all.forwarding` and `route_localnet` | whether packets are passed on |
| `docker version`, `docker ps` and `docker inspect`, each with a fixed template | containers, their networks and published ports |
| `nsenter -t PID -n ss -Htulpn` | what listens inside each container |
| `ufw status verbose` | what ufw was told to allow |
| `firewall-cmd --state`, `--get-active-zones`, `--list-all-zones`, `--info-service=NAME` | what firewalld was told to allow |

It writes one file, and only when asked to: the snapshot named after `-o`. It opens no network connection. The list is one variable in [internal/snapshot/collect.go](internal/snapshot/collect.go), the only place in the program that starts another program.

### What it understands

| | How it is read | How it is proven |
| --- | --- | --- |
| nftables: the `ip`, `ip6` and `inet` families, ingress chains of `netdev` and `inet` tables, sets, maps, verdict maps | the JSON listing, with the text listing beside it | parser fixtures, and 31 rulesets on the real kernel |
| iptables on the nf_tables backend (`iptables-nft`), IPv4 and IPv6 | `iptables-save`, settled rule by rule with nft's listing of the same tables | parser fixtures, and 60 rulesets and the 40 random ones on the real kernel |
| iptables on the legacy backend (`iptables-legacy`) | `iptables-legacy-save`, beside the nf_tables rules when a machine has both | parser and collector tests from fixtures. Not part of the kernel run, whose runner uses the nf_tables backend |
| ipset | `ipset save` | parser fixtures and fuzzing. Not part of the kernel run |
| ufw | `ufw status verbose` for its list, the loaded rules for the verdict | parser tests, fuzzing, and a whole machine in CI |
| firewalld: zones, services, ports, sources | `firewall-cmd` for its list, the loaded rules for the verdict | parser tests, a snapshot of a real machine kept as a test, and a whole machine in CI |
| Docker with its iptables rules: the `DOCKER`, `DOCKER-USER`, `DOCKER-FORWARD` chains and the others it makes, published ports, containers and what listens inside them | the loaded rules, `docker ps` and `docker inspect` | 12 rulesets with containers on the real kernel, and a real Docker on both whole machines |
| IPv4 and IPv6 | both families of every listing | 15 of the rulesets on the real kernel send IPv6 packets |

Platforms. A scan runs on Linux. Reading a snapshot works on Linux and macOS, and in a browser. The binaries are static and are built for Linux and macOS on amd64 and arm64; there is no 32-bit build and none for Windows. The tests run on Linux amd64 and macOS arm64 in CI; the other two binaries are compiled there and not run. The whole-machine checks are on Ubuntu 24.04. Other distributions have the same tools and nothing in Seaward is written for one of them, but no other is proven in CI.

### What it does not see

- **Anything in front of the machine.** A cloud firewall, a security group, a router. Seaward says what this machine lets in, and every scan report says so.
- **Parts of the kernel it does not model:** eBPF programs (XDP, tc, cgroup), IPVS, IPsec, policy routing beyond the main table, reverse-path filtering and the kernel's refusal of impossible source addresses. Replies are assumed to get out.
- **Chains it does not follow.** nftables chains on an egress hook or in a bridge table are not walked rule by rule. A port whose packets pass one is reported as undecided, and the chain is named. The same goes for an ingress or egress chain whose interface the snapshot does not name: an older nft (1.0.9 is one) leaves it out of its JSON listing, so a snapshot taken with 0.1.1 or later also holds nft's text listing, which has it.
- **Which of two tables was given its chain last.** The kernel runs chains of one hook by priority, and of two with the same priority the one loaded last. Inside one table the listing shows which that is; across tables it does not. When both orders end the same way, as they do for chains that only accept and drop, the answer stands. When they do not, say because two tables send one port to different places, the port is undecided and both chains are named. The same goes for a chain at -200, the priority of connection tracking.
- **Container runtimes other than Docker.** Podman, containerd on its own, LXC and Kubernetes are not asked for their containers. The rules they load are read like any other rules, so a port they open is still found; the report does not name the container behind it. A network plugin that works in eBPF is not seen at all.
- **Docker's nftables backend,** which Docker still marks experimental, has not been tested.
- **Protocols other than TCP and UDP, in a scan.** A scan has rows for TCP and UDP ports. `seaward why 5000/sctp --from 198.51.100.7` follows one packet of SCTP, DCCP or UDP-Lite.
- **Rate limits beyond the first packet.** A rule that lets the first connection through and slows the tenth counts as letting it through.
- **Rules on the sender's port.** The packets Seaward follows leave from an ordinary high port, so a rule that lets in one source port only is not flagged.
- **Link-local, multicast and broadcast traffic.** The scan follows no packet to those addresses, so firewalld's DHCPv6 opening appears in its list and nowhere else, and DHCP is not judged.
- **firewalld's rich rules, forward ports and source ports** are not read into the "firewalld says" column, and the report notes it. The verdict on each port does not depend on that column: it comes from the loaded rules.

A rule Seaward has no model for is never skipped silently. It makes the port undecided and is named. Seaward is a model: confirm anything that matters with a real connection from outside.

## FAQ

**Does it change anything on my server?**
No. It runs listing commands and reads their output. It adds no rule, opens no port and puts no packet on the network.

**Is it a port scanner?**
No. A scanner sends packets and reports what answered. Seaward sends nothing: it reads the rules and works out what would answer, from anywhere, and why. It cannot see a firewall in front of the machine, which a scan from outside can.

**Does it fix the Docker and ufw problem?**
It shows it, with the rule. The fix is yours to choose. Publish the port on this machine only (`-p 127.0.0.1:5432:5432`) and put a proxy in front. Or add your own rules to the `DOCKER-USER` chain, which Docker leaves alone; a rule there sees the packet after its destination was rewritten, so match the port it first arrived on with conntrack (`-m conntrack --ctorigdstport 5432`), not with `--dport`. The sample "shop-1, fixed" is the same server after the first of those, with an unused rpcbind and a rule for a port nothing listens on cleared away as well: four ports can be reached, ufw allows all four, and the three container ports answer this machine only.

**Why does it need root?**
The kernel shows its packet rules to root only. Without root Seaward lists what is listening, says the rules could not be read and decides nothing.

## Contributing

Issues and pull requests are welcome. A new case is best sent as a scenario file in `internal/lab/scenarios/`, where the kernel settles it. `make verify` is what CI will run on it first. [CONTRIBUTING.md](CONTRIBUTING.md) has the rest: what you need, where things are, how the tests are organised and what a change needs before it is merged.

## Security, changelog, licence

[SECURITY.md](SECURITY.md) has the threat model, what a snapshot holds and how to report a problem. [CHANGELOG.md](CHANGELOG.md) has every release. The licence is [MIT](LICENSE).

Made by Ali Husain: [gallowforge.dev](https://gallowforge.dev)

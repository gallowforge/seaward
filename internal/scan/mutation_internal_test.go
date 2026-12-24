package scan

import (
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/gallowforge/seaward/internal/engine"
	"github.com/gallowforge/seaward/internal/host"
	"github.com/gallowforge/seaward/internal/rules"
)

// Each test in this file holds a line that a mutation run showed could be changed without any
// test of this package noticing. docs/mutation-testing.md has the run.

func TestSplittingAWordThatIsTooLong(t *testing.T) {
	for _, c := range []struct {
		word  string
		width int
		want  []string
	}{
		{"abcd", 4, []string{"abcd"}},
		{"abcde", 4, []string{"abcd", "e"}},
		// It breaks after the last mark in the second half of the room, not one before that.
		{"abc:defghijkl", 8, []string{"abc:defg", "hijkl"}},
		{"abcd:efghijkl", 8, []string{"abcd:", "efghijkl"}},
	} {
		if got := splitWord(c.word, c.width); !reflect.DeepEqual(got, c.want) {
			t.Errorf("splitWord(%q, %d) = %q, want %q", c.word, c.width, got, c.want)
		}
	}
}

func TestTheImageInAContainersName(t *testing.T) {
	for in, want := range map[string]string{
		"container db (postgres:16)": "container db",
		"sshd (the daemon)":          "sshd (the daemon)",
		"container db (postgres":     "container db (postgres",
		"container db":               "container db",
		" (container db)":            " (container db)",
	} {
		if got := noImage(in); got != want {
			t.Errorf("noImage(%q) = %q, want %q", in, got, want)
		}
	}
}

// A paragraph does not end on one stray word when the word before it can come down with it and
// the two still fit the line, to the last column.
func TestTheLastWordOfAParagraph(t *testing.T) {
	got := fill("aaa bbb ccccccccccccc dddddddddd", 24)
	if want := []string{"aaa bbb", "ccccccccccccc dddddddddd"}; !reflect.DeepEqual(got, want) {
		t.Errorf("two words that fill the line exactly: %q, want %q", got, want)
	}
	got = fill("aaa bbb ccccccccccccc ddddddddddd", 24)
	if want := []string{"aaa bbb ccccccccccccc", "ddddddddddd"}; !reflect.DeepEqual(got, want) {
		t.Errorf("two words that are one column too long: %q, want %q", got, want)
	}
}

func TestWhereARuleBreaks(t *testing.T) {
	const chain = "-A ABCDEFGHIJKLMNOPQ" // twenty columns of the twenty-four
	// An option goes to the next line with what belongs to it. A word that only starts with a
	// hyphen is no option and stays where it fits.
	for _, opt := range []string{"-a", "-z", "-A", "-Z", "--"} {
		got := wrapRule(chain+" "+opt+" ARGS", 24)
		if want := []string{chain, opt + " ARGS"}; !reflect.DeepEqual(got, want) {
			t.Errorf("the option %s: %q, want %q", opt, got, want)
		}
	}
	for _, word := range []string{"-5", "-_", "-{", "-@", "-[", "-`", "-"} {
		got := wrapRule(chain+" "+word+" ARGS", 24)
		if want := []string{chain + " " + word, "ARGS"}; !reflect.DeepEqual(got, want) {
			t.Errorf("the word %s: %q, want %q", word, got, want)
		}
	}
	for _, c := range []struct {
		rule string
		want []string
	}{
		// a line filled to its last column
		{"-A ABCDEFGHIJKLM -j ACCE", []string{"-A ABCDEFGHIJKLM -j ACCE"}},
		{"-A ABCDEFGHIJKLM -j ACCEP", []string{"-A ABCDEFGHIJKLM", "-j ACCEP"}},
		// "!" belongs to the option after it, and to nothing when no option follows
		{"-A ABCDEFGHIJKLMN ! -i eth0", []string{"-A ABCDEFGHIJKLMN", "! -i eth0"}},
		{chain + " ! zzzz", []string{chain + " !", "zzzz"}},
		{"-A INPUT !", []string{"-A INPUT !"}},
	} {
		if got := wrapRule(c.rule, 24); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q: %q, want %q", c.rule, got, c.want)
		}
	}
}

func head(more Report) *Report {
	more.Host, more.Headline, more.Caveat = "box", "Nothing to see.", "Read from the rules."
	return &more
}

func TestLabelsOfWhatWasNotSeen(t *testing.T) {
	for _, c := range []struct {
		r    Report
		want string
	}{
		{Report{Unread: []string{"The rules were not read."}}, "\nnot read  The rules were not read.\n"},
		{Report{Partial: []string{"Some senders were not asked."}}, "\nnot asked  Some senders were not asked.\n"},
		{Report{Unfollowed: []string{"A chain was not followed."}}, "\nnot followed  A chain was not followed.\n"},
		{Report{Frontend: &Frontend{Tool: "firewalld", Allows: []string{"22/tcp"}}}, "\nfirewalld's list  22/tcp\n"},
		{Report{Frontend: &Frontend{Tool: "ufw", Allows: []string{"22/tcp"}}}, "\nufw's list  22/tcp\n"},
	} {
		if got := Text(head(c.r), TextOptions{Width: 80}); !strings.Contains(got, c.want) {
			t.Errorf("no line %q in:\n%s", c.want, got)
		}
	}
}

// An undecided port takes one line in the table when everything it hangs on was already said at
// the top of the report. Any other undecided port, and every exposed one, is written out in full.
func TestWhichPortsAreWrittenOutInFull(t *testing.T) {
	const said = "The chain x was not followed."
	undecided := func(why string, unknowns ...string) Port {
		return Port{Proto: "tcp", Port: 22, Finding: Undecided, Title: "Nobody knows.", Why: why,
			Cells: []Cell{{Class: "open", Unknowns: []string{"something a packet that got through passed"}}, {Class: "undecided", Unknowns: unknowns}}}
	}
	for _, c := range []struct {
		name string
		port Port
		full bool
	}{
		{"its one reason was said", undecided("Another sentence.", "the chain x was not followed"), false},
		{"its why was said", undecided(said), false},
		{"it hangs on nothing that is named", undecided("Another sentence."), true},
		{"one of its reasons was not said", undecided("Another sentence.", "the chain x was not followed", "the set y was not read"), true},
		{"exposed, with a why that was said", Port{Proto: "tcp", Port: 22, Finding: Exposed, Title: "Anyone reaches it.", Why: said}, true},
		{"open", Port{Proto: "tcp", Port: 22, Finding: Open, Title: "Anyone reaches it."}, false},
	} {
		out := Text(head(Report{Unfollowed: []string{said}, Ports: []Port{c.port}}), TextOptions{Width: 80})
		block := strings.Contains(out, "\n"+strings.ToUpper(c.port.Finding)+"  tcp 22\n")
		table := strings.Contains(out, "REACHED BY")
		if block != c.full || table == c.full {
			t.Errorf("%s: written out in full %v, in the table %v:\n%s", c.name, block, table, out)
		}
	}
}

func TestTheCommandAtTheFoot(t *testing.T) {
	const lead = "To follow a packet rule by rule:"
	ports := []Port{{Proto: "tcp", Port: 22, Finding: Open, Title: "Anyone reaches it."}}
	fits := strings.Repeat("x", 60-len(lead)-1)
	for _, c := range []struct {
		name  string
		ports []Port
		hint  string
		want  string // how the report ends; "" for no command at all
	}{
		{"it fills the line", ports, fits, "\n" + lead + " " + fits + "\n"},
		{"one column too long", ports, fits + "x", "\n" + lead + "\n  " + fits + "x\n"},
		{"the port is filled in", ports, "why PORT", "\n" + lead + " why 22\n"},
		{"no ports", nil, "why PORT", ""},
		{"no command", ports, "", ""},
	} {
		out := Text(head(Report{Ports: c.ports}), TextOptions{Width: 60, Hint: c.hint})
		if c.want == "" {
			if strings.Contains(out, lead) || !strings.HasSuffix(out, "Read from the rules.\n") {
				t.Errorf("%s: the report does not end with its caveat:\n%s", c.name, out)
			}
		} else if !strings.HasSuffix(out, c.want) {
			t.Errorf("%s: the report does not end in %q:\n%s", c.name, c.want, out)
		}
	}
}

// The table of quiet ports keeps the image of a container and what the firewall tool says on the
// port's own line for as long as the line fits, to the last column. One column over, the image
// goes first.
func TestTheTableAtTheEdgeOfTheTerminal(t *testing.T) {
	row := func(service string) string {
		p := Port{Proto: "tcp", Port: 80, Finding: Open, Title: "Anyone reaches it.", Service: service, Reach: "anyone", Stated: "allowed"}
		out := Text(head(Report{Frontend: &Frontend{Tool: "ufw"}, Ports: []Port{p}}), TextOptions{Width: 60})
		for _, ln := range strings.Split(out, "\n") {
			if strings.HasPrefix(ln, "  open  tcp 80") {
				return ln
			}
		}
		t.Fatalf("no row for the port in:\n%s", out)
		return ""
	}
	if got, want := row("container db (redis:7)"), "  open  tcp 80  container db (redis:7)  anyone      allowed"; got != want {
		t.Errorf("a row of exactly 60 columns:\n got  %q\n want %q", got, want)
	}
	if got, want := row("container db (redis:77)"), "  open  tcp 80  container db  anyone      allowed"; got != want {
		t.Errorf("a row of 61 columns:\n got  %q\n want %q", got, want)
	}
	// With no quiet port there is no table.
	out := Text(head(Report{Ports: []Port{{Proto: "tcp", Port: 80, Finding: Exposed, Title: "Anyone reaches it."}}}), TextOptions{Width: 60})
	if strings.Contains(out, "REACHED BY") {
		t.Errorf("a table with no port in it:\n%s", out)
	}
}

func TestHowAPacketsEndIsShown(t *testing.T) {
	yes, no := true, false
	const red, green, yellow, dim = "\x1b[1;31m", "\x1b[32m", "\x1b[33m", "\x1b[2m"
	for _, c := range []struct {
		class, otherwise string
		allowed          *bool
		want             string
	}{
		{"undecided", "", nil, yellow + "not decided"},
		{"open", "", &no, red + "gets through"},
		{"forwarded", "", &no, red + "passed on"},
		{"filtered", "", &no, dim + "dropped"},
		{"open", "", nil, green + "gets through"},
		{"open", "", &yes, green + "gets through"},
		{"forwarded", "", nil, green + "passed on"},
		{"closed", "", nil, dim + "no listener"},
		{"rejected", "", &yes, dim + "refused"},
		{"undecided", "closed", nil, dim + "no listener"},
		{"undecided", "rejected", nil, dim + "refused"},
		{"undecided", "filtered", nil, yellow + "not decided"},
	} {
		cell := Cell{Src: "198.51.100.7", Dst: "203.0.113.10", Class: c.class, Otherwise: c.otherwise, Allowed: c.allowed}
		out := TraceText("tcp", 22, []Cell{cell}, TextOptions{Color: true, Width: 100})
		if !strings.Contains(out, "\n"+c.want+"\x1b[0m") {
			t.Errorf("%s, otherwise %q, allowed %v: no label %q in %q", c.class, c.otherwise, c.allowed, c.want, out)
		}
	}

	// A packet with no steps to show is its one line and nothing after it.
	out := TraceText("tcp", 22, []Cell{{Src: "198.51.100.7", Dst: "203.0.113.10", Class: "closed"}}, TextOptions{Width: 100})
	if want := "tcp 22\n\nno listener   198.51.100.7 -> 203.0.113.10\n"; out != want {
		t.Errorf("a packet with no steps:\n got  %q\n want %q", out, want)
	}

	for _, c := range []struct {
		name string
		cell Cell
		want string // "" when the packet could end one way only
	}{
		{"two ways", Cell{Class: "undecided", Possible: []string{"open", "filtered"}}, "\n  It could end either way: gets through, or dropped.\n"},
		{"two ways, neither through", Cell{Class: "undecided", Otherwise: "closed", Possible: []string{"closed", "rejected"}},
			"\n  It does not get through either way: no listener, or refused.\n"},
		{"one way", Cell{Class: "undecided", Possible: []string{"closed"}}, ""},
	} {
		out := TraceText("tcp", 22, []Cell{c.cell}, TextOptions{Width: 100})
		if c.want == "" && strings.Contains(out, "either way") || !strings.Contains(out, c.want) {
			t.Errorf("%s: want %q in:\n%s", c.name, c.want, out)
		}
	}

	// What a packet hangs on is listed, except the one thing that is its reason already.
	const why = "The chain x was not followed."
	out = TraceText("tcp", 22, []Cell{{Class: "undecided", Why: why, Unknowns: []string{"the chain x was not followed", "the set y was not read"}}}, TextOptions{Width: 100})
	if strings.Count(out, "hangs on") != 1 || !strings.Contains(out, "\n  hangs on  the set y was not read\n") {
		t.Errorf("a packet that hangs on its reason and one thing more:\n%s", out)
	}
}

// The steps of a packet's path: the ones that settle it are marked and bold, a jump is dim, a
// rule that only passes it on is plain with its text plain, and everything else has its text dim.
func TestTheStepsOfAPath(t *testing.T) {
	steps := []Step{
		{Kind: "jump", Hook: "input", Table: "filter", Chain: "INPUT", Rule: "-j ufw", Effect: "jump to ufw"},
		{Kind: "rule", Hook: "input", Table: "filter", Chain: "ufw", Rule: "-p tcp", Effect: "no verdict"},
		{Kind: "rule", Hook: "input", Table: "filter", Chain: "ufw", Rule: "-j DNAT", Effect: "destination becomes 192.0.2.2:80"},
		{Kind: "policy", Hook: "input", Table: "filter", Chain: "INPUT", Effect: "policy accept"},
		{Kind: "route", Effect: "delivered", Rule: "a route"},
		{Kind: "rule", Hook: "input", Family: "ip6", Table: "filter", Chain: "INPUT", Rule: "-j DROP", Effect: "drop", Decisive: true},
	}
	const b, d, p, off = "\x1b[1m", "\x1b[2m", "\x1b[m", "\x1b[0m"
	want := strings.Join([]string{
		b + "tcp 22" + off,
		"",
		d + "dropped" + off + "       198.51.100.7 -> 203.0.113.10",
		"",
		d + "  1  " + off + d + "input  filter INPUT      jump to ufw" + off,
		"            " + d + "-j ufw" + off,
		d + "  2  " + off + p + "input  filter ufw        no verdict" + off,
		"            " + p + "-p tcp" + off,
		d + "> 3  " + off + b + "input  filter ufw        destination becomes 192.0.2.2:80" + off,
		"            " + p + "-j DNAT" + off,
		d + "  4  " + off + p + "input  filter INPUT      policy accept" + off,
		d + "  5  " + off + p + "                         delivered" + off,
		"            " + d + "a route" + off,
		d + "> 6  " + off + b + "input  ip6 filter INPUT  drop" + off,
		"            " + p + "-j DROP" + off,
		"",
	}, "\n")
	out := TraceText("tcp", 22, []Cell{{Src: "198.51.100.7", Dst: "203.0.113.10", Class: "filtered", Steps: steps}}, TextOptions{Color: true, Width: 100})
	if out != want {
		t.Errorf("the path:\n got  %q\n want %q", strings.Split(out, "\n"), strings.Split(want, "\n"))
	}
}

func TestWhereTheEffectOfAStepGoes(t *testing.T) {
	path := func(steps ...Step) string {
		return TraceText("tcp", 22, []Cell{{Src: "198.51.100.7", Dst: "203.0.113.10", Class: "open", Steps: steps}}, TextOptions{Width: 60})
	}
	rule := Step{Kind: "rule", Hook: "input", Table: "filter", Chain: "INPUT", Effect: "accept"}
	// A step outside any chain stands in the column of the others while it fits there, to the
	// last column; after that it takes the chain's column as well.
	fits := strings.Repeat("x", 34)
	if out, want := path(rule, Step{Kind: "route", Effect: fits}), "\n  2  "+strings.Repeat(" ", 21)+fits+"\n"; !strings.Contains(out, want) {
		t.Errorf("an effect that fills the line: no %q in\n%s", want, out)
	}
	if out, want := path(rule, Step{Kind: "route", Effect: fits + "x"}), "\n  2  "+strings.Repeat(" ", 7)+fits+"x\n"; !strings.Contains(out, want) {
		t.Errorf("an effect one column too long: no %q in\n%s", want, out)
	}
	// Beside a chain, an effect is wrapped as long as 24 columns are left for it.
	const effect = "aaaa bbbb cccc dddd eeee ffff"
	out := path(Step{Kind: "rule", Hook: "prerouting", Table: "nat", Chain: "ABCDEFGHIJKLM", Effect: effect})
	if want := "\n  1  prerouting  nat ABCDEFGHIJKLM  aaaa bbbb cccc dddd\n" + strings.Repeat(" ", 36) + "eeee ffff\n"; !strings.Contains(out, want) {
		t.Errorf("24 columns beside the chain: no %q in\n%s", want, out)
	}
	out = path(Step{Kind: "rule", Hook: "prerouting", Table: "nat", Chain: "ABCDEFGHIJKLMN", Effect: effect})
	if want := "  prerouting  nat ABCDEFGHIJKLMN\n" + strings.Repeat(" ", 17) + effect + "\n"; !strings.Contains(out, want) {
		t.Errorf("23 columns beside the chain: no %q in\n%s", want, out)
	}
}

// placesOf lists where packets come from on a machine: each place, what it is called, and the
// address families it is asked about.
func placesOf(h *host.Host, rs *rules.Ruleset) []string {
	var out []string
	for _, v := range newBuilder(rs, h).vantages() {
		fam := ""
		for _, s := range v.sides {
			fam += map[bool]string{false: " v4", true: " v6"}[s.v6]
			if len(s.classes) == 0 || len(s.dsts) == 0 {
				fam += " (nobody)"
			}
		}
		out = append(out, v.ID+" = "+v.Label+" / "+v.Short+":"+fam)
	}
	return out
}

func pfx(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range s {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

// Only an interface that is up and leads outside is a place packets come from: not one that is
// down, not one end of a pair, not the bridge a container hangs on, whatever they are called.
func TestWhichInterfacesFaceOutward(t *testing.T) {
	h := &host.Host{
		Interfaces: []host.Interface{
			{Name: "lo", Up: true, Loopback: true, Addrs: pfx("127.0.0.1/8", "::1/128", "fd00::1/128")},
			{Name: "eth0", Up: true, Addrs: pfx("192.168.1.5/24", "192.168.1.77/32", "fe80::5/64")},
			{Name: "eth2", Addrs: pfx("10.5.0.1/24")},
			{Name: "peer0", Kind: "veth", Up: true, Addrs: pfx("10.6.0.1/24")},
			{Name: "lxcbr0", Up: true, Addrs: pfx("10.9.0.1/24")},
		},
		Routes: []host.Route{
			{Dst: netip.MustParsePrefix("0.0.0.0/0"), Dev: "eth0", Gateway: addr("192.168.1.1")},
			{Dst: netip.MustParsePrefix("::/0"), Dev: "eth0", Gateway: addr("fe80::1")},
			{Dst: netip.MustParsePrefix("192.168.1.0/24"), Dev: "eth0"},
			{Dst: netip.MustParsePrefix("10.5.0.0/24"), Dev: "eth2"},
			{Dst: netip.MustParsePrefix("10.6.0.0/24"), Dev: "peer0"},
			{Dst: netip.MustParsePrefix("10.9.0.0/24"), Dev: "lxcbr0"},
		},
		Docker: &host.Docker{Containers: []host.Container{{Name: "web", Networks: []host.ContainerNet{
			{Network: "lxc", Addr: addr("10.9.0.5"), Addr6: addr("fd00:9::5")},
		}}}},
	}
	// One address of the two has a network around it, and only that network is named. Over IPv6
	// the interface holds nothing a packet from far away could be sent to, so nobody is asked.
	want := []string{
		"outside = outside the local network / outside: v4",
		"lan:eth0 = the local network on eth0 (192.168.1.0/24) / LAN eth0: v4",
	}
	if got := placesOf(h, nil); !reflect.DeepEqual(got, want) {
		t.Errorf("places:\n got  %q\n want %q", got, want)
	}
}

// A place nobody can send from is no place: the internet behind a card no route leads out of, the
// network of an address that has none. A tunnel is where its peers are and never the wide world,
// and a second way out is told from the first by its interface.
func TestPlacesWithNobodyInThem(t *testing.T) {
	h := box()
	h.Interfaces = append(h.Interfaces,
		host.Interface{Name: "eth2", Up: true, Addrs: pfx("192.0.2.5/32")},
		host.Interface{Name: "wg0", Up: true, Addrs: pfx("10.8.0.1/24")})
	h.Routes = append(h.Routes, host.Route{Dst: netip.MustParsePrefix("172.16.0.0/12"), Dev: "wg0"})
	want := []string{
		"internet = the internet / internet: v4 v6",
		"lan:eth0 = the local network on eth0 (203.0.113.0/24, 2001:db8:1::/64) / LAN eth0: v4 v6",
		"lan:eth1 = the local network on eth1 (192.0.2.128/25) / LAN eth1: v4",
		"vpn:wg0 = VPN peers on wg0 / VPN wg0: v4",
	}
	if got := placesOf(h, nil); !reflect.DeepEqual(got, want) {
		t.Errorf("places:\n got  %q\n want %q", got, want)
	}
	// With a route out of the second card, there are two ways in from the internet.
	h.Routes = append(h.Routes, host.Route{Dst: netip.MustParsePrefix("198.18.0.0/15"), Dev: "eth1", Gateway: addr("192.0.2.130")})
	want = append([]string{want[0], "internet:eth1 = the internet (eth1) / internet eth1: v4"}, want[1:]...)
	if got := placesOf(h, nil); !reflect.DeepEqual(got, want) {
		t.Errorf("places with two ways out:\n got  %q\n want %q", got, want)
	}
}

// The ceiling on senders is noted on the place it was reached from, and on no other.
func TestWhereTheCeilingWasReached(t *testing.T) {
	h := &host.Host{
		Interfaces: []host.Interface{{Name: "eth0", Up: true, Addrs: pfx("10.200.0.1/8")}},
		Routes: []host.Route{
			{Dst: netip.MustParsePrefix("0.0.0.0/0"), Dev: "eth0", Gateway: addr("10.200.0.254")},
			{Dst: netip.MustParsePrefix("10.0.0.0/8"), Dev: "eth0"},
		},
	}
	var exprs []rules.Expr
	for i := 0; i < maxClasses+50; i++ {
		exprs = append(exprs, rules.Eq(rules.FSaddr, rules.Pfx(netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1}), 32))))
	}
	var got []string
	for _, v := range newBuilder(inputRules(exprs...), h).vantages() {
		got = append(got, v.ID+map[bool]string{true: " cut"}[v.cut])
	}
	if want := []string{"outside", "lan:eth0 cut"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// sendersOf is the senders asked about from one place, each with what it is called.
func sendersOf(b *builder, iface, scope string, v6 bool, nets []netip.Prefix, own ...netip.Addr) []string {
	var out []string
	cl, _ := b.classes(iface, scope, v6, nets, own, own)
	for _, c := range cl {
		out = append(out, c.label+" = "+c.addr.String())
	}
	return out
}

// On an IPv4 network the first and the last address are nobody's, so no sender stands there. A
// network of two addresses has neither (RFC 3021), and IPv6 has no such addresses at all.
func TestAddressesNoNeighbourHas(t *testing.T) {
	one := func(a string) rules.Atom { return rules.Pfx(netip.PrefixFrom(addr(a), addr(a).BitLen())) }
	b := newBuilder(inputRules(rules.Eq(rules.FSaddr, one("203.0.113.0"), one("203.0.113.50"), one("203.0.113.255"))), box())
	want := []string{"anyone on the local network = 203.0.113.11", "203.0.113.50 = 203.0.113.50"}
	if got := sendersOf(b, "eth0", "lan", false, nets4, own4...); !reflect.DeepEqual(got, want) {
		t.Errorf("a network of 256: %q, want %q", got, want)
	}
	b = newBuilder(nil, box())
	want = []string{"anyone on the local network = 192.0.2.1"}
	if got := sendersOf(b, "eth0", "lan", false, pfx("192.0.2.0/31"), addr("192.0.2.0")); !reflect.DeepEqual(got, want) {
		t.Errorf("a network of two: %q, want %q", got, want)
	}
	b = newBuilder(inputRules(rules.Eq(rules.FSaddr, one("2001:db8:1::"))), box())
	want = []string{"anyone on the local network = 2001:db8:1::11", "2001:db8:1:: = 2001:db8:1::"}
	if got := sendersOf(b, "eth0", "lan", true, nets6, own6...); !reflect.DeepEqual(got, want) {
		t.Errorf("over IPv6: %q, want %q", got, want)
	}
	// Not even on an IPv6 network as large as an IPv4 one can be.
	b = newBuilder(inputRules(rules.Eq(rules.FSaddr, one("2001:db8::"))), box())
	want = []string{"anyone on the local network = 2001:db8:1::11", "2001:db8:: = 2001:db8::"}
	if got := sendersOf(b, "eth0", "lan", true, pfx("2001:db8::/29"), own6...); !reflect.DeepEqual(got, want) {
		t.Errorf("over IPv6, a /29: %q, want %q", got, want)
	}
}

// A peer of a tunnel is whoever is on the tunnel's network, routed there by the main table or
// not; an address from elsewhere is one only when the tunnel has no network to go by, or when a
// route sends it that way.
func TestWhoIsAPeerOfATunnel(t *testing.T) {
	far := rules.Eq(rules.FSaddr, rules.Pfx(netip.MustParsePrefix("198.51.100.50/32")))
	routed := rules.Eq(rules.FSaddr, rules.Pfx(netip.MustParsePrefix("172.16.0.9/32")))
	h := box()
	h.Routes = append(h.Routes, host.Route{Dst: netip.MustParsePrefix("172.16.0.0/12"), Dev: "wg0"})
	b := newBuilder(inputRules(far, routed), h)
	want := []string{"any VPN peer = 10.8.0.2", "172.16.0.9 = 172.16.0.9"}
	if got := sendersOf(b, "wg0", "vpn", false, pfx("10.8.0.0/24"), addr("10.8.0.1")); !reflect.DeepEqual(got, want) {
		t.Errorf("a tunnel with a network: %q, want %q", got, want)
	}
	want = []string{"any VPN peer = 100.64.0.6", "172.16.0.9 = 172.16.0.9", "198.51.100.50 = 198.51.100.50"}
	if got := sendersOf(b, "tailscale0", "vpn", false, nil, addr("100.64.0.5")); !reflect.DeepEqual(got, want) {
		t.Errorf("a tunnel with none: %q, want %q", got, want)
	}
}

// A sender two rules single out is called by the narrower of the two, whichever comes first.
func TestTheNarrowestNameOfASender(t *testing.T) {
	b := newBuilder(inputRules(
		rules.Eq(rules.FSaddr, rules.Pfx(netip.MustParsePrefix("198.51.100.0/25"))),
		rules.Eq(rules.FSaddr, rules.Pfx(netip.MustParsePrefix("198.51.100.0/24"))),
	), box())
	want := []string{"anyone = 192.0.2.7", "198.51.100.0/24 = 198.51.100.128", "198.51.100.0/25 = 198.51.100.7"}
	if got := sendersOf(b, "eth0", "world", false, nets4, own4...); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestRangesThatShareAnEnd(t *testing.T) {
	for _, c := range []struct {
		name string
		iv   []ival
		a    string
		want string
	}{
		{"neither inside the other", []ival{span("192.0.2.10", "192.0.2.20"), span("192.0.2.15", "192.0.2.30")}, "192.0.2.17", "192.0.2.10 to 192.0.2.20"},
		{"the same start", []ival{span("192.0.2.10", "192.0.2.30"), span("192.0.2.10", "192.0.2.20")}, "192.0.2.15", "192.0.2.10 to 192.0.2.20"},
		{"the same end", []ival{span("192.0.2.10", "192.0.2.30"), span("192.0.2.15", "192.0.2.30")}, "192.0.2.20", "192.0.2.15 to 192.0.2.30"},
		{"one address at the end of a range", []ival{span("192.0.2.10", "192.0.2.20"), span("192.0.2.20")}, "192.0.2.20", "192.0.2.20"},
	} {
		p := newPred("", c.iv)
		if v, ok := p.find(addr(c.a)); !ok || v.String() != c.want {
			t.Errorf("%s: find(%s) = %v %v, want %s", c.name, c.a, v, ok, c.want)
		}
	}
	// A range that is none holds no address and is dropped: no ends at all, or one end in each family.
	if p := newPred("", []ival{{}, {addr("10.0.0.1"), addr("2001:db8::1")}}); len(p.iv) != 0 || len(p.groups) != 0 {
		t.Errorf("ranges that are none were kept: %v", p.iv)
	}
}

func TestTheRangeOfAnAtom(t *testing.T) {
	rng := func(lo, hi string) rules.Atom {
		return rules.Atom{Kind: rules.AtomRange, AddrLo: addr(lo), AddrHi: addr(hi)}
	}
	for _, c := range []struct {
		a    rules.Atom
		want string
	}{
		{rules.Pfx(netip.MustParsePrefix("10.0.0.0/8")), "10.0.0.0/8"},
		{rules.Pfx(netip.MustParsePrefix("0.0.0.0/0")), ""}, // everyone: tells nobody apart
		{rules.Atom{Kind: rules.AtomPrefix}, ""},
		{rng("10.0.0.1", "10.0.0.9"), "10.0.0.1 to 10.0.0.9"},
		{rng("10.0.0.9", "10.0.0.9"), "10.0.0.9"},
		{rng("10.0.0.9", "10.0.0.1"), ""},
	} {
		v, ok := atomIval(c.a)
		if got := map[bool]string{true: v.String()}[ok]; got != c.want {
			t.Errorf("atomIval(%+v) = %q, want %q", c.a, got, c.want)
		}
	}
}

// Only the sender's address tells senders apart: not another field of the same key, not an
// element too short to have one, and not a line of the firewall manager that is for everyone.
func TestWhatTellsSendersApart(t *testing.T) {
	nine := rules.Pfx(netip.MustParsePrefix("198.51.100.9/32"))
	port := rules.Num(22)
	h := box()
	h.Frontend = &host.Frontend{Tool: "ufw", Active: true, DefaultIncoming: "deny", Rules: []host.FrontendRule{
		{Action: "allow", Proto: "tcp", PortLo: 22, PortHi: 22},
		{Action: "allow", Proto: "tcp", PortLo: 22, PortHi: 22, From: netip.MustParsePrefix("0.0.0.0/0")},
		{Action: "allow", Proto: "tcp", PortLo: 22, PortHi: 22, From: netip.MustParsePrefix("10.0.0.0/8")},
	}}
	b := newBuilder(inputRules(
		&rules.Match{Key: []rules.Field{{Name: rules.FDport}, {Name: rules.FDaddr}}, Values: &rules.Set{Elems: []rules.Elem{{port, nine}}}},
		&rules.Match{Key: []rules.Field{{Name: rules.FDport}, {Name: rules.FSaddr}}, Values: &rules.Set{Elems: []rules.Elem{{port}}}},
	), h)
	var got []string
	for _, p := range b.preds {
		for _, v := range p.iv {
			got = append(got, v.String())
		}
	}
	if want := []string{"10.0.0.0/8"}; !reflect.DeepEqual(got, want) || len(b.preds) != 1 {
		t.Errorf("%d predicates %q, want %q", len(b.preds), got, want)
	}
}

func TestPortRangesInsideEachOther(t *testing.T) {
	if got, want := ports([][2]uint16{{5, 9}, {1, 100}, {1, 3}}), (portSet{{1, 100}}); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// An element that says nothing of a field narrows nothing by it: one too short to have the
// field, and one that takes any protocol.
func TestElementsThatLeaveAFieldOut(t *testing.T) {
	all := way{tcp: true, udp: true, ports: allPorts}
	net := rules.Pfx(netip.MustParsePrefix("198.51.100.0/24"))
	for _, c := range []struct {
		name string
		key  []rules.FieldName
		el   rules.Elem
		want way
	}{
		{"no port", []rules.FieldName{rules.FSaddr, rules.FDport}, rules.Elem{net}, all},
		{"no protocol", []rules.FieldName{rules.FDport, rules.FL4Proto}, rules.Elem{rules.Num(22)}, way{tcp: true, udp: true, ports: portSet{{22, 22}}}},
		{"any protocol", []rules.FieldName{rules.FL4Proto}, rules.Elem{{}}, all},
	} {
		var key []rules.Field
		for _, f := range c.key {
			key = append(key, rules.Field{Name: f})
		}
		if got := narrowBy(all, key, []rules.Elem{c.el}); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestVerdictMapsOnTheWay(t *testing.T) {
	byPort := func(ref string, entries ...rules.VmapEntry) *rules.VerdictMap {
		return &rules.VerdictMap{Key: []rules.Field{{Name: rules.FDport}}, SetRef: ref, Entries: entries}
	}
	entry := func(port uint32, chain string) rules.VmapEntry {
		return rules.VmapEntry{Key: rules.Elem{rules.Num(port)}, Verdict: rules.Verdict{Kind: rules.Jump, Chain: chain}}
	}
	// A named map that lists more elements than verdicts: the ones with a verdict are followed.
	sets := map[string]*rules.Set{"m": {
		Elems:    []rules.Elem{{rules.Num(80)}, {rules.Num(443)}},
		Verdicts: []rules.Verdict{{Kind: rules.Jump, Chain: "a"}},
	}}
	if got, lost := rewrittenIn(sets, natTable(hooked("pre", rules.HookPrerouting, when(byPort("m"))), plain("a", when(rewrite)))); got != "tcpudp 80" || lost {
		t.Errorf("a map with a verdict missing: %q (lost %v)", got, lost)
	}
	// An entry for a port the packet cannot have by then leads nowhere, and nothing is listed.
	b := &builder{rs: &rules.Ruleset{Tables: []*rules.Table{natTable(
		hooked("pre", rules.HookPrerouting, when(dports([2]uint32{80, 80}), byPort("", entry(22, "a")))), plain("a", when(rewrite)))}}}
	if ws, lost := b.rewritten(); len(ws) != 0 || lost {
		t.Errorf("an entry no packet reaches: %d ways (lost %v)", len(ws), lost)
	}
	// Chains that hand over through a map are as deep as chains that jump.
	deep := func(n int) *rules.Table {
		chains := []*rules.Chain{hooked("pre", rules.HookPrerouting, when(byPort("", entry(80, "c1"))))}
		for i := 1; i < n; i++ {
			chains = append(chains, plain(fmt.Sprintf("c%d", i), when(byPort("", entry(80, fmt.Sprintf("c%d", i+1))))))
		}
		return natTable(append(chains, plain(fmt.Sprintf("c%d", n), when(rewrite)))...)
	}
	if got, lost := rewrittenIn(nil, deep(rewriteDepth)); got != "tcpudp 80" || lost {
		t.Errorf("%d chains deep through maps: %q (lost %v)", rewriteDepth, got, lost)
	}
	if _, lost := rewrittenIn(nil, deep(rewriteDepth+1)); !lost {
		t.Errorf("%d chains deep through maps: the search did not say it gave up", rewriteDepth+1)
	}
}

// The search follows jumps exactly as deep as the engine does, and looks at exactly as many
// rules as it says.
func TestTheSearchAtItsLimits(t *testing.T) {
	deep := func(n int) *rules.Table {
		chains := []*rules.Chain{hooked("pre", rules.HookPrerouting, when(to(rules.Jump, "c1")))}
		for i := 1; i < n; i++ {
			chains = append(chains, plain(fmt.Sprintf("c%d", i), when(to(rules.Jump, fmt.Sprintf("c%d", i+1)))))
		}
		return natTable(append(chains, plain(fmt.Sprintf("c%d", n), when(rewrite)))...)
	}
	if got, lost := rewrittenIn(nil, deep(rewriteDepth)); got != "tcpudp 1-65535" || lost {
		t.Errorf("%d chains deep: %q (lost %v)", rewriteDepth, got, lost)
	}
	if _, lost := rewrittenIn(nil, deep(rewriteDepth+1)); !lost {
		t.Errorf("%d chains deep: the search did not say it gave up", rewriteDepth+1)
	}
	long := func(n int) *rules.Table {
		idle := when()
		rs := make([]*rules.Rule, n)
		for i := range rs {
			rs[i] = idle
		}
		rs[n-1] = when(rewrite)
		return natTable(hooked("pre", rules.HookPrerouting, rs...))
	}
	if got, lost := rewrittenIn(nil, long(rewriteSteps)); got != "tcpudp 1-65535" || lost {
		t.Errorf("%d rules: %q (lost %v)", rewriteSteps, got, lost)
	}
	if _, lost := rewrittenIn(nil, long(rewriteSteps+1)); !lost {
		t.Errorf("%d rules: the search did not say it gave up", rewriteSteps+1)
	}
}

// A table that names a chain it does not have is gone through all the same.
func TestATableThatNamesAChainItDoesNotHave(t *testing.T) {
	tb := natTable(hooked("pre", rules.HookPrerouting, when(isTCP, rewrite)))
	tb.Order = []string{"gone", "pre"}
	if got, lost := rewrittenIn(nil, tb); got != "tcp 1-65535" || lost {
		t.Errorf("got %q (lost %v)", got, lost)
	}
}

// asked is the ports a scan of these rules on this machine asks about.
func asked(h *host.Host, tables ...*rules.Table) string {
	var out []string
	for _, k := range newBuilder(&rules.Ruleset{Tables: tables}, h).candidates() {
		out = append(out, k.String())
	}
	return strings.Join(out, ", ")
}

// managed is box with a firewall manager that says these lines and denies the rest.
func managed(h *host.Host, lines ...host.FrontendRule) *host.Host {
	h.Frontend = &host.Frontend{Tool: "ufw", Active: true, DefaultIncoming: "deny", Rules: lines}
	return h
}

func TestWhichPortsAreAskedAbout(t *testing.T) {
	net := rules.Pfx(netip.MustParsePrefix("198.51.100.0/24"))
	pre := func(xs ...rules.Expr) *rules.Table {
		return natTable(hooked("pre", rules.HookPrerouting, when(append(xs, rewrite)...)))
	}
	everyEnd := "tcp 1, udp 1, tcp 65535, udp 65535"
	for _, c := range []struct {
		name   string
		h      *host.Host
		tables []*rules.Table
		want   string
	}{
		// Only a tcp or udp socket of the machine itself, on a port that is one.
		{"listeners", &host.Host{Listeners: []host.Listener{
			{Proto: "sctp", Port: 9999}, {Proto: "tcp", Port: 0}, {Proto: "tcp", Port: 22}, {Proto: "udp", Port: 53, Netns: "web"},
		}}, nil, "tcp 22"},
		// An element too short to name a port narrows nothing: every port may be rewritten.
		{"a short element", &host.Host{}, []*rules.Table{pre(&rules.Match{
			Key:    []rules.Field{{Name: rules.FSaddr}, {Name: rules.FDport}},
			Values: &rules.Set{Elems: []rules.Elem{{net}, {net, rules.Num(8080)}}},
		})}, "tcp 1, udp 1, tcp 8080, udp 8080, tcp 8081, udp 8081, tcp 65535, udp 65535"},
		{"a set the snapshot does not have", &host.Host{}, []*rules.Table{pre(&rules.Match{Key: []rules.Field{{Name: rules.FDport}}, SetRef: "gone"})}, everyEnd},
		{"a line of the manager from port 0 on", managed(&host.Host{}, host.FrontendRule{Action: "allow", Proto: "udp", PortHi: 3}), nil, "udp 1, udp 2, udp 3"},
	} {
		if got := asked(c.h, c.tables...); got != c.want {
			t.Errorf("%s: asked %q, want %q", c.name, got, c.want)
		}
	}
}

// The ports where a long range is cut are the ends of everything that names a port, each a
// port there is, in order.
func TestWhereALongRangeIsCut(t *testing.T) {
	byPort := []rules.Field{{Name: rules.FDport}}
	h := managed(&host.Host{},
		host.FrontendRule{Action: "allow"},
		host.FrontendRule{Action: "allow", PortHi: 5},
		host.FrontendRule{Action: "allow", PortLo: 25, PortHi: 25})
	b := newBuilder(&rules.Ruleset{
		Sets: map[string]*rules.Set{"m": {Elems: []rules.Elem{{rules.Num(443)}}, Verdicts: []rules.Verdict{{Kind: rules.Accept}}}},
		Tables: []*rules.Table{natTable(hooked("pre", rules.HookPrerouting,
			when(rules.Eq(rules.FDport, rules.Num(80), rules.NumRange(1000, 2000), rules.Num(65535), rules.Num(70000))),
			when(&rules.Match{Key: []rules.Field{{Name: rules.FSaddr}, {Name: rules.FDport}}, Values: &rules.Set{Elems: []rules.Elem{{rules.Pfx(netip.MustParsePrefix("198.51.100.0/24"))}}}}),
			when(&rules.VerdictMap{Key: byPort, SetRef: "m"}),
			when(&rules.VerdictMap{Key: byPort, Entries: []rules.VmapEntry{{Key: rules.Elem{rules.Num(22)}, Verdict: rules.Verdict{Kind: rules.Accept}}}}),
		))},
	}, h)
	want := []uint16{6, 22, 23, 25, 26, 80, 81, 443, 444, 1000, 2001, 65535}
	if got := b.portBreaks(); !reflect.DeepEqual(got, want) {
		t.Errorf("cut at %v, want %v", got, want)
	}
}

func TestWhatTheManagersListAllows(t *testing.T) {
	tcp := func(port uint16) portKey { return portKey{"tcp", port} }
	src, dst := addr("198.51.100.7"), addr("203.0.113.10")
	for _, c := range []struct {
		name  string
		line  host.FrontendRule
		k     portKey
		iface string
		want  bool
	}{
		{"the other protocol", host.FrontendRule{Action: "allow", Proto: "udp", PortLo: 53, PortHi: 53}, tcp(53), "eth0", false},
		{"both protocols", host.FrontendRule{Action: "allow", PortLo: 53, PortHi: 53}, tcp(53), "eth0", true},
		{"every port for one network", host.FrontendRule{Action: "allow", From: netip.MustParsePrefix("198.51.100.0/24")}, tcp(53), "eth0", true},
		{"ports from 0 on", host.FrontendRule{Action: "allow", PortHi: 5}, tcp(80), "eth0", false},
		{"another interface", host.FrontendRule{Action: "allow", Proto: "tcp", PortLo: 53, PortHi: 53, Iface: "eth1"}, tcp(53), "eth0", false},
		{"its interface", host.FrontendRule{Action: "allow", Proto: "tcp", PortLo: 53, PortHi: 53, Iface: "eth1"}, tcp(53), "eth1", true},
	} {
		b := newBuilder(nil, managed(box(), c.line))
		if got := b.allowed(c.k, src, dst, c.iface); got != c.want {
			t.Errorf("%s: allowed %v, want %v", c.name, got, c.want)
		}
	}
}

func TestWhatTheManagerSaysOfAPort(t *testing.T) {
	ssh := host.FrontendRule{Proto: "tcp", PortLo: 22, PortHi: 22}
	with := func(r host.FrontendRule, change func(*host.FrontendRule)) host.FrontendRule {
		change(&r)
		return r
	}
	allow := func(r host.FrontendRule) host.FrontendRule { r.Action = "allow"; return r }
	deny := func(r host.FrontendRule) host.FrontendRule { r.Action = "deny"; return r }
	zone := func(iface string) func(*host.FrontendRule) {
		return func(r *host.FrontendRule) { r.Zone, r.Iface = "public", iface }
	}
	ten := netip.MustParsePrefix("10.0.0.0/8")
	for _, c := range []struct {
		name  string
		h     *host.Host
		port  uint16
		lines []host.FrontendRule
		want  string
	}{
		{"the other protocol", box(), 22, []host.FrontendRule{{Action: "allow", Proto: "udp", PortLo: 22, PortHi: 22}}, "not allowed"},
		{"a line about nothing in particular", box(), 22, []host.FrontendRule{{Action: "allow"}}, "not allowed"},
		{"ports from 0 on, inside", box(), 22, []host.FrontendRule{{Action: "allow", PortHi: 30}}, "allowed"},
		{"ports from 0 on, outside", box(), 80, []host.FrontendRule{{Action: "allow", PortHi: 30}}, "not allowed"},
		{"every port on an interface", box(), 22, []host.FrontendRule{{Action: "allow", Iface: "eth0"}}, "allowed only on eth0"},
		{"every port for a network", box(), 22, []host.FrontendRule{{Action: "allow", From: ten}}, "allowed only from 10.0.0.0/8"},
		{"from everyone, said out loud", box(), 22, []host.FrontendRule{allow(with(ssh, func(r *host.FrontendRule) { r.From = netip.MustParsePrefix("0.0.0.0/0") }))}, "allowed"},
		{"a zone that denies on every interface", box(), 22, []host.FrontendRule{deny(with(ssh, zone("eth0"))), deny(with(ssh, zone("eth1")))}, "not allowed"},
		{"a zone on a machine with no interface listed", &host.Host{}, 22, []host.FrontendRule{allow(with(ssh, zone("eth0")))}, "allowed only on eth0"},
		{"denied", box(), 22, []host.FrontendRule{deny(ssh)}, "denied"},
		{"denied after an opening for some", box(), 22, []host.FrontendRule{allow(with(ssh, func(r *host.FrontendRule) { r.From = ten })), deny(ssh)}, "allowed only from 10.0.0.0/8"},
		{"a rate limit", box(), 22, []host.FrontendRule{with(ssh, func(r *host.FrontendRule) { r.Action = "limit" })}, "allowed, with a rate limit"},
	} {
		b := newBuilder(nil, managed(c.h, c.lines...))
		if got := b.stated(portKey{"tcp", c.port}); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	// The list of openings: a range of ports, a zone that names no interface, one protocol, a
	// range from port 0 on, and "from everyone" said out loud.
	b := newBuilder(nil, managed(box(),
		host.FrontendRule{Action: "allow", Proto: "tcp", PortLo: 6000, PortHi: 6100},
		host.FrontendRule{Action: "allow", Proto: "tcp", PortLo: 22, PortHi: 22, Zone: "public"},
		host.FrontendRule{Action: "allow", Proto: "udp", From: ten},
		host.FrontendRule{Action: "allow", Proto: "udp", PortHi: 3},
		host.FrontendRule{Action: "allow", Proto: "tcp", PortLo: 25, PortHi: 25, From: netip.MustParsePrefix("0.0.0.0/0")},
		host.FrontendRule{Action: "deny", Proto: "tcp", PortLo: 23, PortHi: 23}))
	want := []string{"6000-6100/tcp", "22/tcp", "every port (udp) from 10.0.0.0/8", "0-3/udp", "25/tcp"}
	if got := b.allows(); !reflect.DeepEqual(got, want) {
		t.Errorf("openings: %q, want %q", got, want)
	}
	if everywhere(map[string]bool{}, map[string]bool{"eth0": true}) {
		t.Error("a zone covers every interface of a machine that lists none")
	}
}

func TestTheSentenceAboutSendersNotAsked(t *testing.T) {
	if got := SendersNotAsked(&Report{Partial: []string{portsCut, sendersCut}}); !reflect.DeepEqual(got, []string{sendersCut}) {
		t.Errorf("got %q", got)
	}
	if got := SendersNotAsked(&Report{Partial: []string{portsCut}}); got != nil {
		t.Errorf("only the ports were cut: %q", got)
	}
}

func TestWhereAStepIs(t *testing.T) {
	for _, c := range []struct {
		s    *Step
		want string
	}{
		{nil, "the rules"},
		{&Step{Chain: "input"}, "the rules"},
		{&Step{Family: "inet", Table: "filter", Chain: "input"}, "chain input of table inet filter"},
		{&Step{Family: "ip", Table: "filter", Chain: "INPUT"}, "chain INPUT of table filter"},
		{&Step{Table: "nat", Chain: "PREROUTING"}, "chain PREROUTING of table nat"},
	} {
		if got := place(c.s); got != c.want {
			t.Errorf("place(%+v) = %q, want %q", c.s, got, c.want)
		}
	}
}

func TestWhyAPacketEndedTheWayItDid(t *testing.T) {
	rule := Step{Kind: engine.StepRule, Family: "ip", Table: "filter", Chain: "INPUT", Rule: "-j X", Decisive: true}
	did := func(effect string) Step { s := rule; s.Effect = effect; return s }
	sent := Step{Kind: engine.StepRule, Family: "ip", Table: "nat", Chain: "PREROUTING", Effect: "destination becomes 192.0.2.10:8080"}
	for _, c := range []struct {
		name string
		res  engine.Result
		want string
	}{
		{"nothing on the way", engine.Result{Class: engine.Open}, "No firewall rule stands in its way."},
		{"sent to a port of this machine", engine.Result{Class: engine.Open, Steps: []Step{sent}},
			"A rule in chain PREROUTING of table nat sends it to 192.0.2.10:8080 on this machine, where it is taken."},
		{"sent on to another machine", engine.Result{Class: engine.Forwarded, Steps: []Step{sent}},
			"A rule in chain PREROUTING of table nat sends it on to 192.0.2.10:8080. From there it is forwarded, not delivered to this machine, so the rules for packets addressed to this machine never see it."},
		{"dropped", engine.Result{Class: engine.Filtered, Steps: []Step{did("drop")}}, "Dropped by a rule in chain INPUT of table filter."},
		{"refused", engine.Result{Class: engine.Rejected, Steps: []Step{did("reject")}}, "Refused by a rule in chain INPUT of table filter."},
		{"stopped by something that is no rule", engine.Result{Class: engine.Filtered, Steps: []Step{{Kind: "route", Effect: "no route back to the sender", Decisive: true}}},
			"No route back to the sender."},
		{"hangs on something", engine.Result{Class: engine.Undecided, Unknowns: []string{"chain f2b was not followed"}, Steps: []Step{did("to chain f2b")}},
			"Chain f2b was not followed."},
		{"undecided with nothing named", engine.Result{Class: engine.Undecided, Steps: []Step{did("to chain f2b")}}, "To chain f2b."},
	} {
		if got := (&builder{}).why(c.res); got != c.want {
			t.Errorf("%s:\n got  %q\n want %q", c.name, got, c.want)
		}
	}
}

// A packet a chain nobody followed may still drop, and that reaches nothing if it does not,
// counts as stopped either way.
func TestHowAPacketEndsForItsPort(t *testing.T) {
	for _, c := range []struct{ class, otherwise, want engine.Class }{
		{engine.Undecided, engine.Closed, engine.Closed},
		{engine.Undecided, engine.Rejected, engine.Rejected},
		{engine.Undecided, engine.Open, engine.Undecided},
		{engine.Undecided, 0, engine.Undecided},
		{engine.Filtered, 0, engine.Filtered},
	} {
		sh := &shot{res: engine.Result{Class: c.class, Otherwise: c.otherwise}}
		if got := sh.end(); got != c.want {
			t.Errorf("%v, otherwise %v: ends %v, want %v", c.class, c.otherwise, got, c.want)
		}
	}
}

func TestWhatAnswersOnAPort(t *testing.T) {
	web := host.Container{Name: "web", Image: "nginx", Ports: []host.Published{{Proto: "tcp", HostPort: 80}}}
	docker := &host.Docker{Containers: []host.Container{web}}
	took := func(process string) *shot {
		return &shot{reach: true, res: engine.Result{Class: engine.Open, Listener: &host.Listener{Proto: "tcp", Port: 80, Process: process}}}
	}
	for _, c := range []struct {
		name  string
		h     *host.Host
		shots []*shot
		want  string
	}{
		{"a container nobody looked into", &host.Host{}, []*shot{{reach: true, res: engine.Result{Class: engine.Forwarded, Container: &web}}}, "container web (nginx)"},
		{"the proxy of a published port", &host.Host{Docker: docker}, []*shot{took("docker-proxy")}, "container web (nginx)"},
		{"a proxy with nothing published", &host.Host{}, []*shot{took("docker-proxy")}, "docker-proxy"},
		{"a program on a published port", &host.Host{Docker: docker}, []*shot{took("haproxy")}, "haproxy"},
		{"a socket with no name, and a second one with one", &host.Host{Listeners: []host.Listener{
			{Proto: "udp", Port: 80, Process: "dnsmasq"}, {Proto: "tcp", Port: 80}, {Proto: "tcp", Port: 80, Process: "caddy"},
		}}, []*shot{took("")}, "caddy"},
		{"another machine", &host.Host{}, []*shot{{reach: true, res: engine.Result{Class: engine.Forwarded, FinalDst: addr("10.0.0.5"), FinalPort: 8080}}}, "another machine, 10.0.0.5:8080"},
		{"taken here after a rewrite, by nobody named", &host.Host{}, []*shot{{reach: true, res: engine.Result{Class: engine.Open, FinalDst: addr("10.0.0.5"), FinalPort: 8080}}}, ""},
	} {
		if got := newBuilder(nil, c.h).service(portKey{"tcp", 80}, c.shots); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestWhereAPortIsBound(t *testing.T) {
	b := newBuilder(nil, &host.Host{Listeners: []host.Listener{
		{Proto: "tcp", Port: 53, Addr: addr("127.0.0.1")}, {Proto: "udp", Port: 53, Addr: addr("127.0.0.53")},
		{Proto: "tcp", Port: 53, Addr: addr("127.0.0.1")}, {Proto: "tcp", Port: 53, Addr: addr("10.0.0.1"), Netns: "web"},
		{Proto: "tcp", Port: 54, Addr: addr("127.0.0.54")},
	}})
	if got, want := b.boundTo(portKey{"tcp", 53}), "It is bound to 127.0.0.1, which only this machine can reach."; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// The note about an address held elsewhere is for a packet that got through, at an address the
// machine does hold.
func TestTheNoteAboutAnAddressElsewhere(t *testing.T) {
	b := newBuilder(nil, box())
	for _, c := range []struct {
		reach bool
		d     string
		want  string
	}{
		{true, "192.0.2.129", " The packet is for 192.0.2.129, an address on eth1: Linux takes packets for any address it holds, whichever interface they arrive on."},
		{false, "192.0.2.129", ""},
		{true, "192.0.2.200", ""},
	} {
		sh := &shot{reach: c.reach}
		if b.elsewhereNote(sh, addr(c.d)); sh.cell.Why != c.want {
			t.Errorf("reach %v at %s: %q, want %q", c.reach, c.d, sh.cell.Why, c.want)
		}
	}
}

// packet is the answer to one packet, as the sums see it.
func packet(v *vantage, v6, generic bool, class engine.Class, from string) *shot {
	return &shot{v: v, generic: generic, reach: class == engine.Open || class == engine.Forwarded,
		res: engine.Result{Class: class}, cell: Cell{IPv6: v6, From: from}}
}

func TestAPortSeenFromOnePlace(t *testing.T) {
	v := &vantage{Vantage: Vantage{ID: "internet", Label: "the internet", Scope: "world", Iface: "eth0"}}
	const v4, v6, anyone, named = false, true, true, false
	for _, c := range []struct {
		name  string
		shots []*shot
		want  View
	}{
		{"IPv4 alone was asked", []*shot{packet(v, v4, anyone, engine.Open, "anyone")}, View{"internet", ViewOpen, ""}},
		{"IPv6 alone was asked", []*shot{packet(v, v6, anyone, engine.Open, "anyone")}, View{"internet", ViewOpen, ""}},
		{"only IPv4 gets through", []*shot{packet(v, v4, anyone, engine.Open, "anyone"), packet(v, v6, anyone, engine.Closed, "anyone")}, View{"internet", ViewOpen, "IPv4 only"}},
		{"only IPv6 gets through", []*shot{packet(v, v4, anyone, engine.Filtered, "anyone"), packet(v, v6, anyone, engine.Open, "anyone")}, View{"internet", ViewOpen, "IPv6 only"}},
		{"a named sender that is stopped too", []*shot{packet(v, v4, anyone, engine.Filtered, "anyone"), packet(v, v4, named, engine.Filtered, "10.0.0.5")}, View{"internet", ViewStopped, ""}},
		{"a named sender that gets through", []*shot{packet(v, v4, anyone, engine.Filtered, "anyone"), packet(v, v4, named, engine.Open, "10.0.0.5")}, View{"internet", ViewSome, "10.0.0.5 only"}},
		{"not decided", []*shot{packet(v, v4, anyone, engine.Undecided, "anyone")}, View{"internet", ViewUndecided, ""}},
		{"refused", []*shot{packet(v, v4, anyone, engine.Rejected, "anyone")}, View{"internet", ViewStopped, ""}},
		{"nothing listening", []*shot{packet(v, v4, anyone, engine.Closed, "anyone")}, View{"internet", ViewClosed, ""}},
	} {
		if got := views(c.shots, []*vantage{v}, true); len(got) != 1 || got[0] != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestWhoGetsThroughInAFewWords(t *testing.T) {
	first := &vantage{Vantage: Vantage{ID: "internet", Label: "the internet", Scope: "world", Iface: "eth0"}}
	second := &vantage{Vantage: Vantage{ID: "internet:eth1", Label: "the internet (eth1)", Scope: "world", Iface: "eth1"}}
	const v4, v6 = false, true
	for _, c := range []struct {
		name  string
		shots []*shot
		want  string
	}{
		{"two ways in, the first one named", []*shot{packet(first, v4, true, engine.Open, "anyone"), packet(second, v4, true, engine.Open, "anyone")}, "the internet"},
		{"the second way in alone", []*shot{packet(first, v4, true, engine.Filtered, "anyone"), packet(second, v4, true, engine.Open, "anyone")}, "the internet (eth1)"},
		{"IPv6 alone was asked", []*shot{packet(first, v6, true, engine.Open, "anyone")}, "the internet"},
		{"only IPv6 gets through", []*shot{packet(first, v4, true, engine.Filtered, "anyone"), packet(first, v6, true, engine.Open, "anyone")}, "the internet (IPv6 only)"},
		{"only IPv4 gets through", []*shot{packet(first, v4, true, engine.Open, "anyone"), packet(first, v6, true, engine.Closed, "anyone")}, "the internet (IPv4 only)"},
	} {
		if got := reach(c.shots, false); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestTheLinesAtTheTop(t *testing.T) {
	ufw := &host.Frontend{Tool: "ufw", Active: true, DefaultIncoming: "deny"}
	for _, c := range []struct {
		name     string
		h        *host.Host
		rep      *Report
		headline string
		detail   string
	}{
		// Sent somewhere else by a rule, and no container publishes it: Docker has no part in it.
		{"exposed by a rule of the machine's own", &host.Host{Frontend: ufw},
			&Report{Ports: []Port{{Proto: "tcp", Port: 80, Finding: Exposed, Rewrite: &Step{}}}},
			"1 port can be reached from outside. ufw does not allow it.", ""},
		{"rules nobody could read, for another reason than root", &host.Host{},
			&Report{Unread: []string{"the listing is cut off"}},
			"The firewall rules could not be read, so nothing is decided.", ""},
		{"rules only root can read", &host.Host{},
			&Report{Unread: []string{"nft list ruleset needs root"}},
			"The firewall rules could not be read, so nothing is decided.", "The kernel shows them to root only. Run it again with sudo."},
		{"one port not decided, alone", &host.Host{},
			&Report{Ports: []Port{{Finding: Undecided}}},
			"1 port could not be decided.", ""},
		{"one port not decided, and a quiet one", &host.Host{},
			&Report{Ports: []Port{{Finding: Undecided}, {Finding: Closed}}},
			"1 port could not be decided.", "No other port can be reached from outside."},
	} {
		newBuilder(nil, c.h).sum(c.rep, 1)
		if c.rep.Headline != c.headline || c.rep.Detail != c.detail {
			t.Errorf("%s:\n got  %q / %q\n want %q / %q", c.name, c.rep.Headline, c.rep.Detail, c.headline, c.detail)
		}
	}
}

// found is the row of one port in a scan.
func found(t *testing.T, r *Report, proto string, port uint16) Port {
	t.Helper()
	for _, p := range r.Ports {
		if p.Proto == proto && p.Port == port {
			return p
		}
	}
	t.Fatalf("no row for %s %d", proto, port)
	return Port{}
}

// A count says "at least" only for a port that stands for more of them: one inside a long range
// of its own protocol that was asked about in part, and not the last port of that range.
func TestWhenACountIsAtLeast(t *testing.T) {
	for _, c := range []struct {
		name   string
		listen host.Listener
	}{
		{"the same port number in the other protocol", host.Listener{Proto: "tcp", Addr: addr("0.0.0.0"), Port: 1500, Process: "app"}},
		{"the last port of the range", host.Listener{Proto: "udp", Addr: addr("0.0.0.0"), Port: 2000, Process: "app"}},
	} {
		h := managed(box(),
			host.FrontendRule{Action: "allow", Proto: "udp", PortLo: 1000, PortHi: 2000},
			host.FrontendRule{Action: "allow", Proto: "tcp", PortLo: 1500, PortHi: 1500})
		h.Listeners = []host.Listener{c.listen}
		r := Run(nil, h)
		if want := "1 port can be reached from outside, and ufw allows it."; r.Headline != want {
			t.Errorf("%s: %q, want %q", c.name, r.Headline, want)
		}
	}
}

func TestRowsOfAScan(t *testing.T) {
	sshd := host.Listener{Proto: "tcp", Addr: addr("0.0.0.0"), Port: 22, Process: "sshd"}
	// No manager, and anyone on the internet gets through.
	h := box()
	h.Listeners = []host.Listener{sshd}
	h.Notes = []string{"the same thing twice", "the same thing twice"}
	r := Run(nil, h)
	if p := found(t, r, "tcp", 22); p.Finding != Open || p.Severity != "info" || p.Title != "Reachable from the internet (IPv4 only)." {
		t.Errorf("open to all: %s, %s, %q", p.Finding, p.Severity, p.Title)
	}
	n := 0
	for _, note := range r.Notes {
		if note == "The same thing twice." {
			n++
		}
	}
	if n != 1 {
		t.Errorf("a note said twice is in the report %d times: %q", n, r.Notes)
	}

	// The manager does not allow it, and a rule lets one network in: the title names that network.
	for _, c := range []struct{ accept, title string }{
		{"203.0.113.0/24", "Reachable from the local network. ufw does not allow it."},
		{"10.8.0.0/24", "Reachable from VPN peers. ufw does not allow it."},
	} {
		h := managed(box())
		h.Interfaces = append(h.Interfaces, host.Interface{Name: "wg0", Up: true, Addrs: pfx("10.8.0.1/24")})
		h.Routes = append(h.Routes, host.Route{Dst: netip.MustParsePrefix("10.8.0.0/24"), Dev: "wg0"})
		h.Listeners = []host.Listener{sshd}
		r := Run(inputRules(rules.Eq(rules.FSaddr, rules.Pfx(netip.MustParsePrefix(c.accept)))), h)
		if p := found(t, r, "tcp", 22); p.Finding != Exposed || p.Severity != "medium" || p.Title != c.title {
			t.Errorf("let in from %s: %s, %s, %q", c.accept, p.Finding, p.Severity, p.Title)
		}
	}

	// Docker publishes a port and no rule of its own sends it on.
	h = box()
	h.Docker = &host.Docker{Containers: []host.Container{{Name: "web", Ports: []host.Published{{Proto: "tcp", HostPort: 8080, ContainerPort: 80}}}}}
	r = Run(nil, h)
	if p := found(t, r, "tcp", 8080); p.Finding != Dead || p.Title != "Docker publishes it, and nothing answers." {
		t.Errorf("published and unanswered: %s, %q", p.Finding, p.Title)
	}

	// An address the machine holds on no outside interface is asked about, listening or not,
	// when the interface has no address of that family to speak for it.
	h = &host.Host{
		Interfaces: []host.Interface{
			{Name: "lo", Up: true, Loopback: true, Addrs: pfx("127.0.0.1/8", "2001:db8:5::1/128")},
			{Name: "eth0", Up: true, Addrs: pfx("192.168.1.5/24", "fe80::5/64")},
		},
		Routes: []host.Route{
			{Dst: netip.MustParsePrefix("0.0.0.0/0"), Dev: "eth0", Gateway: addr("192.168.1.1")},
			{Dst: netip.MustParsePrefix("::/0"), Dev: "eth0", Gateway: addr("fe80::1")},
			{Dst: netip.MustParsePrefix("192.168.1.0/24"), Dev: "eth0"},
		},
		Listeners: []host.Listener{sshd},
	}
	var dsts []string
	for _, c := range found(t, Run(nil, h), "tcp", 22).Cells {
		dsts = append(dsts, c.Vantage+" "+c.Dst+" "+c.Class)
	}
	want := []string{"internet 192.168.1.5 open", "internet 2001:db8:5::1 closed", "lan:eth0 192.168.1.5 open"}
	if !reflect.DeepEqual(dsts, want) {
		t.Errorf("packets sent: %q, want %q", dsts, want)
	}
}

// A port asked about by itself on a machine with no way in has no row.
func TestOnePortOnAMachineWithNoWayIn(t *testing.T) {
	h := &host.Host{Listeners: []host.Listener{{Proto: "tcp", Addr: addr("0.0.0.0"), Port: 22}}}
	if got := One(nil, h, "tcp", 22); len(got) != 0 {
		t.Errorf("got %d rows", len(got))
	}
}

// The packets of one named sender go to the addresses of the interfaces that are up and lead
// outside; an address elsewhere on the machine is one more only where the answer differs, or
// where the interface has none of its own to answer.
func TestWhereANamedSendersPacketsGo(t *testing.T) {
	h := box()
	h.Routes = nil
	h.Interfaces = append(h.Interfaces, host.Interface{Name: "eth2", Up: true, Addrs: pfx("2001:db8:2::1/64")})
	h.Listeners = []host.Listener{{Proto: "tcp", Addr: addr("203.0.113.10"), Port: 22, Process: "sshd"}}
	var got []string
	for _, c := range Trace(nil, h, "tcp", 22, addr("198.51.100.7")) {
		got = append(got, c.Vantage+" "+c.Dst+" "+c.Class)
	}
	want := []string{
		"from:eth0 203.0.113.10 open",
		"from:eth1 192.0.2.129 closed", "from:eth1 203.0.113.10 open",
		"from:eth2 203.0.113.10 open", "from:eth2 192.0.2.129 closed",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("packets sent: %q, want %q", got, want)
	}
}

// Balancing starts at the narrowest width the text could fit its lines into, not one wider:
// here 24, where the last short word of the first line already goes down.
func TestBalancingStartsAtTheNarrowestWidth(t *testing.T) {
	got := balance("aaaaaaaa bbb cc ddddddd e ff ggggggggg hhhhhhhhh", 30)
	if want := []string{"aaaaaaaa bbb cc ddddddd", "e ff ggggggggg hhhhhhhhh"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

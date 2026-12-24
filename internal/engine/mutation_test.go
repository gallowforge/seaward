package engine

// Each test in this file holds a line that a mutation run showed could be changed without any
// test of this package noticing. docs/mutation-testing.md has the run.

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/gallowforge/seaward/internal/host"
	"github.com/gallowforge/seaward/internal/rules"
)

// A result that was never filled in has no class: none of the six ways a probe ends is zero.
func TestTheZeroClassIsNoClass(t *testing.T) {
	if got := Class(0).String(); got != "?" {
		t.Errorf("the zero class prints as %q, want ?", got)
	}
	for c, name := range map[Class]string{
		Open: "open", Closed: "closed", Rejected: "rejected", Filtered: "filtered", Forwarded: "forwarded", Undecided: "undecided",
	} {
		if c == 0 || c.String() != name {
			t.Errorf("class %d prints as %q, want %q", int(c), c.String(), name)
		}
	}
}

// Deciding looks at every step, the first one included, and takes only a step that fits.
func TestDecidingFindsItsStepWhereverItIs(t *testing.T) {
	accept := Step{Kind: StepRule, Chain: "INPUT", Effect: "accept"}
	for _, c := range []struct {
		name  string
		r     Result
		index int
	}{
		{"a packet stopped by its only step", Result{Class: Filtered, Steps: []Step{
			{Kind: StepRoute, Effect: "dropped by the kernel", Decisive: true}}}, 0},
		{"the step that stopped it is not the last", Result{Class: Rejected, Steps: []Step{
			{Kind: StepRule, Effect: "reject: the sender is told", Decisive: true}, {Kind: StepDeliver, Effect: "after"}}}, 0},
		{"accepted by the first step", Result{Class: Open, Steps: []Step{
			accept, {Kind: StepDeliver, Effect: "sshd is listening on 0.0.0.0:22"}}}, 0},
		{"a rule that did something else is not the one", Result{Class: Open, Steps: []Step{
			accept, {Kind: StepRule, Chain: "DOCKER", Effect: "destination becomes 172.17.0.2:80"}}}, 0},
		{"a step that is no rule is not the one, whatever it says", Result{Class: Open, Steps: []Step{
			accept, {Kind: StepDeliver, Effect: "accept"}}}, 0},
		{"a policy that did not accept is not the one", Result{Class: Forwarded, Steps: []Step{
			accept, {Kind: StepPolicy, Chain: "FORWARD", Effect: "policy drop: no rule let it through"}}}, 0},
		{"a rule that says what a policy says is not the one", Result{Class: Closed, Steps: []Step{
			accept, {Kind: StepRule, Chain: "INPUT", Effect: "policy accept: no rule stopped it"}}}, 0},
	} {
		d := c.r.Deciding()
		if d != &c.r.Steps[c.index] {
			t.Errorf("%s: Deciding() = %+v, want step %d", c.name, d, c.index)
		}
	}
}

// The kernel runs the nat chains of the input and postrouting hooks at priority 100, after the
// filter chains at 0, whatever priority they declare.
func TestNatChainsOnInputRunAfterTheFilterChains(t *testing.T) {
	h := machine(lis("0.0.0.0", 22, "sshd"))
	rs := ruleset(tbl("inet", "fw",
		base("natin", rules.HookInput, "nat", -150, rules.Accept, rule("nat drop", v(rules.Drop))),
		base("input", rules.HookInput, "filter", 0, rules.Accept, rule("filter drop", v(rules.Drop))),
	))
	r := Run(rs, h, probe(world, me, 22))
	want(t, r, Filtered)
	if d := decisive(t, r); d.Chain != "input" {
		t.Fatalf("stopped by chain %s, want the filter chain\n%s", d.Chain, trace(r))
	}
}

// Two chains at one priority run in the order they were loaded.
func TestChainsOfOnePriorityRunInTheOrderTheyWereLoaded(t *testing.T) {
	h := machine(lis("0.0.0.0", 22, "sshd"))
	rs := ruleset(
		tbl("inet", "one", base("first", rules.HookInput, "filter", 0, rules.Accept, rule("first drop", v(rules.Drop)))),
		tbl("inet", "two", base("second", rules.HookInput, "filter", 0, rules.Accept, rule("second drop", v(rules.Drop)))),
		tbl("inet", "three", base("third", rules.HookInput, "filter", 0, rules.Accept, rule("third drop", v(rules.Drop)))),
	)
	r := Run(rs, h, probe(world, me, 22))
	want(t, r, Filtered)
	if d := decisive(t, r); d.Chain != "first" {
		t.Fatalf("stopped by chain %s, want the one loaded first\n%s", d.Chain, trace(r))
	}
}

// The nat chains of one hook all run at one place, and among themselves in the order of the
// priorities they declare. A chain of another type at that place keeps the order it was loaded in.
func TestNatChainsOfOneHookRunInTheirOwnOrder(t *testing.T) {
	to := func(addr string) *rules.DNAT { return &rules.DNAT{Addr: ip(addr), Port: 80} }
	h := withContainer(machine(), lis("0.0.0.0", 80, "nginx"))
	rs := ruleset(tbl("ip", "nat",
		base("late", rules.HookPrerouting, "nat", -90, rules.Accept, rule("late", tcp(), dport(8080), to("172.17.0.3"))),
		base("early", rules.HookPrerouting, "nat", -100, rules.Accept, rule("early", tcp(), dport(8080), to("172.17.0.2"))),
	))
	r := Run(rs, h, probe(world, me, 8080))
	want(t, r, Open)
	if r.FinalDst != ip("172.17.0.2") {
		t.Fatalf("rewritten to %s, want the address of the chain with the lower priority\n%s", r.FinalDst, trace(r))
	}

	// A nat chain that declares 50 still runs at -100, beside a filter chain that declares -100.
	// The nat chain was loaded first, so the filter chain sees the packet after the rewrite.
	rs = ruleset(tbl("ip", "mixed",
		base("nat", rules.HookPrerouting, "nat", 50, rules.Accept, rule("rewrite", tcp(), dport(8080), to("172.17.0.2"))),
		base("filter", rules.HookPrerouting, "filter", -100, rules.Accept, rule("drop what still goes to 8080", tcp(), dport(8080), v(rules.Drop))),
	))
	r = Run(rs, h, probe(world, me, 8080))
	want(t, r, Open)
	if !r.Rewritten {
		t.Fatalf("the packet was not rewritten\n%s", trace(r))
	}
}

// A network of two addresses (/31) has no broadcast address: its other address is the machine at
// the far end.
func TestTheFarEndOfATwoAddressLinkIsAnotherMachine(t *testing.T) {
	h := machine()
	h.Interfaces = append(h.Interfaces, host.Interface{Name: "eth1", Up: true, Addrs: []netip.Prefix{pfx("192.0.2.0/31")}})
	h.Routes = append(h.Routes, host.Route{Dst: pfx("192.0.2.0/31"), Dev: "eth1"})
	r := Run(nil, h, probe(world, "192.0.2.1", 80))
	want(t, r, Forwarded)
	if r.Out != "eth1" {
		t.Fatalf("leaves through %q, want eth1", r.Out)
	}
}

// A snapshot without a route table still knows the networks its interfaces are in, and nothing
// beyond them.
func TestAMachineWithNoRouteTableKnowsItsOwnNetworks(t *testing.T) {
	h := machine(lis("0.0.0.0", 80, "nginx"))
	h.Routes = nil
	want(t, Run(nil, h, probe("203.0.113.77", me, 80)), Open)
	r := Run(nil, h, probe(world, me, 80))
	want(t, r, Undecided)
	if len(r.Unknowns) != 1 || !strings.Contains(r.Unknowns[0], "no route to "+world) {
		t.Fatalf("unknowns: %v", r.Unknowns)
	}
	// With a route table, a network no route names is not known, though an interface is in it.
	h = machine(lis("0.0.0.0", 80, "nginx"))
	h.Routes = []host.Route{{Dst: pfx("172.17.0.0/16"), Dev: "docker0"}}
	want(t, Run(nil, h, probe("203.0.113.77", me, 80)), Undecided)
}

// Of two routes to the same network the one listed first is used.
func TestOfTwoRoutesToOneNetworkTheFirstListedIsUsed(t *testing.T) {
	h := twoArmed()
	h.Routes = []host.Route{
		{Dst: pfx("0.0.0.0/0"), Dev: "eth0", Gateway: ip("203.0.113.1")},
		{Dst: pfx("0.0.0.0/0"), Dev: "eth1", Gateway: ip("192.0.2.254")},
	}
	if dev, ok := New(nil, h).IifFor(ip(world)); !ok || dev != "eth0" {
		t.Fatalf("IifFor = %q, %v, want eth0", dev, ok)
	}
}

// A socket in a namespace is not the machine's own, also when the snapshot has no Docker.
func TestASocketInANamespaceWithoutDocker(t *testing.T) {
	h := machine()
	h.Listeners = []host.Listener{{Proto: "tcp", Addr: ip("0.0.0.0"), Port: 80, Process: "nginx", Netns: "4f2a9c1d7e3b"}}
	want(t, Run(nil, h, probe(world, me, 80)), Closed)
}

// Each container has its own sockets. A socket is given to the container whose ID its namespace
// names, in full or cut to twelve characters, and to no other.
func TestTwoContainersKeepTheirOwnSockets(t *testing.T) {
	const (
		one = "1111111111112222222222223333333333334444444444445555555555550001"
		two = "aaaaaaaaaaaabbbbbbbbbbbbccccccccccccddddddddddddeeeeeeeeeeee0002"
	)
	for _, ns := range []string{two[:12], two} {
		h := machine()
		h.Docker = &host.Docker{Containers: []host.Container{
			{ID: one, Name: "one", Networks: []host.ContainerNet{{Network: "bridge", Addr: ip("172.17.0.2")}}, ListenersKnown: true},
			{ID: two, Name: "two", Networks: []host.ContainerNet{{Network: "bridge", Addr: ip("172.17.0.3")}}, ListenersKnown: true},
		}}
		h.Listeners = []host.Listener{{Proto: "tcp", Addr: ip("0.0.0.0"), Port: 80, Process: "nginx", Netns: ns}}
		r := Run(nil, h, probe(world, "172.17.0.3", 80))
		want(t, r, Open)
		if r.Container == nil || r.Container.Name != "two" {
			t.Fatalf("container: %+v", r.Container)
		}
		want(t, Run(nil, h, probe(world, "172.17.0.2", 80)), Closed)
	}
	// Eleven characters are not enough to name a container.
	h := machine()
	h.Docker = &host.Docker{Containers: []host.Container{
		{ID: two, Name: "two", Networks: []host.ContainerNet{{Network: "bridge", Addr: ip("172.17.0.3")}}, ListenersKnown: true},
	}}
	h.Listeners = []host.Listener{{Proto: "tcp", Addr: ip("0.0.0.0"), Port: 80, Netns: two[:11]}}
	want(t, Run(nil, h, probe(world, "172.17.0.3", 80)), Closed)
}

// What kind of address the kernel takes an address for, at the edges of the list.
func TestAddressTypesAtTheEdges(t *testing.T) {
	h := machine()
	// The loopback interface lists 127.0.0.1 and no other address of its own.
	h.Interfaces[0].Addrs = []netip.Prefix{pfx("127.0.0.1/8")}
	e := New(nil, h)
	for _, c := range []struct {
		addr netip.Addr
		want uint32
	}{
		{ip("0.0.0.0"), rules.AddrUnspec},
		{ip("::"), rules.AddrUnspec},
		{netip.Addr{}, rules.AddrUnspec},
		{ip(world), rules.AddrUnicast},
	} {
		if got := e.addrType(c.addr); got != c.want {
			t.Errorf("addrType(%v) = %d, want %d", c.addr, got, c.want)
		}
	}
	for _, c := range []struct {
		addr, dev string
		want      uint32
	}{
		{"::1", "lo", rules.AddrLocal},                  // a loopback address, though the interface does not list it
		{"127.0.0.2", "lo", rules.AddrLocal},            // the same over IPv4
		{"203.0.113.10", "lo", rules.AddrUnicast},       // another interface's address is not local on lo
		{"203.0.113.255", "docker0", rules.AddrUnicast}, // nor is another interface's broadcast address
	} {
		if got := e.addrTypeOn(ip(c.addr), c.dev); got != c.want {
			t.Errorf("addrTypeOn(%s, %s) = %d, want %d", c.addr, c.dev, got, c.want)
		}
	}
}

// A route that names no interface leads nowhere: a sender behind it arrives on no known
// interface, and a packet for a machine behind it is dropped.
func TestARouteWithNoInterfaceLeadsNowhere(t *testing.T) {
	h := machine(lis("0.0.0.0", 80, "nginx"))
	h.Routes = append(h.Routes, host.Route{Dst: pfx("192.0.2.0/24")})
	r := Run(nil, h, probe("192.0.2.5", me, 80))
	want(t, r, Undecided)
	if len(r.Unknowns) != 1 || !strings.Contains(r.Unknowns[0], "no route to 192.0.2.5") {
		t.Fatalf("unknowns: %v", r.Unknowns)
	}
	if dev, ok := New(nil, h).IifFor(ip("192.0.2.5")); ok || dev != "" {
		t.Fatalf("IifFor = %q, %v, want no interface", dev, ok)
	}
	r = Run(nil, h, probe(world, "192.0.2.5", 80))
	want(t, r, Filtered)
	if d := decisive(t, r); !strings.Contains(d.Effect, "there is no route to 192.0.2.5") {
		t.Fatalf("decisive step: %+v", d)
	}
}

// REDIRECT sends a packet to the first address of the interface it arrived on. Over IPv6 that is
// the first address that is not link-local; over IPv4 it is the first address, whatever it is.
func TestRedirectGoesToTheFirstAddressOfTheInterface(t *testing.T) {
	redirect := func(family string) *rules.Ruleset {
		return ruleset(tbl(family, "nat", base("PREROUTING", rules.HookPrerouting, "nat", -100, rules.Accept,
			rule("-A PREROUTING -p tcp --dport 80 -j REDIRECT --to-ports 8080", tcp(), dport(80), &rules.Redirect{Port: 8080}))))
	}
	h := machine(lis("2001:db8:1::10", 8080, "proxy"), lis("169.254.10.1", 8080, "proxy"))
	h.Interfaces[1].Addrs = []netip.Prefix{pfx("169.254.10.1/16"), pfx("203.0.113.10/24"), pfx("fe80::1/64"), pfx("2001:db8:1::10/64")}

	r := Run(redirect("ip6"), h, probe(world6, me6, 80))
	want(t, r, Open)
	if r.FinalDst != ip(me6) || r.FinalPort != 8080 {
		t.Fatalf("redirected to %s port %d\n%s", r.FinalDst, r.FinalPort, trace(r))
	}
	r = Run(redirect("ip"), h, probe(world, me, 80))
	want(t, r, Open)
	if r.FinalDst != ip("169.254.10.1") || r.FinalPort != 8080 {
		t.Fatalf("redirected to %s port %d\n%s", r.FinalDst, r.FinalPort, trace(r))
	}
}

// Two ways through that end differently are two answers, also when no program and no container
// is at the end of either.
func TestWaysThatEndDifferentlyWithNobodyListening(t *testing.T) {
	u := &rules.Unknown{Why: "the geoip match cannot be evaluated"}
	rs := ruleset(inputTable(rules.Accept, rule("-A INPUT -m geoip --src-cc XX -j DROP", u, v(rules.Drop))))
	r := Run(rs, machine(), probe(world, me, 80))
	want(t, r, Undecided)
	if len(r.Possible) != 2 || r.Possible[0] != Closed || r.Possible[1] != Filtered {
		t.Fatalf("possible: %v", r.Possible)
	}
}

// A probe that names no source port leaves from an ordinary high port, 40000. One that names a
// port leaves from that port.
func TestTheSourcePortOfAProbe(t *testing.T) {
	sport := func(p uint32) *rules.Match { return rules.Eq(rules.FSport, rules.Num(p)) }
	h := machine(lis("0.0.0.0", 80, "nginx"))
	rs := ruleset(inputTable(rules.Drop, rule("-A INPUT -p tcp --sport 40000 -j ACCEPT", tcp(), sport(40000), v(rules.Accept))))
	want(t, Run(rs, h, probe(world, me, 80)), Open)
	named := Probe{Src: ip(world), Dst: ip(me), Proto: "tcp", Sport: 53, Dport: 80}
	want(t, Run(rs, h, named), Filtered)
	rs = ruleset(inputTable(rules.Drop, rule("-A INPUT -p tcp --sport 53 -j ACCEPT", tcp(), sport(53), v(rules.Accept))))
	want(t, Run(rs, h, named), Open)
	want(t, Run(rs, h, probe(world, me, 80)), Filtered)
}

// A probe that lacks its source or its destination is not followed, also when it says which
// interface it arrives on.
func TestAProbeWithoutAnAddressIsNotFollowed(t *testing.T) {
	h := machine(lis("0.0.0.0", 80, "nginx"))
	for _, p := range []Probe{
		{Iif: "eth0", Dst: ip(me), Proto: "tcp", Dport: 80},
		{Iif: "eth0", Src: ip(world), Proto: "tcp", Dport: 80},
	} {
		r := Run(nil, h, p)
		want(t, r, Undecided)
		if len(r.Unknowns) != 1 || r.Unknowns[0] != "the probe has no usable source and destination address" {
			t.Fatalf("unknowns: %v", r.Unknowns)
		}
	}
}

// The kernel drops a packet from outside for the IPv6 loopback address, as it does over IPv4, and
// no route_localnet setting lets it in.
func TestALoopbackAddressFromOutsideOverIPv6(t *testing.T) {
	h := machine(lis("::1", 5432, "postgres"))
	h.RouteLocalnet = map[string]bool{"all": true}
	r := Run(nil, h, probe(world6, "::1", 5432))
	want(t, r, Filtered)
	if d := decisive(t, r); d.Kind != StepRoute || !strings.Contains(d.Effect, "::1 is a loopback address and the packet came from outside") {
		t.Fatalf("decisive step: %+v", d)
	}
}

// A rule on the connection mark matches nothing while the packet has no connection: before
// connection tracking has seen it, and after it was taken out of tracking.
func TestTheConnectionMarkNeedsAConnection(t *testing.T) {
	h := machine(lis("0.0.0.0", 80, "nginx"))
	unmarked := rule("ct mark 0 drop", rules.Eq(rules.FCtMark, rules.Num(0)), v(rules.Drop))
	// Before connection tracking.
	rs := ruleset(tbl("ip", "raw", base("PREROUTING", rules.HookPrerouting, "filter", -300, rules.Accept, unmarked)))
	want(t, Run(rs, h, probe(world, me, 80)), Open)
	// Taken out of tracking, then asked in the input chain.
	rs = ruleset(
		tbl("ip", "raw", base("PREROUTING", rules.HookPrerouting, "filter", -300, rules.Accept,
			rule("-A PREROUTING -j CT --notrack", &rules.Notrack{}))),
		inputTable(rules.Accept, unmarked))
	want(t, Run(rs, h, probe(world, me, 80)), Open)
	// A packet with a connection has the mark 0, and the rule stops it.
	rs = ruleset(inputTable(rules.Accept, unmarked))
	want(t, Run(rs, h, probe(world, me, 80)), Filtered)
}

// A set whose contents could not be read gives its own reason when it has one, and a general one
// when it has none. Either way the rule is not decided.
func TestASetThatCouldNotBeReadSaysWhy(t *testing.T) {
	h := machine(lis("0.0.0.0", 443, "caddy"))
	key := rules.SetKey("inet", "fw", "web")
	rs := ruleset(tbl("inet", "fw", base("input", rules.HookInput, "filter", 0, rules.Drop,
		rule("tcp dport @web accept", &rules.Match{Key: []rules.Field{{Name: rules.FDport}}, SetRef: key}, v(rules.Accept)))))
	for why, want1 := range map[string]string{
		"the set web holds a type the model does not read": "the set web holds a type the model does not read",
		"": "the contents of the set web could not be read",
	} {
		rs.Sets[key] = &rules.Set{Name: "web", Incomplete: true, Why: why}
		r := Run(rs, h, probe(world, me, 443))
		want(t, r, Undecided)
		if len(r.Unknowns) != 1 || r.Unknowns[0] != want1 {
			t.Fatalf("unknowns: %v, want %q", r.Unknowns, want1)
		}
	}
}

// A verdict map that has an entry for the packet and no verdict to go with it is not followed.
func TestAVerdictMapEntryWithoutAVerdict(t *testing.T) {
	h := machine(lis("0.0.0.0", 443, "caddy"))
	key := rules.SetKey("inet", "fw", "named")
	rs := ruleset(tbl("inet", "fw", base("input", rules.HookInput, "filter", 0, rules.Drop,
		rule("tcp dport vmap @named", &rules.VerdictMap{Key: []rules.Field{{Name: rules.FDport}}, SetRef: key}))))
	rs.Sets[key] = &rules.Set{Name: "named", Elems: []rules.Elem{{rules.Num(443)}}}
	r := Run(rs, h, probe(world, me, 443))
	want(t, r, Undecided)
	if len(r.Unknowns) != 1 || r.Unknowns[0] != "the verdict map named has an entry without a verdict" {
		t.Fatalf("unknowns: %v", r.Unknowns)
	}
}

// A socket bound to one interface takes the packets that arrive on it and no others, and the
// step says so. A socket bound to none says nothing of the kind.
func TestASocketBoundToOneInterface(t *testing.T) {
	h := twoArmed(host.Listener{Proto: "tcp", Addr: ip("0.0.0.0"), Dev: "eth1", Port: 80, Process: "nginx"},
		lis("0.0.0.0", 22, "sshd"))
	want(t, Run(nil, h, probe(world, me, 80)), Closed)
	r := Run(nil, h, probe(inside, meInner, 80))
	want(t, r, Open)
	if d := decisive(t, r); d.Effect != "nginx is listening on 0.0.0.0:80, on eth1 alone" {
		t.Fatalf("decisive step: %+v", d)
	}
	r = Run(nil, h, probe(world, me, 22))
	want(t, r, Open)
	if d := decisive(t, r); d.Effect != "sshd is listening on 0.0.0.0:22" {
		t.Fatalf("decisive step: %+v", d)
	}
	// Inside a container there is no such interface to compare with: the socket is the container's.
	h = withContainer(machine(), host.Listener{Proto: "tcp", Addr: ip("0.0.0.0"), Dev: "eth0", Port: 80, Process: "nginx"})
	want(t, Run(nil, h, probe(world, "172.17.0.2", 80)), Open)
}

// A rewrite of the destination happens in a nat chain, before routing. The same statement in a
// chain of another type, or in a nat chain after routing, changes nothing.
func TestARewriteOutsideItsPlaceChangesNothing(t *testing.T) {
	h := withContainer(machine(lis("0.0.0.0", 8081, "proxy")), lis("0.0.0.0", 80, "nginx"))
	dnat := rule("dnat to 172.17.0.2:80", tcp(), dport(8080), &rules.DNAT{Addr: ip("172.17.0.2"), Port: 80})
	redirect := rule("redirect to :8081", tcp(), dport(8080), &rules.Redirect{Port: 8081})
	for name, rs := range map[string]*rules.Ruleset{
		"dnat in a filter chain":           ruleset(tbl("ip", "mangle", base("PREROUTING", rules.HookPrerouting, "filter", -150, rules.Accept, dnat))),
		"redirect in a filter chain":       ruleset(tbl("ip", "mangle", base("PREROUTING", rules.HookPrerouting, "filter", -150, rules.Accept, redirect))),
		"dnat in a nat chain on input":     ruleset(tbl("ip", "nat", base("INPUT", rules.HookInput, "nat", 100, rules.Accept, dnat))),
		"redirect in a nat chain on input": ruleset(tbl("ip", "nat", base("INPUT", rules.HookInput, "nat", 100, rules.Accept, redirect))),
	} {
		r := Run(rs, h, probe(world, me, 8080))
		if r.Class != Closed || r.Rewritten || r.FinalDst != ip(me) || r.FinalPort != 8080 {
			t.Errorf("%s: %v, rewritten %v, to %s port %d\n%s", name, r.Class, r.Rewritten, r.FinalDst, r.FinalPort, trace(r))
		}
	}
}

// A table that lists a chain it does not hold is read without it.
func TestATableThatListsAChainItDoesNotHold(t *testing.T) {
	table := inputTable(rules.Drop)
	table.Order = append([]string{"gone"}, table.Order...)
	want(t, Run(ruleset(table), machine(lis("0.0.0.0", 22, "sshd")), probe(world, me, 22)), Filtered)
}

// Only a TCP packet has TCP flags: a rule that asks for them stops the first packet of a TCP
// connection and says nothing about a UDP one.
func TestOnlyTCPHasFlags(t *testing.T) {
	h := machine(lis("0.0.0.0", 80, "nginx"), host.Listener{Proto: "udp", Addr: ip("0.0.0.0"), Port: 80, Process: "quic"})
	rs := ruleset(inputTable(rules.Accept,
		rule("-A INPUT -p tcp --tcp-flags SYN SYN -j DROP", rules.Eq(rules.FTCPFlags, rules.Num(2)), v(rules.Drop))))
	want(t, Run(rs, h, probe(world, me, 80)), Filtered)
	udp := probe(world, me, 80)
	udp.Proto = "udp"
	want(t, Run(rs, h, udp), Open)
}

// A range of addresses holds its two ends and what lies between them. Half a range, and a range
// of the other address family, hold no packet at all, so neither "is in it" nor "is not in it"
// is true of one.
func TestARangeOfAddressesAtItsEnds(t *testing.T) {
	h := machine(lis("0.0.0.0", 80, "nginx"), lis("::", 80, "nginx"))
	from := func(neg bool, lo, hi string) *rules.Ruleset {
		a := rules.Atom{Kind: rules.AtomRange}
		if lo != "" {
			a.AddrLo = ip(lo)
		}
		if hi != "" {
			a.AddrHi = ip(hi)
		}
		m := rules.Eq(rules.FSaddr, a)
		m.Neg = neg
		return ruleset(tbl("inet", "fw", base("input", rules.HookInput, "filter", 0, rules.Accept,
			rule("ip saddr range drop", m, v(rules.Drop)))))
	}
	rs := from(false, "198.51.100.5", "198.51.100.9")
	for src, c := range map[string]Class{
		"198.51.100.4": Open, "198.51.100.5": Filtered, "198.51.100.7": Filtered, "198.51.100.9": Filtered, "198.51.100.10": Open,
	} {
		if r := Run(rs, h, probe(src, me, 80)); r.Class != c {
			t.Errorf("from %s: %v, want %v", src, r.Class, c)
		}
	}
	const me6, world6 = "2001:db8:1::10", "2001:db8:99::7"
	for name, c := range map[string]struct {
		lo, hi   string
		src, dst string
	}{
		"no first address, IPv6": {"", "2001:db8:99::ff", world6, me6},
		"no last address":        {"198.51.100.5", "", world, me},
		"the other family":       {"198.51.100.5", "198.51.100.9", world6, me6},
	} {
		for _, neg := range []bool{false, true} {
			if r := Run(from(neg, c.lo, c.hi), h, probe(c.src, c.dst, 80)); r.Class != Open {
				t.Errorf("%s, negated %v: %v, want the rule to pass it by\n%s", name, neg, r.Class, trace(r))
			}
		}
	}
}

// A verdict map the snapshot does not hold, or holds without its contents, decides nothing, and
// the result says which map and why.
func TestAVerdictMapThatCannotBeRead(t *testing.T) {
	h := machine(lis("0.0.0.0", 443, "caddy"))
	key := rules.SetKey("inet", "fw", "named")
	rs := ruleset(tbl("inet", "fw", base("input", rules.HookInput, "filter", 0, rules.Drop,
		rule("tcp dport vmap @named", &rules.VerdictMap{Key: []rules.Field{{Name: rules.FDport}}, SetRef: key}))))
	for name, c := range map[string]struct {
		set  *rules.Set
		want string
	}{
		"missing":       {nil, "the verdict map named is not in the snapshot"},
		"with a reason": {&rules.Set{Name: "named", Incomplete: true, Why: "the map named holds a type the model does not read"}, "the map named holds a type the model does not read"},
		"without one":   {&rules.Set{Name: "named", Incomplete: true}, "the contents of the verdict map named could not be read"},
	} {
		delete(rs.Sets, key)
		if c.set != nil {
			rs.Sets[key] = c.set
		}
		r := Run(rs, h, probe(world, me, 443))
		if r.Class != Undecided || len(r.Unknowns) != 1 || r.Unknowns[0] != c.want {
			t.Errorf("%s: %v, unknowns %q, want %q", name, r.Class, r.Unknowns, c.want)
		}
	}
}

// A socket whose address the snapshot does not give takes packets for any address.
func TestASocketWithNoAddress(t *testing.T) {
	h := machine(host.Listener{Proto: "tcp", Port: 80, Process: "nginx"})
	want(t, Run(nil, h, probe(world, me, 80)), Open)
}

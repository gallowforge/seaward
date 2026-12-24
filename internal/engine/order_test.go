package engine

import (
	"slices"
	"strings"
	"testing"

	"github.com/gallowforge/seaward/internal/rules"
)

func setMark(n uint32) *rules.SetMark { return &rules.SetMark{Xor: n} }
func hasMark(n uint32) *rules.Match   { return rules.Eq(rules.FMark, rules.Num(n)) }
func ctIs(n uint32) *rules.Match      { return rules.Eq(rules.FCtState, rules.Num(n)) }
func redirect(port uint16) *rules.Redirect {
	return &rules.Redirect{Port: port}
}

// undecided asks for an answer that says it cannot be told, how it may end, and that the order of
// the named chains is why.
func undecided(t *testing.T, r Result, may []Class, names ...string) {
	t.Helper()
	slices.Sort(may)
	if r.Class != Undecided || !slices.Equal(r.Possible, may) {
		t.Fatalf("got %v, possible %v; want undecided, possible %v\n%s", r.Class, r.Possible, may, trace(r))
	}
	if len(r.Unknowns) != 1 {
		t.Fatalf("want one reason, got %q", r.Unknowns)
	}
	for _, n := range names {
		if !strings.Contains(r.Unknowns[0], n) {
			t.Errorf("the reason does not name %q: %s", n, r.Unknowns[0])
		}
	}
}

// Of two chains of one table at one priority, the one made last runs first (tie-dnat-one-table).
func TestTheChainMadeLastRunsFirst(t *testing.T) {
	h := machine(lis("0.0.0.0", 8002, "app"))
	rs := ruleset(tbl("ip", "nat",
		base("older", rules.HookPrerouting, "nat", -100, rules.Accept,
			rule("80 to 8001", tcp(), dport(80), redirect(8001)), rule("81 to 8002", tcp(), dport(81), redirect(8002))),
		base("newer", rules.HookPrerouting, "nat", -100, rules.Accept,
			rule("80 to 8002", tcp(), dport(80), redirect(8002)), rule("81 to 8001", tcp(), dport(81), redirect(8001))),
	))
	want(t, Run(rs, h, probe(world, me, 80)), Open)
	want(t, Run(rs, h, probe(world, me, 81)), Closed)

	// Three filter chains, each of which undoes what the one before it in the table did.
	h = machine(lis("0.0.0.0", 22, "sshd"))
	chain := func(name string, sees, sets uint32) *rules.Chain {
		return base(name, rules.HookInput, "filter", 0, rules.Accept, rule(name, hasMark(sees), setMark(sets)))
	}
	last := base("last", rules.HookInput, "filter", 1, rules.Accept, rule("drop unless 3", rules.Ne(rules.FMark, rules.Num(3)), v(rules.Drop)))
	want(t, Run(ruleset(tbl("inet", "fw", last, chain("c", 2, 3), chain("b", 1, 2), chain("a", 0, 1))), h, probe(world, me, 22)), Open)
	want(t, Run(ruleset(tbl("inet", "fw", chain("a", 0, 1), chain("b", 1, 2), chain("c", 2, 3), last)), h, probe(world, me, 22)), Filtered)
}

// Which of two tables got its chain last is not in the rules. Where that decides, nobody can say
// (tie-dnat-two-tables, tie-filter-mark-and-reject).
func TestTheOrderOfChainsOfTwoTablesIsNotKnown(t *testing.T) {
	h := machine(lis("0.0.0.0", 22, "sshd"), lis("0.0.0.0", 80, "web"), lis("0.0.0.0", 8002, "app"))
	one := tbl("ip", "one", base("pre", rules.HookPrerouting, "nat", -100, rules.Accept, rule("a", tcp(), dport(80), redirect(8001))))
	two := tbl("ip", "two", base("pre", rules.HookPrerouting, "nat", -100, rules.Accept, rule("b", tcp(), dport(80), redirect(8002))))
	for _, rs := range []*rules.Ruleset{ruleset(one, two), ruleset(two, one)} {
		undecided(t, Run(rs, h, probe(world, me, 80)), []Class{Open, Closed}, "pre of table ip one", "pre of table ip two", rules.HookPrerouting)
		want(t, Run(rs, h, probe(world, me, 22)), Open) // no rule of either: no word about the order
		if r := Run(rs, h, probe(world, me, 22)); len(r.Unknowns) != 0 {
			t.Fatalf("an order that changes nothing is mentioned: %q", r.Unknowns)
		}
	}

	drops := tbl("inet", "drops", base("in", rules.HookInput, "filter", 0, rules.Accept, rule("drop", tcp(), dport(22), v(rules.Drop))))
	refuses := tbl("inet", "refuses", base("in", rules.HookInput, "filter", 0, rules.Accept, rule("reject", tcp(), dport(22), v(rules.Reject))))
	undecided(t, Run(ruleset(drops, refuses), h, probe(world, me, 22)), []Class{Filtered, Rejected}, "table inet drops", "table inet refuses")
	want(t, Run(ruleset(drops, refuses), h, probe(world, me, 80)), Open)

	// The two never see the same packet when their tables are for different IP versions.
	drops.Family, refuses.Family = "ip", "ip6"
	want(t, Run(ruleset(drops, refuses), h, probe(world, me, 22)), Filtered)
}

// A drop is final and an accept only ends its own chain, so the usual pair of firewalls at one
// priority needs no order at all: it is not walked twice, and nothing is said about it.
func TestChainsThatOnlyAcceptOrDropNeedNoOrder(t *testing.T) {
	h := machine(lis("0.0.0.0", 22, "sshd"), lis("0.0.0.0", 80, "web"))
	fw := func(name string, allowed uint32) *rules.Table {
		return tbl("inet", name, base("in", rules.HookInput, "filter", 0, rules.Drop, rule("allow", tcp(), dport(allowed), v(rules.Accept)), rule("allow 443", tcp(), dport(443), v(rules.Accept))))
	}
	e := New(ruleset(fw("one", 22), fw("two", 22), fw("three", 22)), h)
	for port, class := range map[uint16]Class{22: Open, 80: Filtered, 443: Closed} {
		r, tied := e.ways(probe(world, me, port), false)
		if tied || r.Class != class || len(r.Unknowns) != 0 {
			t.Errorf("port %d is %v, tied %v, unknowns %q; want %v and no question of order", port, r.Class, tied, r.Unknowns, class)
		}
	}
	// The chain that is named as the one that decides is the one that most likely ran first.
	if d := decisive(t, e.Run(probe(world, me, 80))); d.Table != "three" {
		t.Errorf("stopped by table %s, want the one made last", d.Table)
	}
}

// Every order of three tables is tried, and only the orders their own listing allows.
func TestEveryOrderIsTried(t *testing.T) {
	h := machine(lis("0.0.0.0", 22, "sshd"))
	// Open only when the chains run a, b, c.
	step := func(name string, sees, sets uint32) *rules.Chain {
		return base(name, rules.HookInput, "filter", 0, rules.Accept, rule(name, hasMark(sees), setMark(sets)))
	}
	last := tbl("inet", "last", base("in", rules.HookInput, "filter", 1, rules.Accept, rule("drop unless 3", rules.Ne(rules.FMark, rules.Num(3)), v(rules.Drop))))
	a, b, c := step("a", 0, 1), step("b", 1, 2), step("c", 2, 3)
	for _, order := range [][]*rules.Chain{{a, b, c}, {a, c, b}, {b, a, c}, {b, c, a}, {c, a, b}, {c, b, a}} {
		rs := ruleset(last, tbl("inet", "t0", order[0]), tbl("inet", "t1", order[1]), tbl("inet", "t2", order[2]))
		undecided(t, Run(rs, h, probe(world, me, 22)), []Class{Open, Filtered}, "a of table", "b of table", "c of table")
	}
	// In one table b was made before a, so a runs before b; where c goes is still open.
	undecided(t, Run(ruleset(last, tbl("inet", "t", b, a), tbl("inet", "u", c)), h, probe(world, me, 22)), []Class{Open, Filtered}, "a of table inet t")
	// a was made before b, so it never runs before b, and the packet never gets its three marks.
	want(t, Run(ruleset(last, tbl("inet", "t", a, b), tbl("inet", "u", c)), h, probe(world, me, 22)), Filtered)
}

// A filter chain at the place of the nat chains (tie-nat-beside-filter). The nat chains took it
// with the first of them, so a filter chain made after one of its own table goes before them all.
func TestAFilterChainBesideTheNatChains(t *testing.T) {
	h := machine(lis("0.0.0.0", 8002, "app"))
	// x and y declare different priorities, so between the two of them there is no question.
	nat := func(name string, port uint32) *rules.Chain {
		prio := map[string]int{"x": -100, "y": -90}[name]
		return base(name, rules.HookPrerouting, "nat", prio, rules.Accept, rule(name, tcp(), dport(port), redirect(8002)))
	}
	filter := base("filter", rules.HookPrerouting, "filter", -100, rules.Accept, rule("drop 80", tcp(), dport(80), v(rules.Drop)))
	want(t, Run(ruleset(tbl("ip", "t", nat("x", 80), filter)), h, probe(world, me, 80)), Filtered)
	want(t, Run(ruleset(tbl("ip", "t", filter, nat("x", 80))), h, probe(world, me, 80)), Open)
	want(t, Run(ruleset(tbl("ip", "t", nat("x", 81), filter, nat("y", 80))), h, probe(world, me, 80)), Filtered)
	want(t, Run(ruleset(tbl("ip", "t", nat("x", 81), filter), tbl("ip", "u", nat("y", 80))), h, probe(world, me, 80)), Filtered)
	undecided(t, Run(ruleset(tbl("ip", "t", filter, nat("x", 80)), tbl("ip", "u", nat("y", 81))), h, probe(world, me, 80)), []Class{Open, Filtered}, "filter of table ip t", "y of table ip u")
	undecided(t, Run(ruleset(tbl("ip", "t", filter), tbl("ip", "u", nat("y", 80))), h, probe(world, me, 80)), []Class{Open, Filtered}, "filter of table ip t", "y of table ip u")
}

// A prerouting chain at -200 shares its place with connection tracking, and nothing in the rules
// says which came first (tie-conntrack-loaded-after, tie-conntrack-loaded-before).
func TestAChainAtThePriorityOfConnectionTracking(t *testing.T) {
	h := machine(lis("0.0.0.0", 22, "sshd"), lis("0.0.0.0", 23, "telnet"), lis("0.0.0.0", 80, "web"))
	pre := func(prio int) *rules.Ruleset {
		return ruleset(tbl("inet", "t", base("pre", rules.HookPrerouting, "filter", prio, rules.Accept,
			rule("22 new", tcp(), dport(22), ctIs(rules.CtNew), v(rules.Drop)),
			rule("23 invalid", tcp(), dport(23), ctIs(rules.CtInvalid), v(rules.Drop)))))
	}
	for _, port := range []uint16{22, 23} {
		undecided(t, Run(pre(-200), h, probe(world, me, port)), []Class{Open, Filtered}, "pre of table inet t", "connection tracking")
	}
	if r := Run(pre(-200), h, probe(world, me, 80)); r.Class != Open || len(r.Unknowns) != 0 {
		t.Fatalf("port 80 is %v with %q", r.Class, r.Unknowns)
	}
	for prio, stopped := range map[int]uint16{-201: 23, -199: 22} {
		for _, port := range []uint16{22, 23} {
			class := Open
			if port == stopped {
				class = Filtered
			}
			want(t, Run(pre(prio), h, probe(world, me, port)), class)
		}
	}

	// Tracking runs once: a chain after one that saw it running sees it too.
	first := base("first", rules.HookPrerouting, "filter", -200, rules.Accept, rule("mark tracked", ctIs(rules.CtNew), setMark(1)))
	second := base("second", rules.HookPrerouting, "filter", -200, rules.Accept, rule("tracked, then not", hasMark(1), ctIs(rules.CtInvalid), v(rules.Drop)))
	want(t, Run(ruleset(tbl("inet", "t", second, first)), h, probe(world, me, 80)), Open)
}

// What a chain can do is looked for in the chains it jumps to as well, however it gets there.
func TestWhatAChainCanDo(t *testing.T) {
	c := func(name string, rs ...*rules.Rule) *rules.Chain { return &rules.Chain{Name: name, Rules: rs} }
	named := func(ref string) *rules.VerdictMap { return &rules.VerdictMap{SetRef: ref} }
	for name, x := range map[string]struct {
		rule *rules.Rule
		want deeds
	}{
		"accept":            {rule("", v(rules.Accept)), deeds{}},
		"drop":              {rule("", v(rules.Drop)), deeds{drops: true}},
		"reject":            {rule("", v(rules.Reject)), deeds{rejects: true}},
		"mark":              {rule("", setMark(1)), deeds{changes: true}},
		"copy a mark":       {rule("", &rules.CopyMark{}), deeds{changes: true}},
		"redirect":          {rule("", redirect(1)), deeds{changes: true}},
		"dnat":              {rule("", &rules.DNAT{Port: 1}), deeds{changes: true}},
		"notrack":           {rule("", &rules.Notrack{}), deeds{changes: true}},
		"unknown statement": {rule("", &rules.UnknownStmt{}), deeds{changes: true}},
		"jump":              {rule("", jump("DEEP")), deeds{drops: true, rejects: true}},
		"goto":              {rule("", &rules.Verdict{Kind: rules.Goto, Chain: "DEEP"}), deeds{drops: true, rejects: true}},
		"jump to nowhere":   {rule("", jump("GONE")), deeds{}},
		"map":               {rule("", &rules.VerdictMap{Entries: []rules.VmapEntry{{Verdict: *jump("DEEP")}}}), deeds{drops: true, rejects: true}},
		"named map":         {rule("", named("m")), deeds{true, true, true}},
	} {
		tb := tbl("inet", "t", c("top", x.rule), c("DEEP", rule("", v(rules.Drop)), rule("", jump("DEEPER"))), c("DEEPER", rule("", v(rules.Reject)), rule("", jump("DEEP"))))
		if got := deedsOf(tb, tb.Chains["top"]); got != x.want {
			t.Errorf("%s: %+v, want %+v", name, got, x.want)
		}
	}
}

// A policy counts as a rule that drops, and a chain that only accepts is in nobody's way.
func TestWhenAnOrderIsAQuestion(t *testing.T) {
	h := machine(lis("0.0.0.0", 22, "sshd"))
	refuse := rule("reject", tcp(), dport(22), v(rules.Reject))
	refuses := base("refuses", rules.HookInput, "filter", 0, rules.Accept, refuse)
	policy := base("policy", rules.HookInput, "filter", 0, rules.Drop, rule("allow 80", tcp(), dport(80), v(rules.Accept)))
	accepts := base("accepts", rules.HookInput, "filter", 0, rules.Accept, rule("allow", v(rules.Accept)))
	undecided(t, Run(ruleset(tbl("inet", "one", policy), tbl("inet", "two", refuses)), h, probe(world, me, 22)), []Class{Filtered, Rejected}, "policy of table inet one")

	// The two that differ are in one table, which settles them; the third makes no difference.
	e := New(ruleset(tbl("inet", "one", policy, refuses), tbl("inet", "two", accepts)), h)
	if r, tied := e.ways(probe(world, me, 22), false); tied || r.Class != Rejected {
		t.Errorf("got %v, tied %v; want rejected and no question of order", r.Class, tied)
	}
}

// Where the end is not known for another reason already, an order can still add a way to end.
func TestAnOrderCanAddAWayToEnd(t *testing.T) {
	h := machine(lis("0.0.0.0", 22, "sshd"))
	maybe := func(k rules.VerdictKind) *rules.Rule {
		return rule("maybe", &rules.Unknown{Why: "nobody can tell"}, v(k))
	}
	drops := tbl("inet", "drops", base("in", rules.HookInput, "filter", 0, rules.Accept, maybe(rules.Drop)))
	refuses := tbl("inet", "refuses", base("in", rules.HookInput, "filter", 0, rules.Accept, rule("reject", v(rules.Reject))))
	r := Run(ruleset(refuses, drops), h, probe(world, me, 22))
	if r.Class != Undecided || !slices.Equal(r.Possible, []Class{Rejected, Filtered}) && !slices.Equal(r.Possible, []Class{Filtered, Rejected}) {
		t.Fatalf("got %v, possible %v", r.Class, r.Possible)
	}
	mark := tbl("inet", "marks", base("in", rules.HookInput, "filter", 0, rules.Accept, rule("mark", setMark(1))))
	odd := tbl("inet", "odd", base("in", rules.HookInput, "filter", 0, rules.Accept,
		rule("maybe", &rules.Unknown{Why: "nobody can tell"}, v(rules.Drop)), rule("marked", hasMark(1), v(rules.Reject))))
	for _, rs := range []*rules.Ruleset{ruleset(mark, odd), ruleset(odd, mark)} {
		r := Run(rs, h, probe(world, me, 22))
		want := []Class{Open, Filtered, Rejected}
		slices.Sort(want)
		if r.Class != Undecided || !slices.Equal(r.Possible, want) || len(r.Unknowns) != 2 {
			t.Fatalf("got %v, possible %v, reasons %q; want all three ends and both reasons", r.Class, r.Possible, r.Unknowns)
		}
	}
}

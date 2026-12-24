package ipt

// Each test in this file holds a line that a mutation run showed could be changed without any
// test of this package noticing. docs/mutation-testing.md has the run.

import (
	"reflect"
	"strings"
	"testing"

	"github.com/gallowforge/seaward/internal/rules"
)

// reads parses one rule of a table and gives the model back as the dump prints it, a line for
// each expression.
func reads(t *testing.T, table, chain, rest string) []string {
	t.Helper()
	text := header(table) + "-A " + chain + " " + rest + "\nCOMMIT\n"
	tables, _, err := ParseSave(text, Options{Family: "ip", SetDims: testDims})
	if err != nil {
		t.Fatalf("%s: %v", rest, err)
	}
	var out []string
	for _, e := range tables[0].Chains[chain].Rules[0].Exprs {
		out = append(out, dumpExpr(e))
	}
	return out
}

type readCase struct {
	rest string
	want []string
}

func runReads(t *testing.T, table, chain string, cases []readCase) {
	t.Helper()
	for _, c := range cases {
		if got := reads(t, table, chain, c.rest); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s\n  got:  %q\n  want: %q", c.rest, got, c.want)
		}
	}
}

// A quoted word is never an option name, and neither is a word without its two dashes. The words
// after it are read as if it were not there.
func TestAWordThatOnlyLooksLikeAnOption(t *testing.T) {
	runReads(t, "filter", "INPUT", []readCase{
		{`-p tcp -m tcp "--dport" -s 192.0.2.1 -j DROP`, []string{
			"match l4proto in {6}", "unknown: the tcp match has an option seaward does not know (----dport)", "match saddr in {192.0.2.1/32}", "drop"}},
		{`-p tcp -m tcp dport -s 192.0.2.1 -j DROP`, []string{
			"match l4proto in {6}", "unknown: the tcp match has an option seaward does not know (--dport)", "match saddr in {192.0.2.1/32}", "drop"}},
	})
}

// A rule that breaks off: after an option that wants a value, after a "!", after -s, after -j.
func TestARuleThatBreaksOff(t *testing.T) {
	runReads(t, "filter", "INPUT", []readCase{
		{`-p tcp -m tcp --dport`, []string{"match l4proto in {6}", "unknown: the tcp match option --dport is missing its value"}},
		{`-p tcp -m tcp !`, []string{"match l4proto in {6}", "unknown: the tcp match has an option seaward does not know (--!)"}},
		{`-s`, []string{"unknown: the option -s has no value"}},
		{`-j`, []string{"unknown: the rule has a target seaward cannot read"}},
	})
	runReads(t, "nat", "PREROUTING", []readCase{
		{`-p tcp -j REDIRECT --to-ports`, []string{"match l4proto in {6}", "redirect"}},
	})
}

// A "!" in front of one of iptables' own options ends the options of the match before it and
// belongs to the option after it.
func TestANegationAfterTheOptionsOfAMatch(t *testing.T) {
	runReads(t, "filter", "INPUT", []readCase{
		{`-p tcp -m tcp --dport 80 ! -s 192.0.2.0/24 -j DROP`, []string{
			"match l4proto in {6}", "match dport in {80}", "match saddr not in {192.0.2.0/24}", "drop"}},
		// Whether the word before the "!" was quoted makes no difference.
		{`-m comment --comment "x" ! -s 192.0.2.0/24 -j DROP`, []string{"always: comment: x", "match saddr not in {192.0.2.0/24}", "drop"}},
	})
}

// What iptables itself refuses is not read as if it were allowed: a match without a name, a "!"
// in front of a target, an option of a protocol that has no options.
func TestWhatIptablesWouldRefuse(t *testing.T) {
	runReads(t, "filter", "INPUT", []readCase{
		{`-m "" -j DROP`, []string{"unknown: the rule names a match (-m) without saying which", "drop"}},
		{`! -j DROP`, []string{"unknown: the rule has a target seaward cannot read"}},
		{`-p gre --dport 80 -j DROP`, []string{
			"match l4proto in {47}", "unknown: the rule has words seaward does not understand (--dport 80)", "drop"}},
	})
}

// The ends of a prefix length, and a mask of the other IP version.
func TestPrefixLengthsAndMasksAtTheirEdges(t *testing.T) {
	runReads(t, "filter", "INPUT", []readCase{
		{`-s 0.0.0.0/0 -j DROP`, []string{"match saddr in {0.0.0.0/0}", "drop"}},
		{`-s 192.0.2.7/32 -j DROP`, []string{"match saddr in {192.0.2.7/32}", "drop"}},
		{`-s 192.0.2.0/33 -j DROP`, []string{"unknown: the source address 192.0.2.0/33 has a prefix length out of range", "drop"}},
		{`-s 192.0.2.0/ffff:: -j DROP`, []string{"unknown: the source address 192.0.2.0/ffff:: has a mask seaward cannot read", "drop"}},
	})
}

// One unreadable half is enough to make a pair unreadable: TCP flags, an address range.
func TestOneUnreadableHalf(t *testing.T) {
	runReads(t, "filter", "INPUT", []readCase{
		{`-p tcp -m tcp --tcp-flags BOGUS SYN -j DROP`, []string{
			"match l4proto in {6}", "unknown: the tcp match flags BOGUS SYN are not ones seaward can read", "drop"}},
		{`-p tcp -m tcp --tcp-flags SYN BOGUS -j DROP`, []string{
			"match l4proto in {6}", "unknown: the tcp match flags SYN BOGUS are not ones seaward can read", "drop"}},
		{`-m iprange --src-range 192.0.2.1-2001:db8::1 -j DROP`, []string{
			"unknown: the iprange match range 192.0.2.1-2001:db8::1 is not one seaward can read", "drop"}},
	})
}

// An ICMP type given as a number may be any digit, 9 included.
func TestAnICMPTypeOfNine(t *testing.T) {
	runReads(t, "filter", "INPUT", []readCase{
		{`-p icmp -m icmp --icmp-type 9 -j DROP`, []string{"match l4proto in {1}", "match icmp-type in {9}", "drop"}},
	})
}

// A first connection counts as one connection, so "above 1" does not match it and "up to 1" does.
func TestConnlimitAtOne(t *testing.T) {
	runReads(t, "filter", "INPUT", []readCase{
		{`-m connlimit --connlimit-above 1 -j DROP`, []string{"never: connection count --connlimit-above 1 (a first connection counts 1)", "drop"}},
		{`-m connlimit --connlimit-above 0 -j DROP`, []string{"always: connection count --connlimit-above 0 (a first connection counts 1)", "drop"}},
		{`-m connlimit --connlimit-upto 1 -j DROP`, []string{"always: connection count --connlimit-upto 1 (a first connection counts 1)", "drop"}},
		{`-m connlimit --connlimit-upto 0 -j DROP`, []string{"never: connection count --connlimit-upto 0 (a first connection counts 1)", "drop"}},
	})
}

// The forms of --to-destination that are not read, and the smallest range that is.
func TestDestinationsOfARewriteAtTheirEdges(t *testing.T) {
	unread := func(dest string) []string {
		return []string{"match l4proto in {6}", "unknown statement: the DNAT target destination " + dest + " is not one seaward can read"}
	}
	runReads(t, "nat", "PREROUTING", []readCase{
		{`-p tcp -j DNAT --to-destination 192.0.2.1-2001:db8::1`, unread("192.0.2.1-2001:db8::1")},
		{`-p tcp -j DNAT --to-destination :0`, unread(":0")},
		{`-p tcp -j DNAT --to-destination 192.0.2.1:80-70`, unread("192.0.2.1:80-70")},
		{`-p tcp -j DNAT --to-destination 192.0.2.1:80-abc`, unread("192.0.2.1:80-abc")},
		{`-p tcp -j DNAT --to-destination 192.0.2.1:80-80`, []string{"match l4proto in {6}", "dnat addr 192.0.2.1 port 80-80"}},
	})
}

// What other rules do to a list or a set, at the edges: a "--set" in the middle of a rule counts,
// a check alone fills nothing, a check for as many hits as there are "--set" rules can already
// hold, and of the SET target's options only those that add to a set fill it.
func TestFilledByOtherRulesAtTheEdges(t *testing.T) {
	text := header("filter") + `-A INPUT -m recent --set --name MID --mask 255.255.255.255 --rsource -p tcp -m tcp --dport 22
-A INPUT -m recent --rcheck --name MID --mask 255.255.255.255 --rsource -j DROP
-A INPUT -m recent --rcheck --hitcount 1 --name MID --mask 255.255.255.255 --rsource -j DROP
-A INPUT -m recent --rcheck --hitcount 2 --name MID --mask 255.255.255.255 --rsource -j DROP
-A INPUT -m recent --rcheck --name ALONE --mask 255.255.255.255 --rsource -p tcp -m tcp --dport 22 -j DROP
-A INPUT -m recent --rcheck --name ALONE --mask 255.255.255.255 --rsource -j DROP
-A INPUT -j SET --del-set emptied src
-A INPUT -m set --match-set emptied src -j DROP
-A INPUT -j SET --map-set mapped src
-A INPUT -m set --match-set mapped src -j DROP
COMMIT
`
	tables, _, err := ParseSave(text, Options{SetDims: map[string][]string{"emptied": {"ip"}, "mapped": {"ip"}}})
	if err != nil {
		t.Fatal(err)
	}
	rs := tables[0].Chains["INPUT"].Rules
	src := rules.Field{Name: rules.FSaddr}
	for i, want := range map[int][]rules.Expr{
		1: {unk("list MID, which other rules fill"), verdict(rules.Drop)},
		2: {unk("list MID, which other rules fill"), verdict(rules.Drop)},
		3: {never(), verdict(rules.Drop)},
		4: {never(), eq(rules.FL4Proto, num(6)), eq(rules.FDport, num(22)), verdict(rules.Drop)},
		5: {never(), verdict(rules.Drop)},
		7: {setRef("emptied", false, src), verdict(rules.Drop)},
		9: {unk("ipset mapped is also filled by a rule"), verdict(rules.Drop)},
	} {
		if !same(rs[i].Exprs, want) {
			t.Errorf("%s\n%s", rs[i].Text, dumpList(rs[i].Exprs))
		}
	}
}

// What a save text may leave out: the counters of a chain, and everything after the chain's name
// in a rule.
func TestTheShortestLinesOfASaveText(t *testing.T) {
	tables, _, err := ParseSave("*filter\n:INPUT DROP\n-A INPUT\nCOMMIT\n", Options{})
	if err != nil {
		t.Fatal(err)
	}
	in := tables[0].Chains["INPUT"]
	if in.Policy != rules.Drop || len(in.Rules) != 1 || len(in.Rules[0].Exprs) != 0 || in.Rules[0].Text != "-A INPUT" {
		t.Errorf("chain: %+v", in)
	}
}

// An error names the line it is about, and quotes it in full up to sixty characters.
func TestAnErrorNamesItsLine(t *testing.T) {
	sixty := ":" + strings.Repeat("x", 59)
	for text, want := range map[string]string{
		"*filter\n:INPUT ACCEPT [0:0]\n\n:OUTPUT\nCOMMIT\n": `ipt: line 4: chain line ":OUTPUT" has no policy`,
		"*filter\n" + sixty + "\nCOMMIT\n":                  `ipt: line 2: chain line "` + sixty + `" has no policy`,
		"*filter\n" + sixty + "y\nCOMMIT\n":                 `ipt: line 2: chain line "` + sixty + `..." has no policy`,
	} {
		if _, _, err := ParseSave(text, Options{}); err == nil || err.Error() != want {
			t.Errorf("%q: err %v, want %s", text, err, want)
		}
	}
}

// A line that says a table is incompatible and names none is not taken for a table.
func TestAnIncompatibleLineThatNamesNoTable(t *testing.T) {
	got := Incompatible("# Table `' is incompatible, use 'nft' tool.\n# Table `filter' is incompatible, use 'nft' tool.\n")
	if !reflect.DeepEqual(got, []string{"filter"}) {
		t.Errorf("Incompatible = %q, want filter alone", got)
	}
}

// The notes of an ipset listing name the line they are about, and a setting or a protocol that
// cannot be read leaves the set incomplete with the reason.
func TestIPSetLinesAtTheEdges(t *testing.T) {
	sets, _, notes, err := ParseIPSet("create a hash:ip\nadd a\ncreate b hash:ip family\n")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(notes, []string{"line 2 of the ipset save output is too short to mean anything"}) {
		t.Errorf("notes: %q", notes)
	}
	if b := sets[rules.SetKey("", "", "b")]; b == nil || !b.Incomplete || b.Why != "the ipset setting family has no value" {
		t.Errorf("b: %+v", b)
	}
	// A line that cannot be read leaves the set it names incomplete. One that names no set, or a
	// set nobody created, is noted and nothing more.
	sets, _, notes, err = ParseIPSet("create a hash:ip\n\nadd a \"192.0.2.1\n\"oops\nadd ghost \"192.0.2.1\n")
	if err != nil || len(notes) != 3 || !strings.HasPrefix(notes[0], "line 3 of the ipset save output could not be read") {
		t.Errorf("notes: %q, err %v", notes, err)
	}
	if a := sets[rules.SetKey("", "", "a")]; a == nil || !a.Incomplete || a.Why != "a line of the set could not be read" || len(sets) != 1 {
		t.Errorf("a: %+v, of %d sets", a, len(sets))
	}
	for _, proto := range []string{"bogus", "all"} {
		sets, _, _, err = ParseIPSet("create m hash:ip,port\nadd m 192.0.2.1," + proto + ":80\n")
		if err != nil {
			t.Fatal(err)
		}
		want := "an element uses the protocol " + proto + ", which seaward cannot read"
		if m := sets[rules.SetKey("", "", "m")]; m == nil || !m.Incomplete || m.Why != want {
			t.Errorf("%s: %+v", proto, m)
		}
	}
}

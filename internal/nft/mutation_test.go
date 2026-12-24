package nft

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/gallowforge/seaward/internal/rules"
)

// Each test in this file holds a line that a mutation run showed could be changed without any
// test of this package noticing. docs/mutation-testing.md has the run.

// The small pieces of a listing the tests below are written with, as "nft -j" writes them.

var (
	saddr = pl("ip", "saddr")
	dport = pl("tcp", "dport")
)

// pl is a field of a header: "ip saddr", "tcp dport".
func pl(proto, field string) string {
	return fmt.Sprintf(`{"payload": {"protocol": %q, "field": %q}}`, proto, field)
}

// mt is a "meta" key.
func mt(key string) string { return fmt.Sprintf(`{"meta": {"key": %q}}`, key) }

// ctk is a "ct" key, with a direction when one is given.
func ctk(key, dir string) string {
	if dir == "" {
		return fmt.Sprintf(`{"ct": {"key": %q}}`, key)
	}
	return fmt.Sprintf(`{"ct": {"key": %q, "dir": %q}}`, key, dir)
}

// cmp is a comparison of a key with a value.
func cmp(op, left, right string) string {
	return fmt.Sprintf(`{"match": {"op": %q, "left": %s, "right": %s}}`, op, left, right)
}

// and is a key under a mask.
func and(left, mask string) string { return fmt.Sprintf(`{"&": [%s, %s]}`, left, mask) }

// concat is several keys, or several values, side by side.
func concat(parts ...string) string { return `{"concat": [` + strings.Join(parts, ", ") + `]}` }

// fib is a route lookup.
func fib(result, flags string) string {
	return fmt.Sprintf(`{"fib": {"result": %q, "flags": [%s]}}`, result, flags)
}

func limit(body string) string { return `{"limit": {` + body + `}}` }

func dnat(body string) string { return `{"dnat": {` + body + `}}` }

func vmap(key, data string) string {
	return fmt.Sprintf(`{"vmap": {"key": %s, "data": %s}}`, key, data)
}

// mapOf is a map written into a rule: a key and the pairs it is looked up in.
func mapOf(key, pairs string) string {
	return fmt.Sprintf(`{"map": {"key": %s, "data": {"set": [%s]}}}`, key, pairs)
}

func mangle(key, value string) string {
	return fmt.Sprintf(`{"mangle": {"key": %s, "value": %s}}`, key, value)
}

func xt(typ, name string) string {
	return fmt.Sprintf(`{"xt": {"type": %q, "name": %q}}`, typ, name)
}

// oneRule is a listing that holds one rule, in the chain c of the table t.
func oneRule(t *testing.T, family string, exprs ...string) []*rules.Rule {
	t.Helper()
	rs := listing(t, tbl(family, "t"), hooked(family, "t", "c", "input", 0, "accept"), ruleIn(family, "t", "c", exprs...))
	return rs.Tables[0].Chains["c"].Rules
}

// reads gives what the reader makes of one rule: the parts of every model rule it becomes, with
// a line of dashes between two of them.
func reads(t *testing.T, family string, exprs ...string) []string {
	t.Helper()
	var out []string
	for i, r := range oneRule(t, family, exprs...) {
		if i > 0 {
			out = append(out, "--")
		}
		for _, x := range r.Exprs {
			out = append(out, dumpExpr(x))
		}
	}
	return out
}

// reading is one rule and what the reader must make of it.
type reading struct {
	family string
	exprs  []string
	want   []string
}

func checkReadings(t *testing.T, cases []reading) {
	t.Helper()
	for _, c := range cases {
		if got := reads(t, c.family, c.exprs...); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s %s:\n  got  %q\n  want %q", c.family, c.exprs, got, c.want)
		}
	}
}

// shown is one rule and the text it must be shown as.
type shown struct {
	family string
	exprs  []string
	want   string
}

func checkShown(t *testing.T, cases []shown) {
	t.Helper()
	for _, c := range cases {
		if got := oneRule(t, c.family, c.exprs...)[0].Text; got != c.want {
			t.Errorf("%s %s:\n  got  %s\n  want %s", c.family, c.exprs, got, c.want)
		}
	}
}

// A value the key cannot hold, or one that is not a value at all, is an honest unknown: the
// protocol the key implies is still required, and nothing is matched by guesswork.
func TestAValueThatIsNotOne(t *testing.T) {
	checkReadings(t, []reading{
		{"inet", []string{cmp("==", mt("l4proto"), `"mptcp"`)},
			[]string{"UNKNOWN the meta l4proto match compares against a value seaward cannot read"}},
		{"inet", []string{cmp("==", dport, `70000`)},
			[]string{"match l4proto in {6}", "UNKNOWN the tcp dport match compares against a value seaward cannot read"}},
		{"inet", []string{cmp("==", dport, `65535`)},
			[]string{"match l4proto in {6}", "match dport in {65535}"}},
		{"inet", []string{cmp("==", dport, `true`)},
			[]string{"match l4proto in {6}", "UNKNOWN the tcp dport match compares against a value seaward cannot read"}},
		{"inet", []string{cmp("==", dport, `{"set": 5}`)},
			[]string{"match l4proto in {6}", "UNKNOWN the tcp dport match compares against a value seaward cannot read"}},
		{"inet", []string{cmp("==", dport, `{"set": [{"elem": 5}]}`)},
			[]string{"match l4proto in {6}", "UNKNOWN the tcp dport match compares against a value seaward cannot read"}},
		{"inet", []string{cmp("==", dport, `{"set": [{"elem": {"timeout": 5}}]}`)},
			[]string{"match l4proto in {6}", "UNKNOWN the tcp dport match compares against a value seaward cannot read"}},
		{"inet", []string{cmp("==", dport, `{"prefix": {"addr": "::", "len": 0}}`)},
			[]string{"match l4proto in {6}", "UNKNOWN the tcp dport match compares against a value seaward cannot read"}},
		{"inet", []string{cmp("==", pl("ip6", "saddr"), `"bogus"`)},
			[]string{"match nfproto in {6}", "UNKNOWN the ip6 saddr match compares against a value seaward cannot read"}},
		{"inet", []string{cmp("==", pl("ip6", "saddr"), `"fe80::1%eth0"`)},
			[]string{"match nfproto in {6}", "UNKNOWN the ip6 saddr match compares against a value seaward cannot read"}},
		{"inet", []string{cmp("==", `{"concat": 5}`, `1`)},
			[]string{"UNKNOWN the concat match is not one seaward understands"}},
		{"inet", []string{cmp("==", concat(mt("length"), mt("cpu")), `1`)},
			[]string{"UNKNOWN the meta length match looks at the packet's length, which seaward does not model"}},
	})
}

// The longest prefix and a range of one are values like any other. One step past them is not.
func TestPrefixesAndRangesAtTheirEdges(t *testing.T) {
	checkReadings(t, []reading{
		{"inet", []string{cmp("==", saddr, `{"prefix": {"addr": "192.0.2.1", "len": 32}}`)},
			[]string{"match nfproto in {4}", "match saddr in {192.0.2.1}"}},
		{"inet", []string{cmp("==", saddr, `{"prefix": {"addr": "192.0.2.0", "len": 33}}`)},
			[]string{"match nfproto in {4}", "UNKNOWN the ip saddr match compares against a value seaward cannot read"}},
		{"inet", []string{cmp("==", saddr, `{"prefix": {"addr": "bogus", "len": 0}}`)},
			[]string{"match nfproto in {4}", "UNKNOWN the ip saddr match compares against a value seaward cannot read"}},
		{"inet", []string{cmp("==", saddr, `{"prefix": {"addr": "192.0.2.0"}}`)},
			[]string{"match nfproto in {4}", "UNKNOWN the ip saddr match compares against a value seaward cannot read"}},
		{"inet", []string{cmp("==", saddr, `{"range": ["192.0.2.1", "192.0.2.1"]}`)},
			[]string{"match nfproto in {4}", "match saddr in {192.0.2.1-192.0.2.1}"}},
		{"inet", []string{cmp("==", saddr, `{"range": ["192.0.2.9", "192.0.2.1"]}`)},
			[]string{"match nfproto in {4}", "UNKNOWN the ip saddr match compares against a value seaward cannot read"}},
		{"inet", []string{cmp("==", saddr, `{"range": ["bogus", "192.0.2.9"]}`)},
			[]string{"match nfproto in {4}", "UNKNOWN the ip saddr match compares against a value seaward cannot read"}},
		{"inet", []string{cmp("==", saddr, `{"range": ["192.0.2.1", "bogus"]}`)},
			[]string{"match nfproto in {4}", "UNKNOWN the ip saddr match compares against a value seaward cannot read"}},
		{"inet", []string{cmp("==", dport, `{"range": [80, 80]}`)},
			[]string{"match l4proto in {6}", "match dport in {80}"}},
		{"inet", []string{cmp("==", dport, `{"range": [90, 80]}`)},
			[]string{"match l4proto in {6}", "UNKNOWN the tcp dport match compares against a value seaward cannot read"}},
		{"inet", []string{cmp("==", dport, `{"range": ["bogus", 80]}`)},
			[]string{"match l4proto in {6}", "UNKNOWN the tcp dport match compares against a value seaward cannot read"}},
		{"inet", []string{cmp("==", dport, `{"range": [80, "bogus"]}`)},
			[]string{"match l4proto in {6}", "UNKNOWN the tcp dport match compares against a value seaward cannot read"}},
	})
}

// A pair of keys is compared against pairs. An entry with one half, or a range where a pair
// belongs, is not read; of the comparisons only "is one of" and "is none of" make sense.
func TestTwoKeysTogether(t *testing.T) {
	checkReadings(t, []reading{
		{"inet", []string{cmp("==", concat(saddr, dport), `{"set": [{"concat": ["192.0.2.1", 80]}]}`)},
			[]string{"match nfproto in {4}", "match l4proto in {6}", "match saddr . dport in {192.0.2.1 . 80}"}},
		{"inet", []string{cmp("in", concat(saddr, dport), `{"set": [{"concat": ["192.0.2.1", 80]}]}`)},
			[]string{"match nfproto in {4}", "match l4proto in {6}", "match saddr . dport in {192.0.2.1 . 80}"}},
		{"inet", []string{cmp("!=", concat(saddr, dport), `{"set": [{"concat": ["192.0.2.1", 80]}]}`)},
			[]string{"match nfproto in {4}", "match l4proto in {6}", "match saddr . dport not in {192.0.2.1 . 80}"}},
		{"inet", []string{cmp("<", concat(saddr, dport), `{"set": [{"concat": ["192.0.2.1", 80]}]}`)},
			[]string{"match nfproto in {4}", "match l4proto in {6}", "UNKNOWN the ip saddr . tcp dport match uses a comparison (<) seaward does not know"}},
		{"inet", []string{cmp("==", concat(saddr, dport), `{"set": [{"concat": ["192.0.2.1"]}]}`)},
			[]string{"match nfproto in {4}", "match l4proto in {6}", "UNKNOWN the ip saddr . tcp dport match compares against values seaward cannot read"}},
		{"inet", []string{cmp("==", concat(saddr, dport), `{"range": ["192.0.2.1", 80]}`)},
			[]string{"match nfproto in {4}", "match l4proto in {6}", "UNKNOWN the ip saddr . tcp dport match compares against values seaward cannot read"}},
	})
}

// Each part of a packet the model leaves out is named for what it is.
func TestPartsOfAPacketThatAreNotModelled(t *testing.T) {
	checkReadings(t, []reading{
		{"inet", []string{cmp("==", `{"payload": {"field": "saddr"}}`, `1`)},
			[]string{"UNKNOWN the raw payload match looks inside the packet's data, which seaward does not model"}},
		{"inet", []string{cmp("==", pl("ether", "saddr"), `"00:11:22:33:44:55"`)},
			[]string{"UNKNOWN the ether saddr match looks at the sender's hardware (MAC) address, which seaward does not model"}},
		{"inet", []string{cmp("==", pl("ether", "daddr"), `"00:11:22:33:44:55"`)},
			[]string{"UNKNOWN the ether daddr match looks at the frame the packet travelled in, which seaward does not model"}},
		{"inet", []string{cmp("==", pl("arp", "saddr ip"), `"192.0.2.1"`)},
			[]string{"UNKNOWN the arp saddr ip match looks at the frame the packet travelled in, which seaward does not model"}},
		{"inet", []string{cmp("==", pl("icmp", "code"), `1`)},
			[]string{"match nfproto in {4}", "match l4proto in {1}", "UNKNOWN the icmp match checks the code of an ICMP message, and seaward models only the type"}},
		{"inet", []string{cmp("==", pl("icmp", "id"), `1`)},
			[]string{"match nfproto in {4}", "match l4proto in {1}", "UNKNOWN the icmp id match looks at a part of the packet's header that seaward does not track"}},
		{"inet", []string{cmp("==", pl("tcp", "code"), `1`)},
			[]string{"match l4proto in {6}", "UNKNOWN the tcp code match looks at a part of the packet's header that seaward does not track"}},
	})
}

// "ct original daddr" is the one address of a tracked connection the model keeps: the place the
// first packet was sent to. It needs a family, from the table or from the key itself. The reply
// direction, the source and a key with no direction are not kept.
func TestWhereAConnectionFirstWentTo(t *testing.T) {
	checkReadings(t, []reading{
		{"ip", []string{cmp("==", ctk("daddr", "original"), `"192.0.2.1"`)},
			[]string{"match ct-orig-daddr in {192.0.2.1}"}},
		{"ip6", []string{cmp("==", ctk("daddr", "original"), `"2001:db8::1"`)},
			[]string{"match ct-orig-daddr in {2001:db8::1}"}},
		{"inet", []string{cmp("==", ctk("daddr", "original"), `"192.0.2.1"`)},
			[]string{"UNKNOWN the ct original daddr match looks at a detail of the tracked connection, which seaward does not model"}},
		{"inet", []string{cmp("==", ctk("ip daddr", "original"), `"192.0.2.1"`)},
			[]string{"match ct-orig-daddr in {192.0.2.1}"}},
		{"inet", []string{cmp("==", ctk("ip6 daddr", "original"), `"2001:db8::1"`)},
			[]string{"match ct-orig-daddr in {2001:db8::1}"}},
		{"ip", []string{cmp("==", ctk("ip6 daddr", "original"), `"2001:db8::1"`)},
			[]string{"match ct-orig-daddr in {2001:db8::1}"}},
		{"ip6", []string{cmp("==", ctk("ip daddr", "original"), `"192.0.2.1"`)},
			[]string{"match ct-orig-daddr in {192.0.2.1}"}},
		{"ip", []string{cmp("==", ctk("daddr", "reply"), `"192.0.2.1"`)},
			[]string{"UNKNOWN the ct reply daddr match looks at a detail of the tracked connection, which seaward does not model"}},
		{"ip6", []string{cmp("==", ctk("daddr", "reply"), `"2001:db8::1"`)},
			[]string{"UNKNOWN the ct reply daddr match looks at a detail of the tracked connection, which seaward does not model"}},
		{"ip", []string{cmp("==", ctk("ip daddr", "reply"), `"192.0.2.1"`)},
			[]string{"UNKNOWN the ct reply ip daddr match looks at a detail of the tracked connection, which seaward does not model"}},
		{"ip", []string{cmp("==", ctk("ip6 daddr", "reply"), `"2001:db8::1"`)},
			[]string{"UNKNOWN the ct reply ip6 daddr match looks at a detail of the tracked connection, which seaward does not model"}},
		{"ip", []string{cmp("==", ctk("saddr", "original"), `"192.0.2.1"`)},
			[]string{"UNKNOWN the ct original saddr match looks at a detail of the tracked connection, which seaward does not model"}},
		{"ip6", []string{cmp("==", ctk("saddr", "original"), `"2001:db8::1"`)},
			[]string{"UNKNOWN the ct original saddr match looks at a detail of the tracked connection, which seaward does not model"}},
		{"ip", []string{cmp("==", ctk("daddr", ""), `"192.0.2.1"`)},
			[]string{"UNKNOWN the ct daddr match looks at a detail of the tracked connection, which seaward does not model"}},
	})
}

// A port match brings its protocol along unless the rule already settled on exactly that one.
func TestAProtocolTheRuleAlreadyNamed(t *testing.T) {
	checkReadings(t, []reading{
		{"inet", []string{cmp("==", mt("l4proto"), `6`), cmp("==", dport, `22`)},
			[]string{"match l4proto in {6}", "match dport in {22}"}},
		{"inet", []string{cmp("==", mt("l4proto"), `{"range": [6, 17]}`), cmp("==", dport, `22`)},
			[]string{"match l4proto in {6-17}", "match l4proto in {6}", "match dport in {22}"}},
	})
}

// nft writes "tcp flags ! syn" for "syn is not set". For flags and states that is a match; for
// anything else it is a comparison the reader does not know.
func TestABangForNot(t *testing.T) {
	checkReadings(t, []reading{
		{"inet", []string{cmp("!", ctk("state", ""), `"established"`)},
			[]string{"match ctstate not in {2}"}},
		{"inet", []string{cmp("!", pl("tcp", "flags"), `"syn"`)},
			[]string{"match l4proto in {6}", "match tcpflags&0x2 in {0}"}},
		{"inet", []string{cmp("!", and(pl("tcp", "flags"), `["syn", "ack"]`), `"syn"`)},
			[]string{"match l4proto in {6}", "UNKNOWN the tcp flags match uses a comparison (!) seaward does not know for it"}},
		{"inet", []string{cmp("!", dport, `22`)},
			[]string{"match l4proto in {6}", "UNKNOWN the tcp dport match uses a comparison (!) seaward does not know for it"}},
	})
}

// Below the smallest value and above the largest there is nothing, which is a match of nothing
// and not an unknown.
func TestSmallerAndLargerAtTheEdges(t *testing.T) {
	checkReadings(t, []reading{
		{"inet", []string{cmp("<", saddr, `"192.0.2.1"`)},
			[]string{"match nfproto in {4}", "match saddr in {0.0.0.0-192.0.2.0}"}},
		{"inet", []string{cmp("<", saddr, `"0.0.0.0"`)},
			[]string{"match nfproto in {4}", "match saddr in {}"}},
		{"inet", []string{cmp(">", saddr, `"255.255.255.255"`)},
			[]string{"match nfproto in {4}", "match saddr in {}"}},
		{"inet", []string{cmp("<", dport, `0`)},
			[]string{"match l4proto in {6}", "match dport in {}"}},
		{"inet", []string{cmp(">", dport, `65535`)},
			[]string{"match l4proto in {6}", "match dport in {}"}},
		{"inet", []string{cmp("<", dport, `"bogus"`)},
			[]string{"match l4proto in {6}", "UNKNOWN the tcp dport match compares sizes (<) in a way seaward cannot read"}},
		{"inet", []string{cmp("<", ctk("state", ""), `"established"`)},
			[]string{"UNKNOWN the ct state match compares sizes (<) in a way seaward cannot read"}},
	})
}

// "ip saddr & mask == value" is a network when the mask is a run of ones from the left, one bit
// and all thirty-two included. A mask with gaps is named as that.
func TestMaskedAddresses(t *testing.T) {
	checkReadings(t, []reading{
		{"inet", []string{cmp("==", and(saddr, `"255.255.255.0"`), `"192.0.2.0"`)},
			[]string{"match nfproto in {4}", "match saddr in {192.0.2.0/24}"}},
		{"inet", []string{cmp("!=", and(saddr, `"255.255.255.0"`), `"192.0.2.0"`)},
			[]string{"match nfproto in {4}", "match saddr not in {192.0.2.0/24}"}},
		{"inet", []string{cmp("==", and(saddr, `"128.0.0.0"`), `"128.0.0.0"`)},
			[]string{"match nfproto in {4}", "match saddr in {128.0.0.0/1}"}},
		{"inet", []string{cmp("==", and(saddr, `"255.255.255.255"`), `"192.0.2.7"`)},
			[]string{"match nfproto in {4}", "match saddr in {192.0.2.7}"}},
		{"inet", []string{cmp("==", and(saddr, `"255.0.255.0"`), `"192.0.2.0"`)},
			[]string{"match nfproto in {4}", "UNKNOWN the source address match (ip saddr & 255.0.255.0) has a mask with gaps in it, which seaward cannot represent"}},
		{"inet", []string{cmp("==", and(pl("ip", "daddr"), `"255.0.255.0"`), `"192.0.2.0"`)},
			[]string{"match nfproto in {4}", "UNKNOWN the destination address match (ip daddr & 255.0.255.0) has a mask with gaps in it, which seaward cannot represent"}},
		{"inet", []string{cmp("==", and(saddr, `"0.0.0.1"`), `"0.0.0.1"`)},
			[]string{"match nfproto in {4}", "UNKNOWN the source address match (ip saddr & 0.0.0.1) has a mask with gaps in it, which seaward cannot represent"}},
		{"inet", []string{cmp("<", and(saddr, `"255.255.255.0"`), `"192.0.2.0"`)},
			[]string{"match nfproto in {4}", "UNKNOWN the ip saddr match looks at some bits of the value only, in a way seaward cannot read"}},
		{"inet", []string{cmp("==", and(saddr, `"bogus"`), `"192.0.2.0"`)},
			[]string{"match nfproto in {4}", "UNKNOWN the ip saddr match looks at some bits of the value only, in a way seaward cannot read"}},
		{"inet", []string{cmp("==", and(saddr, `"255.255.255.0"`), `"bogus"`)},
			[]string{"match nfproto in {4}", "UNKNOWN the ip saddr match looks at some bits of the value only, in a way seaward cannot read"}},
	})
}

// "ip frag-off & 0x1fff != 0" is iptables' -f. A first packet is never a later fragment. Any
// other mask, value or comparison of the field is not that test.
func TestLaterFragments(t *testing.T) {
	checkReadings(t, []reading{
		{"inet", []string{cmp("!=", and(pl("ip", "frag-off"), `8191`), `0`)},
			[]string{"match nfproto in {4}", "never (later fragments only (ip frag-off): a first packet is never a later fragment)"}},
		{"inet", []string{cmp("==", and(pl("ip", "frag-off"), `8191`), `0`)},
			[]string{"match nfproto in {4}", "always (not a later fragment (ip frag-off): a first packet is never one)"}},
		{"inet", []string{cmp("!=", and(pl("ip", "frag-off"), `8191`), `5`)},
			[]string{"match nfproto in {4}", "UNKNOWN the ip frag-off match looks at a part of the packet's header that seaward does not track"}},
		{"inet", []string{cmp("!=", and(pl("ip", "frag-off"), `8192`), `0`)},
			[]string{"match nfproto in {4}", "UNKNOWN the ip frag-off match looks at a part of the packet's header that seaward does not track"}},
		{"inet", []string{cmp("!=", and(pl("ip", "frag-off"), `8191`), `"x"`)},
			[]string{"match nfproto in {4}", "UNKNOWN the ip frag-off match looks at a part of the packet's header that seaward does not track"}},
		{"inet", []string{cmp("!=", and(pl("ip", "frag-off"), `"x"`), `0`)},
			[]string{"match nfproto in {4}", "UNKNOWN the ip frag-off match looks at a part of the packet's header that seaward does not track"}},
		{"inet", []string{cmp("<", and(pl("ip", "frag-off"), `8191`), `0`)},
			[]string{"match nfproto in {4}", "UNKNOWN the ip frag-off match looks at a part of the packet's header that seaward does not track"}},
	})
}

// "fib saddr . iif oif missing" is the reverse path filter, with or without the mark. Looked up
// by destination, compared another way or against a number other than zero, it is a route lookup.
func TestTheReversePathCheck(t *testing.T) {
	checkReadings(t, []reading{
		{"inet", []string{cmp("==", fib("oif", `"saddr", "iif"`), `false`)},
			[]string{"match rpf-ok in {0}"}},
		{"inet", []string{cmp("!=", fib("oif", `"saddr", "iif"`), `false`)},
			[]string{"match rpf-ok in {1}"}},
		{"inet", []string{cmp("==", fib("oif", `"saddr", "iif"`), `true`)},
			[]string{"match rpf-ok in {1}"}},
		{"inet", []string{cmp("==", fib("oif", `"saddr", "mark", "iif"`), `false`)},
			[]string{"match rpf-ok in {0}"}},
		{"inet", []string{cmp("==", fib("oif", `"saddr", "iif"`), `0`)},
			[]string{"match rpf-ok in {0}"}},
		{"inet", []string{cmp("==", fib("oif", `"saddr", "iif"`), `1`)},
			[]string{"UNKNOWN the fib saddr . iif oif match looks up a route for the packet, which seaward does not model"}},
		{"inet", []string{cmp("==", fib("oif", `"daddr", "iif"`), `false`)},
			[]string{"UNKNOWN the fib daddr . iif oif match looks up a route for the packet, which seaward does not model"}},
		{"inet", []string{cmp("<", fib("oif", `"saddr", "iif"`), `false`)},
			[]string{"UNKNOWN the fib saddr . iif oif match looks up a route for the packet, which seaward does not model"}},
	})
}

func TestTheStatusOfAConnection(t *testing.T) {
	checkReadings(t, []reading{
		{"inet", []string{cmp("in", ctk("status", ""), `"dnat"`)},
			[]string{"match ct-dnat in {1}"}},
		{"inet", []string{cmp("in", ctk("status", ""), `["dnat", "snat"]`)},
			[]string{"match ct-dnat . ct-snat in {1 . *, * . 1}"}},
		{"inet", []string{cmp("in", ctk("status", ""), `5`)},
			[]string{"UNKNOWN the ct status match compares against a value seaward cannot read"}},
		{"inet", []string{cmp("in", ctk("status", ""), `{"|": ["dnat", "snat"]}`)},
			[]string{"UNKNOWN the ct status match compares against a value seaward cannot read"}},
	})
}

// A limit counted in bytes lets a first packet through when rate and burst together hold a full
// packet of 1500 bytes. Below that the answer depends on the packet's size, and so does a limit
// whose unit or size cannot be trusted.
func TestByteLimitsAtTheEdges(t *testing.T) {
	checkReadings(t, []reading{
		{"inet", []string{limit(`"rate": 10, "per": "second", "rate_unit": "packets"`)},
			[]string{"always (rate limit (limit rate): its burst lets a first packet through)"}},
		{"inet", []string{limit(`"rate": 1500, "per": "second", "rate_unit": "bytes"`)},
			[]string{"always (rate limit (limit rate): its burst lets a first packet through)"}},
		{"inet", []string{limit(`"rate": 1499, "per": "second", "rate_unit": "bytes"`)},
			[]string{"UNKNOWN the limit statement allows so few bytes that even a first packet may be over it, depending on its size"}},
		{"inet", []string{limit(`"rate": 2, "per": "second", "rate_unit": "kbytes"`)},
			[]string{"always (rate limit (limit rate): its burst lets a first packet through)"}},
		{"inet", []string{limit(`"rate": 1, "per": "second", "rate_unit": "kbytes"`)},
			[]string{"UNKNOWN the limit statement allows so few bytes that even a first packet may be over it, depending on its size"}},
		{"inet", []string{limit(`"rate": 1000, "per": "second", "rate_unit": "bytes", "burst": 1000, "burst_unit": "bytes"`)},
			[]string{"always (rate limit (limit rate): its burst lets a first packet through)"}},
		{"inet", []string{limit(`"rate": 5000, "per": "second", "rate_unit": "bogus", "burst": 5000, "burst_unit": "bytes"`)},
			[]string{"UNKNOWN the limit statement allows so few bytes that even a first packet may be over it, depending on its size"}},
		{"inet", []string{limit(`"rate": 1099511627776, "per": "second", "rate_unit": "bytes"`)},
			[]string{"always (rate limit (limit rate): its burst lets a first packet through)"}},
		{"inet", []string{limit(`"rate": 1099511627777, "per": "second", "rate_unit": "bytes"`)},
			[]string{"UNKNOWN the limit statement allows so few bytes that even a first packet may be over it, depending on its size"}},
		{"inet", []string{limit(`"rate": 2000, "per": "second", "rate_unit": "bytes", "burst": 1099511627776, "burst_unit": "bytes"`)},
			[]string{"always (rate limit (limit rate): its burst lets a first packet through)"}},
		{"inet", []string{limit(`"rate": 2000, "per": "second", "rate_unit": "bytes", "burst": 1099511627777, "burst_unit": "bytes"`)},
			[]string{"UNKNOWN the limit statement allows so few bytes that even a first packet may be over it, depending on its size"}},
		{"inet", []string{limit(`"rate": 1500, "per": "second", "rate_unit": "bytes", "inv": true`)},
			[]string{"never (over the rate limit (limit rate over): a first packet never is)"}},
	})
}

// A verdict map is a list of pairs, or the name of a map after an @. Anything else stops the
// rule there.
func TestAVerdictMapWrittenWrong(t *testing.T) {
	checkReadings(t, []reading{
		{"inet", []string{vmap(dport, `{"set": [[22, {"accept": null}]]}`)},
			[]string{"match l4proto in {6}", "vmap dport {22 : accept}"}},
		{"inet", []string{vmap(dport, `"m"`)},
			[]string{"match l4proto in {6}", "UNKNOWN-STMT the verdict map keyed on tcp dport has an entry seaward cannot read"}},
		{"inet", []string{vmap(dport, `{"set": 5}`)},
			[]string{"match l4proto in {6}", "UNKNOWN-STMT the verdict map keyed on tcp dport has an entry seaward cannot read"}},
		{"inet", []string{vmap(dport, `{"other": []}`)},
			[]string{"match l4proto in {6}", "UNKNOWN-STMT the verdict map keyed on tcp dport has an entry seaward cannot read"}},
		{"inet", []string{vmap(dport, `{"set": [[22]]}`)},
			[]string{"match l4proto in {6}", "UNKNOWN-STMT the verdict map keyed on tcp dport has an entry seaward cannot read"}},
	})
}

// The address and the port a dnat or a redirect sends to: one, a range or a network, of the
// family the statement names. Port 1 and port 65535 are ports; 0 and 65536 are not.
func TestTargetsOfARewriteAtTheirEdges(t *testing.T) {
	checkReadings(t, []reading{
		{"inet", []string{dnat(`"addr": "192.0.2.1"`)},
			[]string{"dnat 192.0.2.1"}},
		{"inet", []string{dnat(`"addr": "bogus"`)},
			[]string{"UNKNOWN-STMT the dnat statement names a target seaward cannot read"}},
		{"inet", []string{dnat(`"addr": "fe80::1%eth0"`)},
			[]string{"UNKNOWN-STMT the dnat statement names a target seaward cannot read"}},
		{"inet", []string{`{"dnat": 5}`},
			[]string{"UNKNOWN-STMT the dnat statement names a target seaward cannot read"}},
		{"inet", []string{dnat(`"family": "ip"`)},
			[]string{"UNKNOWN-STMT the dnat statement names a target seaward cannot read"}},
		{"inet", []string{dnat(`"addr": {"range": ["192.0.2.1", "192.0.2.9"]}`)},
			[]string{"dnat 192.0.2.1-192.0.2.9"}},
		{"inet", []string{dnat(`"addr": {"range": ["192.0.2.9", "192.0.2.1"]}`)},
			[]string{"UNKNOWN-STMT the dnat statement names a target seaward cannot read"}},
		{"inet", []string{dnat(`"addr": {"range": ["bogus", "2001:db8::1"]}`)},
			[]string{"UNKNOWN-STMT the dnat statement names a target seaward cannot read"}},
		{"inet", []string{dnat(`"addr": {"range": ["192.0.2.1", "2001:db8::1"]}`)},
			[]string{"UNKNOWN-STMT the dnat statement names a target seaward cannot read"}},
		{"inet", []string{dnat(`"addr": {"prefix": {"addr": "192.0.2.1", "len": 32}}`)},
			[]string{"dnat 192.0.2.1"}},
		{"inet", []string{dnat(`"addr": {"prefix": {"addr": "192.0.2.0", "len": 33}}`)},
			[]string{"UNKNOWN-STMT the dnat statement names a target seaward cannot read"}},
		{"inet", []string{dnat(`"addr": {"prefix": {"addr": "192.0.2.0", "len": 24}}`)},
			[]string{"dnat 192.0.2.0-192.0.2.255"}},
		{"inet", []string{dnat(`"addr": {"prefix": {"addr": "192.0.2.0"}}`)},
			[]string{"UNKNOWN-STMT the dnat statement names a target seaward cannot read"}},
		{"inet", []string{dnat(`"addr": {"prefix": {"addr": "bogus", "len": 0}}`)},
			[]string{"UNKNOWN-STMT the dnat statement names a target seaward cannot read"}},
		{"inet", []string{dnat(`"family": "ip", "addr": "2001:db8::1"`)},
			[]string{"match nfproto in {4}", "UNKNOWN-STMT the dnat statement names a target seaward cannot read"}},
		{"inet", []string{dnat(`"family": "ip6", "addr": "192.0.2.1"`)},
			[]string{"match nfproto in {6}", "UNKNOWN-STMT the dnat statement names a target seaward cannot read"}},
		{"inet", []string{dnat(`"addr": "192.0.2.1", "flags": ["netmap"]`)},
			[]string{"UNKNOWN-STMT the dnat statement maps a whole network onto another one, which seaward does not model"}},
		{"inet", []string{dnat(`"addr": "192.0.2.1", "flags": ["random"]`)},
			[]string{"dnat 192.0.2.1 random"}},
		{"inet", []string{dnat(`"addr": "192.0.2.1", "port": 1`)},
			[]string{"dnat 192.0.2.1 port 1"}},
		{"inet", []string{dnat(`"addr": "192.0.2.1", "port": 65535`)},
			[]string{"dnat 192.0.2.1 port 65535"}},
		{"inet", []string{dnat(`"addr": "192.0.2.1", "port": 0`)},
			[]string{"UNKNOWN-STMT the dnat statement names a target seaward cannot read"}},
		{"inet", []string{dnat(`"addr": "192.0.2.1", "port": 65536`)},
			[]string{"UNKNOWN-STMT the dnat statement names a target seaward cannot read"}},
		{"inet", []string{dnat(`"addr": "192.0.2.1", "port": {"range": [1, 65535]}`)},
			[]string{"dnat 192.0.2.1 port 1-65535"}},
		{"inet", []string{dnat(`"addr": "192.0.2.1", "port": {"range": [80, 80]}`)},
			[]string{"dnat 192.0.2.1 port 80-80"}},
		{"inet", []string{dnat(`"addr": "192.0.2.1", "port": {"range": [90, 80]}`)},
			[]string{"UNKNOWN-STMT the dnat statement names a target seaward cannot read"}},
		{"inet", []string{dnat(`"addr": "192.0.2.1", "port": {"range": [0, 5]}`)},
			[]string{"UNKNOWN-STMT the dnat statement names a target seaward cannot read"}},
		{"inet", []string{dnat(`"addr": "192.0.2.1", "port": {"range": [1, 65536]}`)},
			[]string{"UNKNOWN-STMT the dnat statement names a target seaward cannot read"}},
		{"inet", []string{`{"redirect": null}`},
			[]string{"redirect"}},
		{"inet", []string{`{"redirect": {"port": 8080}}`},
			[]string{"redirect port 8080"}},
		{"inet", []string{`{"redirect": {"addr": "192.0.2.1"}}`},
			[]string{"UNKNOWN-STMT the redirect statement names a target seaward cannot read"}},
		{"inet", []string{`{"redirect": 5}`},
			[]string{"UNKNOWN-STMT the redirect statement names a target seaward cannot read"}},
	})
}

// A dnat that looks its target up in a map becomes one rule per target. The entry for everything
// else goes last, the fixed port stays with every target, and a map that is not one stops the rule.
func TestARewriteThatPicksFromAMap(t *testing.T) {
	checkReadings(t, []reading{
		{"inet", []string{dnat(`"addr": ` + mapOf(dport, `[80, "192.0.2.1"], [81, "192.0.2.2"]`))},
			[]string{"match l4proto in {6}", "match dport in {80}", "dnat 192.0.2.1", "--", "match l4proto in {6}", "match dport in {81}", "dnat 192.0.2.2"}},
		{"inet", []string{dnat(`"addr": ` + mapOf(dport, `[80, "192.0.2.1"], ["*", "192.0.2.1"], [81, "192.0.2.2"]`))},
			[]string{"match l4proto in {6}", "match dport in {81}", "dnat 192.0.2.2", "--", "match l4proto in {6}", "match dport in {80, *}", "dnat 192.0.2.1"}},
		{"inet", []string{dnat(`"addr": ` + mapOf(dport, `[80, "192.0.2.1"], [81, "192.0.2.2"]`) + `, "port": 8080`)},
			[]string{"match l4proto in {6}", "match dport in {80}", "dnat 192.0.2.1 port 8080", "--", "match l4proto in {6}", "match dport in {81}", "dnat 192.0.2.2 port 8080"}},
		{"inet", []string{dnat(`"addr": "192.0.2.1", "port": ` + mapOf(dport, `[80, 8080], [81, 8081]`))},
			[]string{"match l4proto in {6}", "match dport in {80}", "dnat 192.0.2.1 port 8080", "--", "match l4proto in {6}", "match dport in {81}", "dnat 192.0.2.1 port 8081"}},
		{"inet", []string{dnat(`"addr": ` + mapOf(dport, `[80, {"concat": ["192.0.2.1", 8080]}], [81, {"concat": ["192.0.2.2", 8081]}]`))},
			[]string{"match l4proto in {6}", "match dport in {80}", "dnat 192.0.2.1 port 8080", "--", "match l4proto in {6}", "match dport in {81}", "dnat 192.0.2.2 port 8081"}},
		{"inet", []string{dnat(`"addr": {"map": {"key": ` + dport + `, "data": "m"}}`)},
			[]string{"match l4proto in {6}", "UNKNOWN-STMT the dnat statement takes its target from a map with an entry seaward cannot read"}},
		{"inet", []string{dnat(`"addr": {"map": {"key": ` + dport + `, "data": "@m"}}`)},
			[]string{"match l4proto in {6}", "UNKNOWN-STMT the dnat statement takes its target from the map m, which is not in the listing"}},
		{"inet", []string{dnat(`"addr": {"map": {"key": ` + dport + `, "data": {"set": 5}}}`)},
			[]string{"match l4proto in {6}", "UNKNOWN-STMT the dnat statement takes its target from a map with an entry seaward cannot read"}},
		{"inet", []string{dnat(`"addr": {"map": {"key": ` + dport + `, "data": {"other": []}}}`)},
			[]string{"match l4proto in {6}", "UNKNOWN-STMT the dnat statement takes its target from a map with an entry seaward cannot read"}},
		{"inet", []string{dnat(`"addr": ` + mapOf(dport, `[80, "192.0.2.1"], [81, "192.0.2.2"]`)), dnat(`"addr": ` + mapOf(dport, `[80, "192.0.2.3"], [81, "192.0.2.4"]`))},
			[]string{"match l4proto in {6}", "match dport in {80}", "dnat 192.0.2.1", "match dport in {80, 81}", "UNKNOWN-STMT the dnat statement picks one of 2 targets from a map, in a rule seaward cannot split up", "--", "match l4proto in {6}", "match dport in {81}", "dnat 192.0.2.2", "match dport in {80, 81}", "UNKNOWN-STMT the dnat statement picks one of 2 targets from a map, in a rule seaward cannot split up"}},
		{"inet", []string{mangle(mt("mark"), `1`), dnat(`"addr": ` + mapOf(dport, `[80, "192.0.2.1"], [81, "192.0.2.2"]`))},
			[]string{"mark = (mark & 0x0) ^ 0x1", "match l4proto in {6}", "match dport in {80, 81}", "UNKNOWN-STMT the dnat statement picks one of 2 targets from a map, in a rule seaward cannot split up"}},
		{"inet", []string{cmp("==", saddr, `"198.51.100.7"`), dnat(`"weird": 1, "addr": ` + mapOf(dport, `[80, "192.0.2.1"], [81, "192.0.2.2"]`))},
			[]string{"match nfproto in {4}", "match saddr in {198.51.100.7}", "UNKNOWN-STMT this rule holds something seaward does not understand (the word \"weird\" in its dnat)", "match l4proto in {6}", "match dport in {80}", "dnat 192.0.2.1", "--", "match nfproto in {4}", "match saddr in {198.51.100.7}", "UNKNOWN-STMT this rule holds something seaward does not understand (the word \"weird\" in its dnat)", "match l4proto in {6}", "match dport in {81}", "dnat 192.0.2.2"}},
		{"inet", []string{cmp("==", pl("tcp", "sport"), `1024`), dnat(`"weird": 1, "addr": ` + mapOf(dport, `[80, "192.0.2.1"], [81, "192.0.2.2"]`))},
			[]string{"match l4proto in {6}", "match sport in {1024}", "UNKNOWN-STMT this rule holds something seaward does not understand (the word \"weird\" in its dnat)", "match dport in {80}", "dnat 192.0.2.1", "--", "match l4proto in {6}", "match sport in {1024}", "UNKNOWN-STMT this rule holds something seaward does not understand (the word \"weird\" in its dnat)", "match dport in {81}", "dnat 192.0.2.2"}},
		{"inet", []string{dnat(`"addr": ` + mapOf(dport, `[80, "192.0.2.1"], [81, "192.0.2.2"]`)), `{"counter": {"packets": 0, "bytes": 0}}`, `{"match": {"op": "==", "left": ` + saddr + `, "right": "198.51.100.7", "weird": 1}}`},
			[]string{"match l4proto in {6}", "match dport in {80}", "dnat 192.0.2.1", "noop (counter)", "UNKNOWN this rule holds something seaward does not understand (the word \"weird\" in its match)", "match nfproto in {4}", "match saddr in {198.51.100.7}", "--", "match l4proto in {6}", "match dport in {81}", "dnat 192.0.2.2", "noop (counter)", "UNKNOWN this rule holds something seaward does not understand (the word \"weird\" in its match)", "match nfproto in {4}", "match saddr in {198.51.100.7}"}},
	})
}

// "add @set { ... }" must name its set. "add @map { ... : ... }" names a map instead.
func TestAddingToASetOrAMap(t *testing.T) {
	checkReadings(t, []reading{
		{"inet", []string{`{"set": {"op": "add", "elem": ` + saddr + `, "set": "@seen"}}`},
			[]string{"noop (add to a set)"}},
		{"inet", []string{`{"set": {"op": "delete", "elem": ` + saddr + `, "set": "@seen"}}`},
			[]string{"noop (remove from a set)"}},
		{"inet", []string{`{"set": {"op": "add", "elem": ` + saddr + `}}`},
			[]string{"UNKNOWN-STMT the set statement does not name a set seaward can read"}},
		{"inet", []string{`{"map": {"op": "add", "elem": ` + saddr + `, "data": ` + dport + `, "map": "@seen"}}`},
			[]string{"noop (add to a set)"}},
	})
}

// A mark can be set from the other mark. The connection mark of one direction, or another thing
// the kernel remembers about the connection, is not a mark.
func TestAMarkTakenFromSomewhereElse(t *testing.T) {
	checkReadings(t, []reading{
		{"inet", []string{mangle(mt("mark"), ctk("mark", ""))},
			[]string{"mark <- ctmark, mask 0xffffffff"}},
		{"inet", []string{mangle(mt("mark"), ctk("mark", "original"))},
			[]string{"UNKNOWN-STMT the rule sets the packet mark from a value seaward cannot work out"}},
		{"inet", []string{mangle(mt("mark"), ctk("zone", ""))},
			[]string{"UNKNOWN-STMT the rule sets the packet mark from a value seaward cannot work out"}},
	})
}

// The ct settings that decide nothing are named one by one; any other is a change the model
// does not follow.
func TestSettingsOfConnectionTracking(t *testing.T) {
	checkReadings(t, []reading{
		{"inet", []string{mangle(ctk("zone", ""), `1`)},
			[]string{"noop (connection tracking settings (ct zone))"}},
		{"inet", []string{mangle(ctk("label", ""), `1`)},
			[]string{"noop (connection tracking settings (ct label))"}},
		{"inet", []string{mangle(ctk("event", ""), `1`)},
			[]string{"noop (connection tracking settings (ct event))"}},
		{"inet", []string{mangle(ctk("secmark", ""), `1`)},
			[]string{"noop (connection tracking settings (ct secmark))"}},
		{"inet", []string{mangle(ctk("helper", ""), `"ftp"`)},
			[]string{"noop (connection tracking settings (ct helper))"}},
		{"inet", []string{mangle(ctk("bogus", ""), `1`)},
			[]string{"UNKNOWN-STMT the rule changes what the kernel remembers about the connection (ct bogus set), which seaward does not model"}},
	})
}

// An xt expression carries a name and nothing else. Read without iptables-save beside it, only
// the names that say it all can be translated.
func TestWhatIptablesWroteByNameOnly(t *testing.T) {
	checkReadings(t, []reading{
		{"inet", []string{xt("match", "comment")},
			[]string{"always (comment)"}},
		{"inet", []string{xt("match", "recent")},
			[]string{"UNKNOWN this condition was written by iptables (the recent match) and the nft listing does not say what it checks"}},
		{"inet", []string{xt("target", "REJECT")},
			[]string{"reject"}},
		{"inet", []string{xt("target", "NOTRACK")},
			[]string{"notrack"}},
		{"inet", []string{xt("target", "LOG")},
			[]string{"noop (log (LOG))"}},
		{"inet", []string{xt("target", "BOGUS")},
			[]string{"UNKNOWN-STMT this action was written by iptables (the BOGUS target) and the nft listing does not say what it does"}},
	})
}

// The text shown for a rule is the rule as nft would print it. These are the turns of that
// printing that no listing among the fixtures takes.
func TestTheTextOfARule(t *testing.T) {
	checkShown(t, []shown{
		{"inet", []string{cmp("==", pl("tcp", "flags"), `"syn"`)},
			"tcp flags == syn"},
		{"inet", []string{cmp("==", pl("tcp", "flags"), `2`)},
			"tcp flags == 2"},
		{"inet", []string{cmp("==", pl("tcp", "flags"), `{"|": ["syn", "ack"]}`)},
			"tcp flags == syn | ack"},
		{"inet", []string{cmp("==", ctk("state", ""), `"established"`)},
			"ct state == established"},
		{"inet", []string{cmp("==", ctk("status", ""), `"dnat"`)},
			"ct status == dnat"},
		{"inet", []string{cmp("==", ctk("expiration", ""), `60`)},
			"ct expiration 1m"},
		{"inet", []string{cmp("==", ctk("expiration", ""), `3690`)},
			"ct expiration 1h1m30s"},
		{"inet", []string{cmp("==", ctk("expiration", ""), `86400`)},
			"ct expiration 1d"},
		{"inet", []string{cmp("==", ctk("expiration", ""), `0`)},
			"ct expiration 0s"},
		{"inet", []string{cmp("==", saddr, `{"set": [{"elem": {"val": "192.0.2.1", "timeout": 90}}]}`)},
			"ip saddr { 192.0.2.1 timeout 1m30s }"},
		{"inet", []string{cmp("==", concat(mt("iifname"), dport), `{"set": [{"concat": ["eth0", 22]}]}`)},
			"iifname . tcp dport { \"eth0\" . 22 }"},
		{"inet", []string{cmp("==", concat(mt("iifname"), dport), `"eth0"`)},
			"iifname . tcp dport eth0"},
		{"inet", []string{cmp("==", mt("iifname"), `{"concat": ["eth0", "eth1"]}`)},
			"iifname eth0 . eth1"},
		{"inet", []string{cmp("==", saddr, `5`)},
			"ip saddr 5"},
		{"inet", []string{cmp("==", `{"bogus": {}}`, `1`)},
			"<bogus> 1"},
		{"inet", []string{cmp("==", `5`, `1`)},
			"<?> 1"},
		{"inet", []string{cmp("==", `{"numgen": {"mode": "inc", "mod": 2, "offset": 10}}`, `1`)},
			"numgen inc mod 2 offset 10 1"},
		{"inet", []string{cmp("==", `{"numgen": {"mode": "inc", "mod": 2, "offset": 0}}`, `1`)},
			"numgen inc mod 2 1"},
		{"inet", []string{`{"map": {"op": "add", "elem": ` + saddr + `, "data": ` + dport + `, "map": "@seen"}}`},
			"add @seen { ip saddr : tcp dport }"},
		{"inet", []string{`{"set": {"op": "add", "elem": ` + saddr + `, "set": "@seen"}}`},
			"add @seen { ip saddr }"},
		{"inet", []string{`{"queue": {"num": 1, "flags": ["bypass", "fanout"]}}`},
			"queue flags bypass,fanout to 1"},
		{"inet", []string{`{"queue": {"num": 1}}`},
			"queue to 1"},
		{"inet", []string{`{"reject": null}`},
			"reject"},
		{"inet", []string{`{"reject": {}}`},
			"reject"},
		{"inet", []string{`{"reject": {"type": "tcp reset"}}`},
			"reject with tcp reset"},
		{"inet", []string{`{"reject": {"type": "icmpx", "expr": "port-unreachable"}}`},
			"reject"},
		{"inet", []string{`{"reject": {"type": "icmpx", "expr": "admin-prohibited"}}`},
			"reject with icmpx admin-prohibited"},
		{"inet", []string{`{"meter": {"name": "m", "key": ` + saddr + `, "stmt": {"limit": {"rate": 10, "per": "second"}}}}`},
			"meter m { ip saddr limit rate 10/second }"},
		{"inet", []string{`{"meter": {"name": "m", "key": ` + saddr + `}}`},
			"meter m { ip saddr }"},
		{"inet", []string{`{"dup": {"addr": "192.0.2.1", "dev": "eth0"}}`},
			"dup to 192.0.2.1 device \"eth0\""},
		{"inet", []string{`{"dup": {"addr": "192.0.2.1"}}`},
			"dup to 192.0.2.1"},
		{"inet", []string{`{"snat": {"family": "ip", "type_flags": "prefix", "addr": {"prefix": {"addr": "10.0.0.0", "len": 24}}, "flags": ["netmap", "persistent"]}}`},
			"snat ip prefix to 10.0.0.0/24 persistent"},
		{"inet", []string{`{"snat": {"addr": "192.0.2.1", "flags": ["netmap", "persistent"]}}`},
			"snat to 192.0.2.1 netmap,persistent"},
	})
}

// TestAMapOfManyTargets: a rule is split into one rule per target as long as there are no more
// than 256 of them.
func TestAMapOfManyTargets(t *testing.T) {
	targets := func(n int) string {
		var pairs []string
		for i := 0; i < n; i++ {
			to := fmt.Sprintf("192.0.2.%d", i)
			if i > 255 {
				to = fmt.Sprintf("198.51.100.%d", i-256)
			}
			pairs = append(pairs, fmt.Sprintf(`[%d, %q]`, 1000+i, to))
		}
		return dnat(`"addr": ` + mapOf(dport, strings.Join(pairs, ", ")))
	}
	if got := len(oneRule(t, "inet", targets(256))); got != 256 {
		t.Errorf("a map of 256 targets became %d rules, want 256", got)
	}
	got := reads(t, "inet", targets(257))
	const want = "UNKNOWN-STMT the dnat statement picks one of 257 targets from a map, in a rule seaward cannot split up"
	if len(got) != 3 || got[2] != want {
		t.Errorf("a map of 257 targets: got %q, want one rule that ends in %q", got, want)
	}
}

// TestALongSetInTheText: the text of a rule shows sixteen elements of a set in full and trails
// off after that.
func TestALongSetInTheText(t *testing.T) {
	ports := func(n int) (set, text string) {
		var list []string
		for i := 1; i <= n; i++ {
			list = append(list, fmt.Sprint(i))
		}
		return cmp("==", dport, `{"set": [`+strings.Join(list, ", ")+`]}`), strings.Join(list, ", ")
	}
	sixteen, text := ports(16)
	seventeen, _ := ports(17)
	checkShown(t, []shown{
		{"inet", []string{sixteen}, "tcp dport { " + text + " }"},
		{"inet", []string{seventeen}, "tcp dport { " + text + ", ... }"},
	})
}

// TestWhatCountsAsAPlainRule: the settle step takes iptables-save's word for a rule only when
// every part of it is one iptables-nft writes natively, each at most once. One thing more, or one
// thing written another way, and the rule is read from the nft listing.
func TestWhatCountsAsAPlainRule(t *testing.T) {
	const (
		accept  = `{"accept": null}`
		counter = `{"counter": {"packets": 0, "bytes": 0}}`
		trace   = `{"mangle": {"key": {"meta": {"key": "nftrace"}}, "value": 1}}`
		network = `{"prefix": {"addr": "198.51.100.0", "len": 24}}`
		allSix  = `["fin", "syn", "rst", "psh", "ack", "urg"]`
	)
	var (
		saddr6  = pl("ip6", "saddr")
		flags   = pl("tcp", "flags")
		fragOff = pl("ip", "frag-off")
		mark    = mt("mark")
	)
	for _, c := range []struct {
		want  bool
		exprs []string
	}{
		{true, []string{accept}},
		{true, []string{jumpTo("x")}},
		{true, []string{counter, accept}},
		{true, []string{limit(`"rate": 10, "burst": 5, "per": "second"`)}},
		{true, []string{`{"log": {"group": 1}}`}},
		{true, []string{trace}},
		{true, []string{cmp("==", dport, `22`), cmp("==", saddr, `"198.51.100.7"`), accept}},
		{true, []string{cmp("==", saddr, `"198.51.100.7"`), cmp("!=", pl("ip", "daddr"), network)}},
		{true, []string{cmp("==", dport, `{"range": [80, 90]}`)}},
		{true, []string{cmp("==", pl("ip", "protocol"), `"tcp"`)}},
		{true, []string{cmp("==", mt("l4proto"), `6`)}},
		{true, []string{cmp("==", mark, `5`)}},
		{true, []string{cmp("==", and(mark, `255`), `1`)}},
		{true, []string{cmp("!", flags, allSix)}},
		{true, []string{cmp("==", and(flags, `["syn", "ack"]`), `"syn"`)}},
		{true, []string{cmp("==", and(saddr, `"255.255.0.255"`), `"198.51.0.7"`)}},
		{true, []string{cmp("!=", and(fragOff, `8191`), `0`)}},

		// a verdict
		{false, []string{`{"accept": 5}`}},
		{false, []string{accept, `{"drop": null}`}},
		{false, []string{`{"jump": {"target": 5}}`}},
		{false, []string{`{"jump": {"target": "x", "extra": 1}}`}},
		{false, []string{jumpTo("x"), accept}},
		// a counter, a limit, a log, a trace
		{false, []string{`{"counter": null}`}},
		{false, []string{`{"counter": {"packets": 0, "bytes": 0, "extra": 1}}`}},
		{false, []string{counter, counter}},
		{false, []string{`{"limit": null}`}},
		{false, []string{limit(`"rate": 10, "burst": 5, "per": "second", "inv": true`)}},
		{false, []string{`{"log": null}`}},
		{false, []string{`{"log": {"prefix": "x"}}`}},
		{false, []string{`{"log": {"group": 1, "level": "info"}}`}},
		{false, []string{mangle(ctk("nftrace", ""), `1`)}},
		{false, []string{mangle(mark, `1`)}},
		{false, []string{mangle(mt("nftrace"), `0`)}},
		{false, []string{`{"mangle": {"key": {"meta": {"key": "nftrace"}}, "value": 1, "extra": 1}}`}},
		{false, []string{trace, trace}},
		// two transport protocols
		{false, []string{cmp("==", pl("tcp", "sport"), `1024`), cmp("==", pl("udp", "dport"), `53`)}},
		{true, []string{cmp("==", pl("tcp", "sport"), `1024`), cmp("==", dport, `22`)}},
		// an address
		{false, []string{cmp("<", saddr, `"198.51.100.7"`)}},
		{false, []string{cmp("<", saddr, network)}},
		{false, []string{cmp("==", saddr, `"@allowed"`)}},
		{false, []string{cmp("==", saddr, `{"prefix": {"addr": "198.51.100.0", "len": 24, "extra": 1}}`)}},
		{false, []string{cmp("==", saddr, `"198.51.100.7"`), cmp("==", saddr6, `"2001:db8::7"`)}},
		{false, []string{cmp("==", saddr, network), cmp("==", saddr6, `{"prefix": {"addr": "2001:db8::", "len": 32}}`)}},
		{false, []string{cmp("==", and(saddr, `"255.255.0.255"`), `"198.51.0.7"`), cmp("==", and(saddr6, `"ffff::ffff"`), `"2001::7"`)}},
		{false, []string{cmp("==", and(saddr, `"255.255.0.255"`), `5`)}},
		{false, []string{cmp("==", and(saddr, `5`), `"198.51.0.7"`)}},
		// a protocol, a port
		{false, []string{cmp("<", pl("ip", "protocol"), `6`)}},
		{false, []string{cmp("==", pl("ip", "protocol"), `{"set": [6, 17]}`)}},
		{false, []string{cmp("<", mt("l4proto"), `6`)}},
		{false, []string{cmp("==", dport, `{"range": ["ssh", 80]}`)}},
		{false, []string{cmp("==", dport, `{"range": [22, "http"]}`)}},
		// TCP flags
		{false, []string{cmp("==", flags, allSix)}},
		{false, []string{cmp("!", flags, `"syn"`)}},
		{false, []string{cmp("==", and(flags, `["syn", "ack"]`), `{"bogus": 1}`)}},
		{false, []string{cmp("==", and(flags, `{"bogus": 1}`), `"syn"`)}},
		// a mark
		{false, []string{cmp("<", mark, `5`)}},
		{false, []string{cmp("==", mark, `"x"`)}},
		{false, []string{cmp("<", and(mark, `255`), `1`)}},
		{false, []string{cmp("==", and(mt("cpu"), `255`), `1`)}},
		{false, []string{cmp("==", and(mark, `"x"`), `1`)}},
		{false, []string{cmp("==", and(mark, `255`), `"x"`)}},
		// later fragments
		{false, []string{cmp("!=", and(fragOff, `8191`), `"x"`)}},
		{false, []string{cmp("!=", and(fragOff, `"x"`), `0`)}},
		{false, []string{cmp("!=", and(fragOff, `8192`), `0`)}},
		{false, []string{cmp("!=", and(fragOff, `8191`), `5`)}},
	} {
		p, err := read(doc(tbl("ip", "t"), unhooked("ip", "t", "c"), ruleIn("ip", "t", "c", c.exprs...)), nil)
		if err != nil {
			t.Fatalf("%s: %v", c.exprs, err)
		}
		raw := p.tables[0].chains["c"].raw
		if len(raw) != 1 {
			t.Fatalf("%s: the listing has %d rules, want 1", c.exprs, len(raw))
		}
		if got := plainRule(raw[0].obj().peek("expr").arr()); got != c.want {
			t.Errorf("%s: plain %v, want %v", c.exprs, got, c.want)
		}
	}
}

// TestATextListingWrittenOddly: the text listing is read for the interfaces of base chains and
// nothing else. A declaration is found only where nft puts one: in a chain of a table, first
// thing, "type" and "hook" in their places.
func TestATextListingWrittenOddly(t *testing.T) {
	const decl = `type filter hook ingress device "eth0" priority 0; policy accept;`
	key := textKey("netdev", "t", "c")
	none := map[string]textChain{}
	for _, c := range []struct {
		name, text string
		want       map[string]textChain
	}{
		{"as nft writes it", "table netdev t {\n\tchain c {\n\t\t" + decl + "\n\t}\n}\n",
			map[string]textChain{key: {hook: "ingress", devs: []string{"eth0"}}}},
		{"an interface without quotes", `table netdev t { chain c { type filter hook ingress device eth0 priority 0; } }`,
			map[string]textChain{key: {hook: "ingress", devs: []string{"eth0"}}}},
		{"devices without the equals sign", `table netdev t { chain c { type filter hook ingress devices eth0 priority 0; } }`,
			map[string]textChain{key: {hook: "ingress"}}},
		{"not a table", `tabel netdev t { chain c { ` + decl + ` } }`, none},
		{"a rule before the declaration", `table netdev t { chain c { oifname "eth1" ` + decl + ` } }`, none},
		{"no type", `table netdev t { chain c { tcp dport hook ingress priority 0; } }`, none},
		{"no hook", `table netdev t { chain c { type filter on ingress priority 0; } }`, none},
	} {
		if got := textChains(c.text); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// TestAnEntryThatIsNotOne: an entry of the listing that is not an object is left out, and a note
// says so. The line nft puts at the top of every listing is not such an entry.
func TestAnEntryThatIsNotOne(t *testing.T) {
	const leftOut = "the nft listing has an entry that is not written the way nft writes them; it was left out"
	if rs := listing(t, tbl("inet", "t"), `{"rule": 5}`); !noteWith(rs, leftOut) {
		t.Errorf("no note about the entry that is not one: %q", rs.Notes)
	}
	if rs := listing(t, tbl("inet", "t")); len(rs.Notes) != 0 {
		t.Errorf("a listing with nothing wrong in it has notes: %q", rs.Notes)
	}
}

// TestANameOfSixtyFourBytes: a name is cut for a sentence only when it is longer than 64 bytes.
func TestANameOfSixtyFourBytes(t *testing.T) {
	name := strings.Repeat("a", 64)
	if got := clip(name); got != name {
		t.Errorf("a name of 64 bytes was cut: %q", got)
	}
	if got := clip(name + "b"); got != name+"..." {
		t.Errorf("a name of 65 bytes: got %q, want its first 64 and three dots", got)
	}
}

// TestPrioritiesAtTheEdges: a priority is a 32-bit number in the kernel. The smallest and the
// largest are read; one past either end is not a priority and the chain keeps zero.
func TestPrioritiesAtTheEdges(t *testing.T) {
	for _, c := range []struct {
		prio string
		want int64
	}{
		{"-2147483648", -2147483648},
		{"2147483647", 2147483647},
		{"-2147483649", 0},
		{"2147483648", 0},
		{`"first"`, 0},
	} {
		chain := fmt.Sprintf(`{"chain": {"family": "inet", "table": "t", "name": "c", "type": "filter", "hook": "input", "prio": %s, "policy": "accept"}}`, c.prio)
		rs := listing(t, tbl("inet", "t"), chain)
		if got := int64(rs.Tables[0].Chains["c"].Priority); got != c.want {
			t.Errorf("prio %s: got %d, want %d", c.prio, got, c.want)
		}
	}
}

// TestARewriteThatNamesAMap: "dnat to tcp dport map @name" takes its targets from a map of the
// listing. A set, or a map of verdicts, under that name is not one.
func TestARewriteThatNamesAMap(t *testing.T) {
	named := func(name string) []string {
		t.Helper()
		rs := listing(t, tbl("inet", "t"), hooked("inet", "t", "c", "prerouting", -100, "accept"),
			`{"set": {"family": "inet", "name": "ports", "table": "t", "type": "inet_service", "elem": [8080]}}`,
			`{"map": {"family": "inet", "name": "verdicts", "table": "t", "type": "inet_service", "map": "verdict", "elem": [[8080, {"accept": null}]]}}`,
			`{"map": {"family": "inet", "name": "targets", "table": "t", "type": "inet_service", "map": "ipv4_addr", "elem": [[8080, "192.0.2.2"]]}}`,
			`{"set": {"family": "inet", "name": "none", "table": "t", "type": "inet_service"}}`,
			`{"map": {"family": "inet", "name": "nowhere", "table": "t", "type": "inet_service", "map": "verdict"}}`,
			ruleIn("inet", "t", "c", dnat(`"addr": {"map": {"key": `+dport+`, "data": "@`+name+`"}}`)))
		var out []string
		for _, x := range rs.Tables[0].Chains["c"].Rules[0].Exprs {
			out = append(out, dumpExpr(x))
		}
		return out
	}
	for name, want := range map[string]string{
		"ports":    "UNKNOWN-STMT the dnat statement takes its target from ports, which is not a map of targets",
		"verdicts": "UNKNOWN-STMT the dnat statement takes its target from verdicts, which is not a map of targets",
		"targets":  "dnat 192.0.2.2",
		// With nothing in them, a set and a verdict map are still no maps of targets.
		"none":    "UNKNOWN-STMT the dnat statement takes its target from none, which is not a map of targets",
		"nowhere": "UNKNOWN-STMT the dnat statement takes its target from nowhere, which is not a map of targets",
	} {
		if got := named(name); len(got) == 0 || got[len(got)-1] != want {
			t.Errorf("a dnat that names %s: got %q, want it to end in %q", name, got, want)
		}
	}
}

package engine

import (
	"fmt"
	"slices"
	"strings"

	"github.com/gallowforge/seaward/internal/rules"
)

// Chains of one hook run in the order of their priorities. Where two share a priority the kernel
// puts a chain it is handed in front of the ones already there (nf_hook_entries_grow), so the one
// made last runs first. Inside one table a listing has the chains in the order they were made.
// Across tables it does not say: a table may have been given its chain long after it was made
// itself, as iptables does when a chain is first needed. The same goes for a chain at the priority
// of connection tracking, which the kernel starts when the first rule asks for it.
//
// Where the listing does not say and the chains could get in each other's way, every order is
// walked, as for any other condition nobody can decide. The scenarios tie-* in internal/lab hold
// all of this against the real kernel.

// unit is what takes one place among chains of equal priority: a chain of its own, or all the nat
// chains of a hook together, which the kernel hangs off one hook made with the first of them.
type unit []baseChain

// made is when a unit took its place, as far as the listing tells.
func (u unit) made() int {
	first := u[0].seq
	for _, c := range u[1:] {
		first = min(first, c.seq)
	}
	return first
}

// after is true when u took its place after v whatever happened: one chain of v is older than all
// of u in the same table.
func (u unit) after(v unit) bool {
	return slices.ContainsFunc(v, func(old baseChain) bool {
		return !slices.ContainsFunc(u, func(c baseChain) bool { return c.t != old.t || c.seq <= old.seq })
	})
}

// minds is true when it can matter which of two units runs first. A chain that only accepts or
// drops leaves the packet as it was, and a drop is final wherever it comes; a rewrite, a mark or a
// statement that ends the walk is seen by what follows, and of a drop and a reject the sender gets
// the one that comes first.
func (u unit) minds(v unit) bool {
	a, b := u.does(), v.does()
	return a.changes || b.changes || a.drops && b.rejects || a.rejects && b.drops
}

func (u unit) does() (d deeds) {
	for _, c := range u {
		d.drops = d.drops || c.does.drops || c.c.Policy == rules.Drop
		d.rejects = d.rejects || c.does.rejects
		d.changes = d.changes || c.does.changes
	}
	return d
}

// deeds is what the rules of a chain, and of the chains it jumps to, can do to a packet.
type deeds struct{ drops, rejects, changes bool }

func deedsOf(t *rules.Table, c *rules.Chain) deeds {
	var d deeds
	seen := map[*rules.Chain]bool{}
	var look func(c *rules.Chain)
	verdict := func(v rules.Verdict) {
		switch v.Kind {
		case rules.Drop:
			d.drops = true
		case rules.Reject:
			d.rejects = true
		case rules.Jump, rules.Goto:
			look(t.Chains[v.Chain])
		}
	}
	look = func(c *rules.Chain) {
		if c == nil || seen[c] {
			return
		}
		seen[c] = true
		for _, r := range c.Rules {
			for _, x := range r.Exprs {
				switch x := x.(type) {
				case *rules.Verdict:
					verdict(*x)
				case *rules.VerdictMap:
					// The entries may be in a named map; what they do is not worth looking up.
					if x.SetRef != "" {
						d = deeds{true, true, true}
					}
					for _, e := range x.Entries {
						verdict(e.Verdict)
					}
				case *rules.DNAT, *rules.Redirect, *rules.SetMark, *rules.CopyMark, *rules.Notrack, *rules.UnknownStmt:
					d.changes = true
				}
			}
		}
	}
	look(c)
	return d
}

// units groups chains that share a priority into the units that share it, the one made last first.
func units(chains []baseChain) []unit {
	var out []unit
	nat := -1
	for _, c := range chains {
		switch {
		case c.c.Type != "nat":
			out = append(out, unit{c})
		case nat < 0:
			nat = len(out)
			out = append(out, unit{c})
		default:
			out[nat] = append(out[nat], c)
		}
	}
	slices.SortStableFunc(out, func(a, b unit) int { return b.made() - a.made() })
	return out
}

// turn is one question about an order: does this unit go before the others that are left?
type turn struct {
	hook  string
	nat   bool // among the nat chains, which have an order of their own
	chain int
	left  int
}

// next says which of the units that are left runs now. They are in the order they were made, the
// last first, which is what a walk goes by until it is told to try every order. chains are all
// that share the place, for the sentence that says so.
func (w *walker) next(left []unit, nat bool, chains []baseChain) int {
	var open []int // the units that may go first
	for i, u := range left {
		sure, may := true, true
		for j, v := range left {
			switch {
			case j == i || u.after(v):
			case v.after(u):
				may = false // a chain of its own table was made later and goes before it
			case u.minds(v):
				sure = false
			}
		}
		if may && sure {
			return i // no other goes before it, or none it makes a difference to
		}
		if may {
			open = append(open, i)
		}
	}
	if !w.orders {
		w.tied = true
		return open[0]
	}
	for _, i := range open[:len(open)-1] {
		if w.ask(turn{w.hook, nat, left[i].made(), len(left)}, tie(w.hook, chains)) {
			return i
		}
	}
	return open[len(open)-1]
}

// tie is the sentence about chains whose order nobody can tell.
func tie(hook string, chains []baseChain) string {
	var names []string
	for _, c := range chains {
		names = append(names, fmt.Sprintf("%s of table %s %s", c.c.Name, c.t.Family, c.t.Name))
	}
	last := len(names) - 1
	return fmt.Sprintf("chains %s and %s run at the same priority on %s: the kernel starts with the one made last, and the rules do not say which that is",
		strings.Join(names[:last], ", "), names[last], hook)
}

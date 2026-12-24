package snapshot

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/gallowforge/seaward/internal/host"
)

// Each test in this file holds a line that a mutation run showed could be changed without any
// test of this package noticing. docs/mutation-testing.md has the run.

// ufwTable is "ufw status verbose" with the rule lines given.
func ufwTable(lines ...string) string {
	return "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n\n" +
		"To                         Action      From\n--                         ------      ----\n" +
		strings.Join(lines, "\n") + "\n"
}

func TestUFWLinesAtTheEdges(t *testing.T) {
	// A comment may say anything, the word in the header of the table included.
	f, notes := parseUFW(ufwTable(ufwLine("22/tcp", "ALLOW IN", "Anywhere", "", "Action needed")))
	if len(f.Rules) != 1 || f.Rules[0].PortLo != 22 || len(notes) != 0 {
		t.Errorf("a rule whose comment says Action: rules %+v, notes %q", f.Rules, notes)
	}

	one := func(line string) host.FrontendRule {
		t.Helper()
		rs, note := parseUFWRule(line)
		if len(rs) != 1 || note != "" {
			t.Fatalf("%q: rules %+v, note %q; want one rule and no note", line, rs, note)
		}
		return rs[0]
	}
	// "(v6)" after the To column alone makes it an IPv6 rule.
	if r := one("22/tcp (v6) ALLOW Anywhere"); !r.IPv6 {
		t.Errorf("a rule marked (v6) in its To column only was read as IPv4: %+v", r)
	}
	if r := one("22/tcp ALLOW Anywhere"); r.IPv6 {
		t.Errorf("a rule with no (v6) anywhere was read as IPv6: %+v", r)
	}
	// A range of one port is a range.
	if r := one("80:80/tcp ALLOW Anywhere"); r.PortLo != 80 || r.PortHi != 80 {
		t.Errorf("80:80/tcp: ports %d-%d, want 80-80", r.PortLo, r.PortHi)
	}

	for _, line := range []string{
		"80:70/tcp ALLOW Anywhere",  // a range that runs backwards
		"22/tcp ALLOW Anywhere# no", // a # with no space before it does not start a comment
		"22/tcp ALLOW # no source",  // a comment where the From column belongs
	} {
		rs, note := parseUFWRule(line)
		if len(rs) != 0 || !strings.HasPrefix(note, "A ufw rule could not be read and is left out: ") {
			t.Errorf("%q: rules %+v, note %q; want no rule and a note that it was left out", line, rs, note)
		}
	}
}

func TestSocketLinesAtTheEdges(t *testing.T) {
	// The local address is the fifth column, and a line may end with it.
	if l, ok := parseSSLine("tcp LISTEN 0 128 0.0.0.0:22"); !ok || l.Port != 22 {
		t.Errorf("a line of five columns: %+v, %v", l, ok)
	}
	// A line that breaks off right after the process id still gives the process.
	if name, pid := parseSSUsers(`"sshd",pid=77`); name != "sshd" || pid != 77 {
		t.Errorf("a users column that ends with the pid: %q, %d", name, pid)
	}
	// A process with no name still has its id.
	if name, pid := parseSSUsers(`"",pid=7,fd=3))`); name != "" || pid != 7 {
		t.Errorf("a users column with an empty name: %q, %d", name, pid)
	}
}

func TestAddressesOfOtherFamilies(t *testing.T) {
	const text = `[{"ifname":"eth0","flags":["UP"],"link_type":"ether","addr_info":[` +
		`{"family":"inet","local":"192.0.2.10","prefixlen":24},` +
		`{"family":"bridge","local":"192.0.2.99","prefixlen":24},` +
		`{"family":"inet6","prefixlen":64}]}]`
	ifs, err := parseIPAddr(text)
	if err != nil || len(ifs) != 1 {
		t.Fatalf("%v, %+v", err, ifs)
	}
	if got := fmt.Sprint(ifs[0].Addrs); got != "[192.0.2.10/24]" {
		t.Errorf("addresses %s, want only the IPv4 one", got)
	}
}

func TestOnlyRouteLocalnetKeysNameAnInterface(t *testing.T) {
	s := parseSysctl("net.ipv4.conf.eth0.rp_filter = 1\nnet.ipv6.conf.eth0.route_localnet = 1\nnet.ipv4.conf.eth1.route_localnet = 1\n")
	if !reflect.DeepEqual(s.RouteLocalnet, map[string]bool{"eth1": true}) {
		t.Errorf("route_localnet is on for %v, want eth1 only", s.RouteLocalnet)
	}
}

func TestModuleVersionAtTheEdges(t *testing.T) {
	for in, want := range map[string]string{"v1": "1", "v9.1.0": "9.1.0", "v0.1.2": "0.1.2", "v": "dev", "vx": "dev", "1.0": "dev", "": "dev"} {
		if got := moduleVersion(in); got != want {
			t.Errorf("moduleVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

const metaRoot = "# seaward snapshot 1\n### meta\nhost box\nseaward test\ncollector cli\nroot yes\n"

func built(t *testing.T, text string) ([]string, *host.Host, int, int) {
	t.Helper()
	b, err := Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	rs, h, err := Build(b)
	if err != nil {
		t.Fatal(err)
	}
	return h.Notes, h, len(rs.Tables), len(rs.Sets)
}

func TestErrorLinesThatAreNotOne(t *testing.T) {
	const text = metaRoot + "### errors\nno colon here\n: no name\nss: it failed\n"
	b, err := Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	if got := b.Errors(); !reflect.DeepEqual(got, map[string]string{"ss": "it failed"}) {
		t.Errorf("errors %q, want the one for ss", got)
	}
	if got := errorNotes(b, false); len(got) != 1 {
		t.Errorf("%d sentences for one error: %q", len(got), got)
	}
}

// An error about one container says which one.
func TestAnErrorNamesWhatItIsAbout(t *testing.T) {
	plain := errorSentence("docker-ss", "exit status 1", false)
	named := errorSentence("docker-ss 0123456789ab", "exit status 1", false)
	if !strings.Contains(named, " (0123456789ab)") || strings.Replace(named, " (0123456789ab)", "", 1) != plain {
		t.Errorf("the sentence for one container:\n  %s\nwant the general one with the container in brackets:\n  %s", named, plain)
	}
}

// Read as root, a socket with no program to its name belongs to the kernel. Read without root,
// no socket has a name and nothing can be said.
func TestASocketNobodyHolds(t *testing.T) {
	const ss = "### ss\nudp UNCONN 0 0 0.0.0.0:51820 0.0.0.0:*\ntcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=830,fd=3))\n"
	_, h, _, _ := built(t, metaRoot+ss)
	if len(h.Listeners) != 2 || h.Listeners[0].Process != "the kernel" || h.Listeners[1].Process != "sshd" {
		t.Errorf("read as root: %+v", h.Listeners)
	}
	_, h, _, _ = built(t, strings.Replace(metaRoot, "root yes", "root no", 1)+ss)
	if len(h.Listeners) != 2 || h.Listeners[0].Process != "" {
		t.Errorf("read without root: %+v", h.Listeners)
	}
}

func TestSectionsThatAreThereAndEmpty(t *testing.T) {
	// An empty listing is read as a listing with nothing in it: no table, no set, and nothing to
	// say about it beyond what a snapshot without it says. Only the sentence about a machine
	// with no rule listing at all goes.
	plain, _, _, _ := built(t, metaRoot)
	empty, _, tables, sets := built(t, metaRoot+"### ipset-save\n\n### iptables-save\n\n### nft-json\n\n")
	if len(plain) == 0 || !strings.HasPrefix(plain[0], "This machine has no packet rules") {
		t.Fatalf("a snapshot with no rule listing: %q", plain)
	}
	if !reflect.DeepEqual(empty, plain[1:]) || tables != 0 || sets != 0 {
		t.Errorf("empty sections: %d tables, %d sets, notes %q; want none and the notes %q", tables, sets, empty, plain[1:])
	}
}

func TestSetsAndNftListingsAreRead(t *testing.T) {
	const ipset = "### ipset-save\ncreate allowed hash:ip family inet hashsize 1024 maxelem 65536\nadd allowed 198.51.100.7\n"
	const save = "### iptables-save\n*filter\n:INPUT DROP [0:0]\n-A INPUT -m set --match-set allowed src -j ACCEPT\nCOMMIT\n"
	if _, _, tables, sets := built(t, metaRoot+ipset+save); tables != 1 || sets != 1 {
		t.Errorf("an ipset and a rule that uses it: %d tables and %d sets, want 1 and 1", tables, sets)
	}
	const nft = `### nft-json` + "\n" + `{"nftables": [{"metainfo": {"json_schema_version": 1}}, {"table": {"family": "inet", "name": "t"}}]}` + "\n"
	if _, _, tables, _ := built(t, metaRoot+nft); tables != 1 {
		t.Errorf("an nft listing with one table: %d tables", tables)
	}
}

// iptables-save says "use the nft tool" for a table it cannot print. That is worth a note only
// when there is no nft listing to turn to and no error that already says why there is none.
func TestATableOnlyNftCanList(t *testing.T) {
	const (
		line  = "# Table `nat' is incompatible, use 'nft' tool.\n"
		four  = "### iptables-version\niptables v1.8.10 (nf_tables)\n### iptables-save\n" + line
		six   = "### ip6tables-save\n" + line
		nft   = "### nft-json\n" + `{"nftables": [{"metainfo": {"json_schema_version": 1}}]}` + "\n"
		note4 = "The iptables table nat holds rules only the nft tool can list, and the snapshot has no nft listing."
		note6 = "The ip6tables table nat holds rules only the nft tool can list, and the snapshot has no nft listing."
	)
	for _, c := range []struct {
		name, text string
		want       []string
	}{
		{"no nft listing", metaRoot + four, []string{note4}},
		{"both families", metaRoot + four + six, []string{note4, note6}},
		{"an error about something else", metaRoot + four + "### errors\nss: it failed\n", []string{note4}},
		{"an nft listing", metaRoot + four + nft, nil},
		{"the nft listing failed", metaRoot + four + "### errors\nnft-json: it failed\n", nil},
	} {
		notes, _, _, _ := built(t, c.text)
		var got []string
		for _, n := range notes {
			if strings.Contains(n, "only the nft tool can list") {
				got = append(got, n)
			}
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestTheEnvironmentDockerIsRunIn(t *testing.T) {
	for _, k := range []string{"DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "SEAWARD_TEST_KEPT"} {
		t.Setenv(k, "x")
	}
	env := localEnv()
	for _, k := range []string{"DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG"} {
		if slices.Contains(env, k+"=x") {
			t.Errorf("%s was passed on", k)
		}
	}
	if !slices.Contains(env, "SEAWARD_TEST_KEPT=x") {
		t.Error("a variable that has nothing to do with docker was dropped")
	}
}

func TestSafeNames(t *testing.T) {
	for _, s := range []string{"a", "z", "A", "Z", "0", "9", "az-AZ_09.+"} {
		if !safeName(s) {
			t.Errorf("safeName(%q) is false", s)
		}
	}
	for _, s := range []string{"", "-a", "a b", "a/b", "a$b", "a@b", "a[b", "a`b", "a{b", "a:b"} {
		if safeName(s) {
			t.Errorf("safeName(%q) is true", s)
		}
	}
}

// A program outside PATH is looked for in the sbin directories, where it must be a file that can
// be run. One that then cannot be started is an error with no exit code of its own.
func TestProgramsOutsideThePath(t *testing.T) {
	dir := t.TempDir()
	old := sbinDirs
	sbinDirs = []string{dir}
	defer func() { sbinDirs = old }()
	const prog, data = "seaward-test-not-a-program", "seaward-test-not-runnable"
	if err := os.WriteFile(filepath.Join(dir, prog), []byte{0, 1, 2, 3}, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, data), []byte{0, 1, 2, 3}, 0o644); err != nil {
		t.Fatal(err)
	}
	if p, ok := lookPath(prog); !ok || p != dir+"/"+prog {
		t.Errorf("lookPath(%s) = %q, %v", prog, p, ok)
	}
	if _, ok := lookPath(data); ok {
		t.Errorf("a file nobody may run was taken for a program")
	}
	if r := execRun(context.Background(), []string{data}); !r.missing {
		t.Errorf("running a file nobody may run: %+v, want it reported missing", r)
	}
	r := execRun(context.Background(), []string{prog})
	if r.missing || r.code != -1 || r.errLine == "" {
		t.Errorf("running a file that is not a program: %+v, want code -1 and the reason", r)
	}
}

func sectionsNamed(b *Bundle, name string) []Section {
	var out []Section
	for _, s := range b.Sections {
		if s.Name == name {
			out = append(out, s)
		}
	}
	return out
}

func TestCollectorAtTheEdges(t *testing.T) {
	collected := func(change func(cmds map[string]fakeCmd)) *Bundle {
		programs, cmds := fakeMachine()
		change(cmds)
		var calls [][]string
		return collectWith(context.Background(), fakeRunner(t, programs, cmds, &calls), fakeHost, true, func(string) bool { return true })
	}

	// A sysctl that answers with nothing adds nothing.
	b := collected(func(cmds map[string]fakeCmd) {
		cmds[`sysctl -a -r net\.ipv4\.conf\..*\.route_localnet`] = fakeCmd{}
	})
	if got, _ := b.Get("sysctl"); got != "net.ipv4.ip_forward = 1" {
		t.Errorf("the sysctl section: %q", got)
	}

	// A container with no process has no sockets to ask for. The fake runner fails the test on
	// any command it was not told about.
	inspect := "docker inspect --format " + dockerInspectTemplate + " " + idWeb + " " + idDB + " " + idMon
	b = collected(func(cmds map[string]fakeCmd) {
		cmds[inspect] = fakeCmd{out: idWeb + " 0 app app=172.18.0.2|\n" + idDB + " 0 app app=172.18.0.3|\n" + idMon + " 1500 host\n"}
	})
	if got := sectionsNamed(b, "docker-ss"); len(got) != 0 {
		t.Errorf("sockets were asked for of containers with no process: %+v", got)
	}

	// No more than 128 firewalld services are asked about.
	b = collected(func(cmds map[string]fakeCmd) {
		var names []string
		for i := 0; i < 140; i++ {
			name := fmt.Sprintf("svc%03d", i)
			names = append(names, name)
			cmds["firewall-cmd --info-service="+name] = fakeCmd{out: name + "\n  ports: 22/tcp\n"}
		}
		cmds["firewall-cmd --list-all-zones"] = fakeCmd{out: "public (active)\n  interfaces: eth0\n  services: " + strings.Join(names, " ") + "\n"}
	})
	if got := len(sectionsNamed(b, "firewalld-service")); got != 128 {
		t.Errorf("%d firewalld services were asked about, want 128", got)
	}
}

func TestDockerListsAtTheEdges(t *testing.T) {
	// A line with no container id is not a container, whatever else it holds.
	if cs, bad := parseDockerPS(`{"Names":"web","State":"running"}` + "\n" + `{"ID":"0123456789ab","Names":5}` + "\n"); len(cs) != 0 || bad != 2 {
		t.Errorf("two lines that are not containers: %+v, %d unreadable", cs, bad)
	}
	// A range of one port.
	if ps := parseDockerPorts("0.0.0.0:80-80->8080-8080/tcp"); len(ps) != 1 || ps[0].HostPort != 80 || ps[0].ContainerPort != 8080 {
		t.Errorf("a range of one port: %+v", ps)
	}
	// An address in the wrong half of "ipv4|ipv6" is not taken for the other family.
	nets := parseDockerNet("0123456789ab 77 app app=2001:db8::2|192.0.2.2\n")
	if len(nets) != 1 || len(nets[0].Networks) != 1 || nets[0].Networks[0].Addr.IsValid() || nets[0].Networks[0].Addr6.IsValid() {
		t.Errorf("addresses in the wrong halves: %+v", nets)
	}
	// The container list may shorten an id; the full one is kept.
	const full = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	d, _ := buildDocker("27.3.1", `{"ID":"0123456789ab","Names":"web","State":"running"}`, full+" 77 app app=172.18.0.2|\n", true)
	if len(d.Containers) != 1 || d.Containers[0].ID != full {
		t.Errorf("a short id beside a full one: %+v", d.Containers)
	}
	d, _ = buildDocker("27.3.1", `{"ID":"`+full+`","Names":"web","State":"running"}`, "0123456789ab 77 app app=172.18.0.2|\n", true)
	if len(d.Containers) != 1 || d.Containers[0].ID != full {
		t.Errorf("a full id beside a short one: %+v", d.Containers)
	}
}

func TestFirewalldBlocksAtTheEdges(t *testing.T) {
	// A line under a key carries on that key's list: deeper than the keys, or after a tab, with a
	// colon in it or without.
	for _, c := range []struct{ text, key, want string }{
		{"public\n  ports: 22/tcp\n      80/tcp\n", "ports", "[22/tcp 80/tcp]"},
		{"public\n  ports: 22/tcp\n  80/tcp\n", "ports", "[22/tcp 80/tcp]"},
		{"public\n  forward-ports: \n      port: 80\n", "forward-ports", "[port: 80]"},
		{"public\n  ports: 22/tcp\n\tservices: ssh\n", "ports", "[22/tcp services: ssh]"},
	} {
		bs := parseFWBlocks(c.text)
		if len(bs) != 1 || len(bs[0].values) != 1 || fmt.Sprint(bs[0].values[c.key]) != c.want {
			t.Errorf("%q: %v, want only %s %s", c.text, bs[0].values, c.key, c.want)
		}
	}
	if got := fwProtocols([]string{"tcp", "udp", "icmp"}); !reflect.DeepEqual(got, []fwPort{{proto: "tcp"}, {proto: "udp"}}) {
		t.Errorf("protocols tcp, udp and icmp: %+v", got)
	}
	if s := parseFWService("ssh\n  ports: 22/tcp\n"); len(s.unread) != 0 {
		t.Errorf("a service with nothing unread: %q", s.unread)
	}
	for _, c := range []struct {
		p    fwPort
		want string
	}{
		{fwPort{"tcp", 22, 22}, "zone public, port: 22/tcp"},
		{fwPort{"tcp", 8000, 8100}, "zone public, port: 8000-8100/tcp"},
		{fwPort{"udp", 0, 53}, "zone public, port: 0-53/udp"},
		{fwPort{"tcp", 0, 0}, "zone public, port: every port/tcp"},
	} {
		if got := fwRuleText("public", "port", c.p); got != c.want {
			t.Errorf("%+v: %q, want %q", c.p, got, c.want)
		}
	}
	// The services to ask about: those of the zones in force, or of every zone when none says it is.
	if got := firewalldServiceNames("public\n  services: ssh\nwork\n  services: http\n"); !reflect.DeepEqual(got, []string{"ssh", "http"}) {
		t.Errorf("no zone marked: %q", got)
	}
	if got := firewalldServiceNames("public (active)\n  services: ssh\nwork\n  services: http\n"); !reflect.DeepEqual(got, []string{"ssh"}) {
		t.Errorf("one zone marked active: %q", got)
	}
	// A service that includes another, 70 deep: 64 are followed.
	services := map[string]string{}
	for i := 0; i < 70; i++ {
		services[fmt.Sprintf("s%d", i)] = fmt.Sprintf("s%d\n  ports: %d/tcp\n  includes: s%d\n", i, 1000+i, i+1)
	}
	if svc, _ := resolveFWService("s0", services); len(svc.ports) != 64 {
		t.Errorf("a chain of 70 services: %d ports read, want 64", len(svc.ports))
	}
}

func TestFirewalldZonesAtTheEdges(t *testing.T) {
	ifaces := func(f *host.Frontend) string {
		var out []string
		for _, r := range f.Rules {
			if !r.IPv6 {
				out = append(out, r.Iface+r.From.String())
			}
		}
		return strings.Join(out, " ")
	}
	const ssh = "  ports: 22/tcp\n"

	// A zone with nothing odd in it leaves no note.
	f, notes := buildFirewalld("running", "public (active)\n  target: default\n  interfaces: eth0\n  services: ssh\n"+ssh, "", false,
		map[string]string{"ssh": "ssh\n  ports: 22/tcp\n"}, []string{"eth0"})
	if len(notes) != 0 || f.DefaultIncoming != "reject" {
		t.Errorf("a plain zone: default %q, notes %q", f.DefaultIncoming, notes)
	}
	// What is not read is said: rich rules written on the key's own line, forward ports, source ports.
	_, notes = buildFirewalld("running", "public (active)\n  rich rules: rule accept\n  forward-ports: port=80:proto=tcp:toport=8080\n  source-ports: 68/udp\n", "", false, nil, nil)
	want := []string{"Rich rules in firewalld zone public are not read.", "Port forwarding in firewalld zone public is not read.",
		"Source ports allowed in firewalld zone public are not read."}
	if !reflect.DeepEqual(notes, want) {
		t.Errorf("notes %q, want %q", notes, want)
	}
	// A target with nothing after it says nothing.
	f, _ = buildFirewalld("running", "public (active)\n  target: \n", "", false, nil, nil)
	if f.DefaultIncoming != "" {
		t.Errorf("an empty target gave the default %q", f.DefaultIncoming)
	}
	// With no default zone, the first zone in force gives the default.
	f, _ = buildFirewalld("running", "home (active)\n  target: ACCEPT\nwork (active)\n  target: DROP\n", "", false, nil, nil)
	if f.DefaultIncoming != "allow" {
		t.Errorf("two zones in force, ACCEPT then DROP: default %q, want allow", f.DefaultIncoming)
	}
	// The interfaces and sources of a zone that does not list them come from the active zones.
	f, _ = buildFirewalld("running", "public (active)\n"+ssh, "public\n  interfaces: eth0\n  sources: 198.51.100.0/24\n", true, nil, []string{"eth0", "eth1"})
	if got := ifaces(f); got != "eth0invalid Prefix 198.51.100.0/24" {
		t.Errorf("bindings from the active zones: %q", got)
	}
	// One that lists its own keeps them.
	f, _ = buildFirewalld("running", "public (active)\n  interfaces: eth1\n  sources: 203.0.113.0/24\n"+ssh, "public\n  interfaces: eth0\n  sources: 198.51.100.0/24\n", true, nil, []string{"eth0", "eth1"})
	if got := ifaces(f); got != "eth1invalid Prefix 203.0.113.0/24" {
		t.Errorf("a zone's own bindings: %q", got)
	}
	// The default zone takes the interfaces nobody named, beside its own.
	f, _ = buildFirewalld("running", "public (default, active)\n  interfaces: eth0\n"+ssh, "", false, nil, []string{"eth0", "eth1"})
	if got := ifaces(f); got != "eth0invalid Prefix eth1invalid Prefix" {
		t.Errorf("the default zone: %q", got)
	}
	// So does a zone in force that names none; one that names its own takes no more.
	f, _ = buildFirewalld("running", "public (active)\n"+ssh, "", false, nil, []string{"eth0"})
	if got := ifaces(f); got != "eth0invalid Prefix" {
		t.Errorf("a zone in force with no interface: %q", got)
	}
	f, _ = buildFirewalld("running", "public (active)\n  interfaces: eth0\n"+ssh, "", false, nil, []string{"eth0", "eth1"})
	if got := ifaces(f); got != "eth0invalid Prefix" {
		t.Errorf("a zone in force with its own interface: %q", got)
	}
	// A service whose ports are in the snapshot and that limits nothing else leaves no note.
	_, notes = buildFirewalld("running", "public (active)\n  services: ssh\n", "", false, map[string]string{"ssh": "ssh\n  ports: 22/tcp\n"}, nil)
	if len(notes) != 0 {
		t.Errorf("a plain service: notes %q", notes)
	}
}

// A table iptables-save printed stays when the nft listing does not hold it: only the tables nft
// returned replace their copies.
func TestATableOnlyIptablesSavePrinted(t *testing.T) {
	const text = metaRoot + "### iptables-version\niptables v1.8.10 (nf_tables)\n### iptables-save\n*filter\n:INPUT DROP [0:0]\nCOMMIT\n" +
		"### nft-json\n" + `{"nftables": [{"metainfo": {"json_schema_version": 1}}]}` + "\n"
	if _, _, tables, _ := built(t, text); tables != 1 {
		t.Errorf("%d tables, want the one iptables-save printed", tables)
	}
}

// Of two firewall managers that are both installed and both off, ufw is the one shown.
func TestTwoManagersThatAreOff(t *testing.T) {
	const ufw = "### ufw-status\nStatus: inactive\n"
	const firewalld = "### firewalld-state\nnot running\n"
	for text, want := range map[string]string{ufw + firewalld: "ufw", ufw: "ufw", firewalld: "firewalld"} {
		_, h, _, _ := built(t, metaRoot+text)
		if h.Frontend == nil || h.Frontend.Tool != want || h.Frontend.Active {
			t.Errorf("%q: the manager is %+v, want %s, not active", text, h.Frontend, want)
		}
	}
}

func TestWhyDockerDidNotAnswer(t *testing.T) {
	const want = "the Docker daemon is not running"
	for _, msg := range []string{"Cannot connect to the Docker daemon at unix:///var/run/docker.sock.", "Is the docker daemon running?"} {
		if got := errorSentence("docker-ps", msg, false); !strings.Contains(got, want) {
			t.Errorf("%q: %q, want it to say that %s", msg, got, want)
		}
	}
}

// The networks a container is listed with stay when the second listing names none for it.
func TestAContainerWithNoNetworkInTheSecondListing(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	d, _ := buildDocker("27.3.1", `{"ID":"`+id+`","Names":"web","Networks":"app","State":"running"}`, id+" 77 app\n", true)
	if len(d.Containers) != 1 || len(d.Containers[0].Networks) != 1 || d.Containers[0].Networks[0].Network != "app" {
		t.Errorf("the container's networks: %+v", d.Containers)
	}
}

package snapshot

import (
	"runtime/debug"
	"strings"
)

// A binary from `make` or from the releases page has its version set by the build. One made
// with `go install github.com/gallowforge/seaward/cmd/seaward@v0.1.2` has not, but Go records
// the module version it was built from, so that is used instead of "dev".
func init() {
	if Version != "dev" {
		return
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		Version = moduleVersion(info.Main.Version)
	}
}

// moduleVersion turns the version Go recorded into the one Seaward prints: "v0.1.2" becomes
// "0.1.2". A build with no version to its name (a test binary, a checkout without tags) stays "dev".
func moduleVersion(v string) string {
	if !strings.HasPrefix(v, "v") || len(v) < 2 || v[1] < '0' || v[1] > '9' {
		return "dev"
	}
	return v[1:]
}

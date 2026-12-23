package snapshot

import "testing"

func TestModuleVersion(t *testing.T) {
	for in, want := range map[string]string{
		"v0.1.2":                               "0.1.2",
		"v0.1.3-0.20260101000000-0123456789ab": "0.1.3-0.20260101000000-0123456789ab",
		"v0.1.3-0.20260101000000-0123456789ab+dirty": "0.1.3-0.20260101000000-0123456789ab+dirty",
		"(devel)": "dev",
		"":        "dev",
		"v":       "dev",
		"vendor":  "dev",
	} {
		if got := moduleVersion(in); got != want {
			t.Errorf("moduleVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

package version

import "testing"

func TestIsRelease(t *testing.T) {
	for v, want := range map[string]bool{
		"v1.0.0":                               true,
		"v1.2.3-rc.1":                          true,
		"v1.0.0+dirty":                         false, // a checkout with local changes
		"v1.0.1-0.20261023112233-abcdef123456": false, // a commit after v1.0.0
		"v0.0.0-20261023112233-abcdef123456":   false,
		"(devel)":                              false,
		"":                                     false,
	} {
		if got := isRelease(v); got != want {
			t.Errorf("isRelease(%q) = %v, want %v", v, got, want)
		}
	}
}

// Where rveil share sends a recipient: open.sh through the site, open.ps1
// straight to the release.
func TestOpenScript(t *testing.T) {
	defer func(v string) { Version = v }(Version)
	Version = "v1.2.3"
	if got, want := OpenScript(false), "https://davidefiocchi.com/rveil/v1.2.3/open.sh"; got != want {
		t.Errorf("OpenScript(false) = %s, want %s", got, want)
	}
	if got, want := OpenScript(true), "https://github.com/fiocchidavide/rveil/releases/download/v1.2.3/open.ps1"; got != want {
		t.Errorf("OpenScript(true) = %s, want %s", got, want)
	}
}

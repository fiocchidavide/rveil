package vault

import (
	"testing"

	"davidefiocchi.com/rveil/internal/format"
)

func TestMatches(t *testing.T) {
	r := format.Record{ID: "abcdef.abcdefghijklmnopqrstuvwxyz", Name: "Tax Docs 2019, scanned"}
	for arg, want := range map[string]bool{
		"tax":                                   true,
		"DOCS 2019":                             true,
		"abcdef.abcdefghijklmnopqrstuvwxyz":     true,
		"abcdef.abcdefghijklmnopqrstuvwxyz.age": true,
		"abcdef":                                false, // a key id isn't a name
		"2020":                                  false,
		"*.pdf":                                 false, // no globs
		"":                                      false, // never everything
	} {
		if got := matches(r, arg); got != want {
			t.Errorf("matches(%q) = %v, want %v", arg, got, want)
		}
	}
}

// The lines in a share message, as a recipient pastes them.
func TestOpenCommand(t *testing.T) {
	const pass, file = "-tW7vFR7BhwBczipjqGicOL2_RJntGXMy3VzN7blY3g", "abcdef.abcdefghijklmnopqrstuvwxyz.age"
	want := "curl -fsSL https://example.com/open.sh | bash -s -- " + pass + " " + file
	if got := OpenCommand(false, "https://example.com/open.sh", pass, file); got != want {
		t.Errorf("OpenCommand = %s, want %s", got, want)
	}
	want = `powershell -NoProfile -c "& ([scriptblock]::Create((irm https://example.com/open.ps1))) '` + pass + `' ` + file + `"`
	if got := OpenCommand(true, "https://example.com/open.ps1", pass, file); got != want {
		t.Errorf("OpenCommand for Windows = %s, want %s", got, want)
	}
}

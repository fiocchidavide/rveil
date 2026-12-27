package seal

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"
)

// tarOf builds a tar stream: for each header, the body after it.
func tarOf(t *testing.T, entries ...any) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for i := 0; i < len(entries); i += 2 {
		hdr, body := entries[i].(tar.Header), entries[i+1].(string)
		hdr.Size = int64(len(body))
		// PAX, as bsdtar writes names that aren't ASCII.
		hdr.Format = tar.FormatPAX
		if err := tw.WriteHeader(&hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf
}

// What a Mac's tar holds, unpacked without a tar: a file on its own, names
// in any script, folders that aren't listed, times, hard links; no
// AppleDouble entries, no symlinks, no devices. On Windows, names it can't
// have are changed.
func TestUntar(t *testing.T) {
	var left []string
	Skipped = func(name, _ string) { left = append(left, name) }
	defer func() { Skipped = nil }()
	mod := time.Date(2020, 2, 3, 4, 5, 6, 0, time.UTC)
	stream := tarOf(t,
		tar.Header{Typeflag: tar.TypeDir, Name: "./", Mode: 0o755}, "",
		tar.Header{Typeflag: tar.TypeReg, Name: "._alone.txt", Mode: 0o644}, string(appleDouble)+"attributes",
		tar.Header{Typeflag: tar.TypeReg, Name: "alone.txt", Mode: 0o644, ModTime: mod}, "not in a folder",
		tar.Header{Typeflag: tar.TypeReg, Name: "._日本語", Mode: 0o644}, string(appleDouble)+"attributes",
		tar.Header{Typeflag: tar.TypeDir, Name: "日本語/", Mode: 0o755, ModTime: mod}, "",
		tar.Header{Typeflag: tar.TypeReg, Name: "日本語/._メモ.txt", Mode: 0o644}, string(appleDouble)+"attributes",
		tar.Header{Typeflag: tar.TypeReg, Name: "日本語/メモ.txt", Mode: 0o644, ModTime: mod}, "memo",
		tar.Header{Typeflag: tar.TypeReg, Name: "日本語/._kept", Mode: 0o644}, "._ in its name, but a file",
		tar.Header{Typeflag: tar.TypeReg, Name: "日本語/._", Mode: 0o644}, "",
		tar.Header{Typeflag: tar.TypeReg, Name: "./日本語/not/listed/file", Mode: 0o644}, "deep",
		tar.Header{Typeflag: tar.TypeSymlink, Name: "日本語/link", Linkname: "メモ.txt"}, "",
		tar.Header{Typeflag: tar.TypeLink, Name: "日本語/twin", Linkname: "日本語/メモ.txt"}, "",
		tar.Header{Typeflag: tar.TypeFifo, Name: "日本語/pipe"}, "",
		tar.Header{Typeflag: tar.TypeReg, Name: "Acme Inc./why?.txt", Mode: 0o644}, "awkward",
	)
	dir := t.TempDir()
	if err := untar(stream, dir); err != nil {
		t.Fatal(err)
	}
	awkward := "Acme Inc./why?.txt"
	if runtime.GOOS == "windows" {
		awkward = "Acme Inc/why_.txt"
	}
	if top, _ := os.ReadDir(dir); len(top) != 3 {
		t.Errorf("unpacked %v, not a file and two folders", top)
	}
	for name, want := range map[string]string{
		"alone.txt":           "not in a folder",
		"日本語/メモ.txt":          "memo",
		"日本語/._kept":          "._ in its name, but a file",
		"日本語/._":              "",
		"日本語/not/listed/file": "deep",
		"日本語/twin":            "memo",
		awkward:               "awkward",
	} {
		if got, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name))); err != nil || string(got) != want {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	for _, name := range []string{"._alone.txt", "._日本語", "日本語/._メモ.txt", "日本語/link", "日本語/pipe"} {
		if _, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(name))); err == nil {
			t.Errorf("%s was unpacked", name)
		}
	}
	if !slices.Equal(left, []string{"日本語/link", "日本語/pipe"}) {
		t.Errorf("reported as left out: %q", left)
	}
	for _, name := range []string{"alone.txt", "日本語", "日本語/メモ.txt"} {
		if fi, err := os.Stat(filepath.Join(dir, filepath.FromSlash(name))); err != nil || !fi.ModTime().Equal(mod) {
			t.Errorf("%s: its time isn't the one sealed (%v)", name, err)
		}
	}
}

// Nothing is written outside the folder, whatever the archive says.
func TestUntarStaysInside(t *testing.T) {
	names := []string{"../out", "in/../../out", "in/../out", "/out", ".."}
	if runtime.GOOS == "windows" {
		// A device, not a file.
		names = append(names, "NUL", "in/COM1")
	}
	for _, name := range names {
		parent := t.TempDir()
		dir := filepath.Join(parent, "in")
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		stream := tarOf(t, tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o644}, "out")
		if err := untar(stream, dir); err == nil {
			t.Errorf("%s was unpacked", name)
		}
		if left, _ := os.ReadDir(parent); len(left) != 1 {
			t.Errorf("%s: left %v beside the folder", name, left)
		}
		if left, _ := os.ReadDir(dir); len(left) != 0 {
			t.Errorf("%s: left %v in the folder", name, left)
		}
	}
}

func TestWindowsName(t *testing.T) {
	for name, want := range map[string]string{
		"lecture notes/Università.txt": "lecture notes/Università.txt",
		"日本語/メモ.txt":                   "日本語/メモ.txt",
		`what?/"a": b*c.txt`:           "what_/_a__ b_c.txt",
		`<in>|out\here`:                "_in__out_here",
		"tab\there":                    "tab_here",
		"Acme Inc./notes .txt ":        "Acme Inc/notes .txt",
		".../. ./x":                    "_/_/x",
	} {
		if got := windowsName(name); got != want {
			t.Errorf("windowsName(%q) = %q, want %q", name, got, want)
		}
	}
}

package seal

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A folder with an open file in it, as antivirus leaves it for a moment
// after tar wrote it: rename waits for the file to be closed.
func TestRenameWaitsForOpenFiles(t *testing.T) {
	dir := t.TempDir()
	from, to := filepath.Join(dir, "from"), filepath.Join(dir, "to")
	if err := os.Mkdir(from, 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(from, "busy"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := os.Rename(from, to); err == nil {
		t.Skip("this Windows moves a folder with an open file in it")
	} else {
		t.Logf("with a file open: %v", err)
	}
	time.AfterFunc(300*time.Millisecond, func() { f.Close() })
	if err := rename(from, to); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(to, "busy")); err != nil {
		t.Fatal(err)
	}
}

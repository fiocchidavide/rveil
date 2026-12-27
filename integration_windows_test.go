package main

// What a recipient on Windows does with the message from rveil share
// --windows: the archive is in Downloads, and the line gets pasted into
// whichever shell they opened.

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"davidefiocchi.com/rveil/internal/vault"
	"davidefiocchi.com/rveil/internal/version"
)

// pasted is line as typed into a shell: cmd, powershell (Windows
// PowerShell) or pwsh (PowerShell 7).
func pasted(shell, line string) *exec.Cmd {
	if shell == "cmd" {
		// Verbatim: Go quotes arguments for programs that read them as C
		// programs do, and cmd doesn't.
		cmd := exec.Command("cmd")
		cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: "cmd /c " + line}
		return cmd
	}
	return exec.Command(shell, "-NoProfile", "-Command", line)
}

// downloaded makes a home folder whose Downloads holds the Mac archive
// under name, and returns the two.
func downloaded(t *testing.T, name string) (home, downloads string) {
	t.Helper()
	home = t.TempDir()
	downloads = filepath.Join(home, "Downloads")
	data, err := os.ReadFile(macArchive)
	if err == nil {
		if err = os.Mkdir(downloads, 0o755); err == nil {
			err = os.WriteFile(filepath.Join(downloads, name), data, 0o644)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	return home, downloads
}

// atHome sets a pasted line to run as in a terminal just opened by the
// owner of home.
func atHome(cmd *exec.Cmd, home string, env ...string) *exec.Cmd {
	cmd.Dir = home
	cmd.Env = append(append(os.Environ(), "USERPROFILE="+home), env...)
	return cmd
}

// recipient pastes line into each shell and checks what lands in Downloads.
func recipient(t *testing.T, line string, env ...string) {
	for _, shell := range []string{"cmd", "powershell", "pwsh"} {
		t.Run(shell, func(t *testing.T) {
			if _, err := exec.LookPath(shell); err != nil {
				t.Skip(shell + " not installed")
			}
			name := filepath.Base(macArchive)
			if shell == "powershell" {
				// Downloaded twice: the browser renamed the copy.
				name = strings.TrimSuffix(name, ".age") + " (1).age"
			}
			home, downloads := downloaded(t, name)
			out, err := atHome(pasted(shell, line), home, env...).CombinedOutput()
			if err != nil {
				t.Fatalf("%s\n%v\n%s", line, err, out)
			}
			t.Logf("%s\n%s", line, out)
			checkMacArchive(t, downloads)
		})
	}
}

// release serves a release as GitHub serves its assets: this build for both
// processors, and open.ps1 rendered for them as scripts/render-open.sh
// does it (TestRenderOpenPS1). With tampered, the binaries served are not
// the ones the script was rendered for.
func release(t *testing.T, tampered bool) string {
	t.Helper()
	dir := t.TempDir()
	script, err := os.ReadFile("share/open.ps1")
	if err != nil {
		t.Fatal(err)
	}
	rendered := strings.ReplaceAll(string(script), "@VERSION@", "v0.0.0-test")
	for _, arch := range []string{"amd64", "arm64"} {
		exe := filepath.Join(dir, "rveil-windows-"+arch+".exe")
		build := exec.Command("go", "build", "-o", exe, ".")
		build.Env = append(os.Environ(), "GOARCH="+arch, "CGO_ENABLED=0")
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("building for %s: %v\n%s", arch, err, out)
		}
		data, err := os.ReadFile(exe)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		if tampered {
			if err := os.WriteFile(exe, append(data, 0), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		rendered = strings.ReplaceAll(rendered, "@SHA256_WINDOWS_"+strings.ToUpper(arch)+"@", hex.EncodeToString(sum[:]))
	}
	if err := os.WriteFile(filepath.Join(dir, "open.ps1"), []byte(rendered), 0o644); err != nil {
		t.Fatal(err)
	}
	files := http.FileServer(http.Dir(dir))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		files.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// The line rveil share --windows prints, against a local release.
func TestOpenShareWindows(t *testing.T) {
	// open.ps1 asks the registry where Downloads is, and falls back to the
	// usual place: say which of the two this machine exercises.
	where, _ := exec.Command("reg", "query", `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`,
		"/v", "{374DE290-123F-4565-9164-39C4925E467B}").CombinedOutput()
	t.Logf("Downloads in the registry: %s", strings.Join(strings.Fields(string(where)), " "))
	url := release(t, false)
	recipient(t, vault.OpenCommand(true, url+"/open.ps1", macPassphrase, filepath.Base(macArchive)),
		"RVEIL_OPEN_BASE_URL="+url)
}

// A download that isn't the binary the script was rendered for is not run.
func TestOpenShareWindowsChecksum(t *testing.T) {
	url := release(t, true)
	home, downloads := downloaded(t, filepath.Base(macArchive))
	line := vault.OpenCommand(true, url+"/open.ps1", macPassphrase, filepath.Base(macArchive))
	out, err := atHome(pasted("cmd", line), home, "RVEIL_OPEN_BASE_URL="+url).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "known checksum") {
		t.Fatalf("%v\n%s", err, out)
	}
	if left, _ := os.ReadDir(downloads); len(left) != 1 {
		t.Fatalf("Downloads holds more than the archive: %v", left)
	}
}

// With RVEIL_PUBLISHED=<version>: the line that release's rveil prints,
// with its real URLs. Windows can't be tried by hand on the Mac where
// releases are cut, so the release workflow runs this once the release is
// out.
func TestPublishedOpener(t *testing.T) {
	v := os.Getenv("RVEIL_PUBLISHED")
	if v == "" {
		t.Skip("RVEIL_PUBLISHED is not set")
	}
	version.Version = v
	recipient(t, vault.OpenCommand(true, version.OpenScript(true), macPassphrase, filepath.Base(macArchive)))
}

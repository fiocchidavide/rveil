package seal

import (
	"archive/tar"
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

// Skipped, if set, is told about each entry untar leaves out, and why.
var Skipped func(name, why string)

// appleDouble starts the "._" entries in which a Mac's tar carries a file's
// extended attributes. Only a Mac can put them back.
var appleDouble = []byte{0x00, 0x05, 0x16, 0x07}

// untar unpacks a tar stream into dir itself, without a tar program. It is
// how archives are opened on Windows, whose own tar leaves out every name
// that doesn't fit the system's code page (a Japanese name on an Italian
// Windows) and then reports failure.
//
// It writes what Windows can hold: folders, files with their times, hard
// links. Symlinks, which Windows only lets privileged users make, and
// devices are left out and reported to Skipped. AppleDouble entries are
// left out too. Nothing is written outside dir.
func untar(r io.Reader, dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	type folder struct {
		name string
		mod  time.Time
	}
	var folders []folder
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next() // pax headers are merged into the entry
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("reading the tar stream: %w", err)
		}
		name, err := localName(hdr.Name)
		if err != nil {
			return err
		}
		if name == "." {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := root.MkdirAll(name, 0o755); err != nil {
				return err
			}
			folders = append(folders, folder{name, hdr.ModTime})
		case tar.TypeReg:
			if err := untarFile(root, name, hdr, tr); err != nil {
				return err
			}
		case tar.TypeLink:
			target, err := localName(hdr.Linkname)
			if err != nil {
				return err
			}
			if err := root.MkdirAll(filepath.Dir(name), 0o755); err != nil {
				return err
			}
			if err := root.Link(target, name); err != nil {
				return err
			}
		case tar.TypeSymlink:
			skipped(hdr.Name, "left out: it is a link (to "+hdr.Linkname+"), and links aren't unpacked on Windows")
		default:
			skipped(hdr.Name, "left out: it is neither a file nor a folder")
		}
	}
	// Last: writing into a folder changes its time.
	for _, f := range slices.Backward(folders) {
		root.Chtimes(f.name, f.mod, f.mod)
	}
	return nil
}

// untarFile writes one file of the archive, unless it is an AppleDouble
// entry.
func untarFile(root *os.Root, name string, hdr *tar.Header, content io.Reader) error {
	var head []byte
	if strings.HasPrefix(path.Base(hdr.Name), "._") {
		head = make([]byte, len(appleDouble))
		n, err := io.ReadFull(content, head)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return err
		}
		if head = head[:n]; bytes.Equal(head, appleDouble) {
			return nil
		}
	}
	if err := root.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		return err
	}
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, hdr.FileInfo().Mode().Perm())
	if err != nil {
		return err
	}
	if _, err = f.Write(head); err == nil {
		_, err = io.Copy(f, content)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("%s: %w", hdr.Name, err)
	}
	root.Chtimes(name, hdr.ModTime, hdr.ModTime)
	return nil
}

// localName is where the entry called name goes, relative to the folder
// being unpacked into. A name that would leave that folder is refused, and
// so is one the system can't give a file.
func localName(name string) (string, error) {
	clean := path.Clean(name)
	if slices.Contains(strings.Split(name, "/"), "..") || !fs.ValidPath(clean) {
		return "", fmt.Errorf("the archive has an entry outside its folder: %q", name)
	}
	if runtime.GOOS == "windows" && clean != "." {
		clean = windowsName(clean)
	}
	local, err := filepath.Localize(clean)
	if err != nil {
		return "", fmt.Errorf("no file can be called %q on this system", name)
	}
	return local, nil
}

// windowsName makes each element of a path a name Windows can use: what it
// doesn't allow in one becomes an underscore, as its own tar does, and the
// dots and spaces it ignores at the end of one are dropped.
func windowsName(name string) string {
	elems := strings.Split(name, "/")
	for i, e := range elems {
		e = strings.Map(func(r rune) rune {
			if r < ' ' || strings.ContainsRune(`<>:"|?*\`, r) {
				return '_'
			}
			return r
		}, e)
		if e = strings.TrimRight(e, ". "); e == "" {
			e = "_"
		}
		elems[i] = e
	}
	return strings.Join(elems, "/")
}

func skipped(name, why string) {
	if Skipped != nil {
		Skipped(name, why)
	}
}

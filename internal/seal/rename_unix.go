//go:build !windows

package seal

import "os"

// rename moves what was extracted into place.
func rename(from, to string) error { return os.Rename(from, to) }

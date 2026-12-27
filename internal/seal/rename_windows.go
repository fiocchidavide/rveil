package seal

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// rename moves what was extracted into place. Windows refuses to move a
// folder while a file inside it is open, and antivirus opens files right
// after they are written, so a refusal is retried for a few seconds.
func rename(from, to string) error {
	wait := 10 * time.Millisecond
	for waited := time.Duration(0); ; waited += wait {
		err := os.Rename(from, to)
		busy := errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_SHARING_VIOLATION)
		if !busy || waited >= 5*time.Second {
			return err
		}
		time.Sleep(wait)
		wait = min(2*wait, 500*time.Millisecond)
	}
}

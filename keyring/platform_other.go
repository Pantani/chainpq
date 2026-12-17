//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd)

package keyring

import "io/fs"

// openNoFollow is 0 here: this platform is unsupported (Open refuses
// first), and the constant exists only so the shared code compiles.
const openNoFollow = 0

// platformSupported reports whether the keyring can keep its on-disk
// promises on this operating system. Here it cannot: the 0700 directory
// and 0600 entry-file guarantees rest on Unix permission bits, and the
// audit log on flock(2). Rather than run with weaker protection than
// the documentation states, Open refuses with ErrUnsupportedPlatform.
// The package still compiles so the rest of the module builds.
func platformSupported() error { return ErrUnsupportedPlatform }

// ownedBy is unreachable on this platform (Open refuses first); it fails
// closed.
func ownedBy(fs.FileInfo, int) bool { return false }

// flockExclusive is unreachable on this platform (Open refuses first);
// it reports the same sentinel so a direct caller cannot proceed unlocked.
func flockExclusive(int) error { return ErrUnsupportedPlatform }

// flockUnlock mirrors flockExclusive.
func flockUnlock(int) error { return ErrUnsupportedPlatform }

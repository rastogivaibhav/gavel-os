//go:build linux

package main

import (
 "fmt"
 "golang.org/x/sys/unix"
)

// verifyProtectedHostFile checks an already-open descriptor, not a pathname.
// The trusted operator must maintain a protected parent directory and mount
// layout. This verifies a narrow root-only DAC baseline, not an LSM policy.
func verifyProtectedHostFile(fd int) error {
 var st unix.Stat_t
 if err := unix.Fstat(fd, &st); err != nil { return err }
 if st.Mode & unix.S_IFMT != unix.S_IFREG || st.Uid != 0 ||
  st.Mode & 07777 != 0600 || st.Nlink != 1 {
  return fmt.Errorf("protected file requires root-owned single-link regular file with mode 0600")
 }
 return nil
}

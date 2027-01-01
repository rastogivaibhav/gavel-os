//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const guardedLaunchRecordSuffix = ".launch.json"
const guardedLaunchRecordMax = 4096

// Boot-local configuration provenance, not authority to recover a workload.
// Only the trusted supervisor writes this under the existing lifecycle lease.
type guardedLaunchRecord struct {
	Version int
	BootID string
	Identity guardedRecoveryReceipt
	Schema string
	Digest string
}

func guardedLaunchRecordPath(name string) string {
	return filepath.Join(guardedLifecycleRoot, name+guardedLaunchRecordSuffix)
}

func validateGuardedLaunchRecord(record guardedLaunchRecord, bootID string, id guardedRecoveryReceipt) error {
	if record.Version != 1 || !bootIDPattern.MatchString(bootID) || record.BootID != bootID ||
		id.Version != 1 || id.Inode == 0 || !guardedCgroupName.MatchString(id.Name) ||
		!filepath.IsAbs(id.Parent) || filepath.Clean(id.Parent) != id.Parent || record.Identity != id {
		return fmt.Errorf("launch provenance identity or boot mismatch")
	}
	switch record.Schema {
	case guardedPolicySchema, guardedStrictPolicySchema, guardedAggregatePolicySchema, guardedHostBaselinePolicySchema, guardedComposedPolicySchema:
	default:
		return fmt.Errorf("unknown launch provenance policy schema")
	}
	return verifyGuardedApprovedDigest(record.Digest, record.Digest)
}

func decodeGuardedLaunchRecord(raw []byte, bootID string, id guardedRecoveryReceipt) (*guardedLaunchRecord, error) {
	var record guardedLaunchRecord
	if len(raw) == 0 || len(raw) > guardedLaunchRecordMax {
		return nil, fmt.Errorf("invalid launch provenance length")
	}
	if err := json.Unmarshal(raw, &record); err != nil {
		return nil, err
	}
	// Only the exact canonical format we publish is accepted. This rejects
	// duplicate/unknown fields, ambiguous encodings and truncated records.
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(raw, canonical) {
		return nil, fmt.Errorf("noncanonical launch provenance")
	}
	if err := validateGuardedLaunchRecord(record, bootID, id); err != nil {
		return nil, err
	}
	return &record, nil
}

// Root-only, bounded read of the actual opened inode. The lifecycle directory
// and lease are already trusted by callers; never follow a record symlink.
func readGuardedLaunchRecord(id guardedRecoveryReceipt) (*guardedLaunchRecord, error) {
	if !guardedCgroupName.MatchString(id.Name) {
		return nil, fmt.Errorf("invalid launch provenance name")
	}
	fd, err := unix.Open(guardedLaunchRecordPath(id.Name), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "guarded-launch-provenance")
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Uid != 0 || st.Nlink != 1 || st.Mode&unix.S_IFMT != unix.S_IFREG ||
		st.Mode&0777 != 0600 || st.Size <= 0 || st.Size > guardedLaunchRecordMax {
		return nil, fmt.Errorf("invalid launch provenance inode")
	}
	raw, err := io.ReadAll(io.LimitReader(f, guardedLaunchRecordMax+1))
	if err != nil {
		return nil, err
	}
	boot, err := currentGuardedBootIdentity(id.Parent)
	if err != nil {
		return nil, err
	}
	return decodeGuardedLaunchRecord(raw, boot.BootID, id)
}

// No-replace publication is required: never overwrite stale or foreign
// evidence, including if it appeared after the initial admission check.
// The bool reports whether the name was published even if directory sync
// subsequently failed. A failed publication never authorizes payload spawn.
func publishGuardedLaunchRecordAt(root string, record guardedLaunchRecord) (bool, error) {
	if err := validateGuardedLaunchRecord(record, record.BootID, record.Identity); err != nil {
		return false, err
	}
	raw, err := json.Marshal(record)
	if err != nil || len(raw) > guardedLaunchRecordMax {
		return false, fmt.Errorf("cannot encode bounded launch provenance: %v", err)
	}
	f, err := os.CreateTemp(root, ".launch-tmp-")
	if err != nil {
		return false, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := f.Chmod(0600); err != nil {
		return false, err
	}
	if _, err := f.Write(raw); err != nil {
		return false, err
	}
	if err := f.Sync(); err != nil {
		return false, err
	}
	if err := f.Close(); err != nil {
		return false, err
	}
	path := filepath.Join(root, record.Identity.Name+guardedLaunchRecordSuffix)
	if err := unix.Renameat2(unix.AT_FDCWD, f.Name(), unix.AT_FDCWD, path, unix.RENAME_NOREPLACE); err != nil {
		return false, err
	}
	d, err := os.Open(root)
	if err != nil {
		return true, err
	}
	defer d.Close()
	return true, d.Sync()
}

// Call only after independently verified empty cgroup and pin teardown.
// An absent legacy record or malformed/stale record does not grant or deny
// recovery authority. Preserve ambiguous evidence for operator inspection.
func clearGuardedLaunchRecord(id guardedRecoveryReceipt, owned *guardedLaunchRecord) error {
	record, err := readGuardedLaunchRecord(id)
	if err != nil {
		log.Printf("SECURITY WARNING: unbound launch provenance for %s retained: %v", id.Name, err)
		if owned != nil {
			return err
		}
		return nil
	}
	if record == nil {
		log.Printf("guarded_launch_provenance name=%s state=unbound", id.Name)
		if owned != nil {
			return fmt.Errorf("owned launch provenance missing")
		}
		return nil
	}
	if owned != nil && *record != *owned {
		return fmt.Errorf("owned launch provenance changed; retain record")
	}
	if err := os.Remove(guardedLaunchRecordPath(id.Name)); err != nil {
		return err
	}
	return syncRecoveryDirectory()
}

//go:build linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Test-only, process-local fault injection. TSYNC applies the filter to every
// Go thread. No production fault switch, host sysctl or shared mount changes.
func denyTestBPFCommand(command uint32) error {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		return fmt.Errorf("unsupported fault-test architecture")
	}
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 3, K: uint32(unix.SYS_BPF)},
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 16},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 1, K: command},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	ret, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&prog)))
	runtime.KeepAlive(filter)
	runtime.KeepAlive(prog)
	if errno != 0 || ret != 0 {
		return fmt.Errorf("seccomp TSYNC refused: ret=%d errno=%v", ret, errno)
	}
	return nil
}

func TestEnforcementFaultSupervisor(t *testing.T) {
	mode := os.Getenv("GAVEL_TEST_ENFORCEMENT_FAULT")
	if mode == "" {
		t.Skip("isolated fault fixture only")
	}
	if os.Getenv("GAVEL_RUN_KERNEL_TESTS") != "1" || os.Geteuid() != 0 {
		t.Fatal("requires authorized privileged VM")
	}
	marker := os.Getenv("GAVEL_TEST_ENFORCEMENT_MARKER")
	if marker == "" {
		t.Fatal("missing marker")
	}
	expected := ""
	var checkpoint func(string) error
	var pinCount int
	var provenanceCollision string
	switch mode {
	case "privilege":
		mask := readEffectiveCapabilityMask()
		if hasCapability(mask, 39) || hasCapability(mask, 21) {
			t.Fatal("fixture did not remove both BPF privilege routes")
		}
		expected = "INSUFFICIENT_PRIVILEGES"
	case "program-load", "pin":
		if p := runLinuxPreflight(); !p.EnforcementCapable {
			t.Fatalf("fault fixture must pass initial preflight: %+v", p)
		}
		command := uint32(unix.BPF_PROG_LOAD)
		expected = "load protected network kernel programs"
		if mode == "pin" {
			command = uint32(unix.BPF_OBJ_PIN)
			expected = "pinnable connect4 BPF link required"
		}
		if err := denyTestBPFCommand(command); err != nil {
			t.Fatal(err)
		}
	case "partial-pin":
		expected = "pinnable sendmsg4 BPF link required"
		checkpoint = func(path string) error {
			pinCount++
			if _, err := os.Stat(path); err != nil { return err }
			name := filepath.Base(path)
			for _, suffix := range guardedNetworkPinSuffixes {
				if suffix != "" && strings.HasSuffix(name, suffix) { name = strings.TrimSuffix(name, suffix); break }
			}
			if _, err := os.Lstat(guardedLaunchRecordPath(name)); !os.IsNotExist(err) {
				return fmt.Errorf("partial pin must not publish launch provenance: %v", err)
			}
			t.Logf("KERNEL PROOF: installed pin %d: %s", pinCount, path)
			if pinCount == 2 { return denyTestBPFCommand(uint32(unix.BPF_OBJ_PIN)) }
			return nil
		}
	case "provenance-publication":
		expected = "publish launch provenance"
		checkpoint = func(path string) error {
			if !strings.HasSuffix(path, "_udp6") { return nil }
			name := strings.TrimSuffix(filepath.Base(path), "_udp6")
			recordPath := guardedLaunchRecordPath(name)
			f, err := os.OpenFile(recordPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil { return err }
			provenanceCollision = recordPath
			if _, err := f.WriteString("synthetic foreign evidence"); err != nil { f.Close(); return err }
			return f.Close()
		}
		defer func() {
			if provenanceCollision == "" { return }
			if err := os.Remove(provenanceCollision); err != nil { t.Error(err) }
		}()
	case "healthy":
	default:
		t.Fatal("unknown fixture mode")
	}
	err := runGuardedAgentWithPinCheckpoint([]string{"/bin/sh", "-c", "printf parent > \"$1.parent\"; (printf descendant > \"$1.child\") & wait", "sh", marker}, "", checkpoint)
	if mode == "provenance-publication" {
		raw, readErr := os.ReadFile(provenanceCollision)
		if readErr != nil || string(raw) != "synthetic foreign evidence" {
			t.Fatalf("publication collision overwritten or removed: %q %v", raw, readErr)
		}
	}
	if mode == "partial-pin" && pinCount != 2 { t.Fatalf("expected two real pins before injected failure, got %d", pinCount) }
	if mode == "healthy" {
		if err != nil {
			t.Fatal(err)
		}
		for _, suffix := range []string{".parent", ".child"} {
			if _, err := os.Stat(marker + suffix); err != nil {
				t.Fatal(err)
			}
		}
	} else {
		if err == nil || !strings.Contains(err.Error(), expected) {
			t.Fatalf("expected actual %s failure at %q, got %v", mode, expected, err)
		}
		for _, suffix := range []string{".parent", ".child"} {
			if _, err := os.Stat(marker + suffix); !os.IsNotExist(err) {
				t.Fatalf("unauthorized payload or uncertain marker: %v", err)
			}
		}
	}
	t.Logf("KERNEL PROOF: %s admission result: %v", mode, err)
}

func TestKernelGuardedEnforcementFaults(t *testing.T) {
	if os.Getenv("GAVEL_RUN_KERNEL_TESTS") != "1" {
		t.Skip("requires isolated privileged VM")
	}
	if os.Geteuid() != 0 {
		t.Fatal("requires root")
	}
	if err := prepareGuardedPinRoot(); err != nil {
		t.Fatal(err)
	}
	parent, ok := resolveLinuxCgroupPath()
	if !ok {
		t.Fatal("missing cgroup parent")
	}
	snapshot := func() []string {
		t.Helper()
		var result []string
		for _, dir := range []string{parent, guardedBPFFSRoot} {
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				if strings.HasPrefix(entry.Name(), "gavel-agent-") {
					result = append(result, filepath.Join(dir, entry.Name()))
				}
			}
		}
		entries, err := os.ReadDir(guardedLifecycleRoot)
		if err != nil && !os.IsNotExist(err) { t.Fatal(err) }
		for _, entry := range entries {
			if strings.HasSuffix(entry.Name(), guardedLaunchRecordSuffix) || strings.HasPrefix(entry.Name(), ".launch-tmp-") {
				result = append(result, filepath.Join(guardedLifecycleRoot, entry.Name()))
			}
		}
		return result
	}
	before := snapshot()
	dir, err := os.MkdirTemp("/tmp", "gavel-enforcement-fault-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chown(dir, 421346, 421346); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GAVEL_AGENT_UID", "421346")
	t.Setenv("GAVEL_AGENT_GID", "421346")
	t.Setenv("GAVEL_MACHINE_KEY", "")
	t.Setenv("GAVEL_POLICY_AUTHORITY", "")
	t.Setenv("GAVEL_BLOCKED_IPS", "127.0.0.2")
	t.Setenv("GAVEL_MONITORED_PIDS", "123")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"healthy", "privilege", "program-load", "pin", "partial-pin", "provenance-publication", "healthy"} {
		t.Run(mode, func(t *testing.T) {
			marker := filepath.Join(dir, mode)
			t.Setenv("GAVEL_TEST_ENFORCEMENT_FAULT", mode)
			t.Setenv("GAVEL_TEST_ENFORCEMENT_MARKER", marker)
			args := []string{exe, "-test.run=^TestEnforcementFaultSupervisor$", "-test.v", "-test.timeout=25s"}
			if mode == "privilege" {
				args = append([]string{"/usr/bin/setpriv", "--bounding-set=-bpf,-sys_admin", "--"}, args...)
			}
			out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
			t.Logf("%s", out)
			if err != nil || !strings.Contains(string(out), "KERNEL PROOF: "+mode+" admission result:") {
				t.Fatalf("fixture failed or missing proof: %v", err)
			}
			for _, suffix := range []string{".parent", ".child"} {
				_, statErr := os.Stat(marker + suffix)
				if mode == "healthy" {
					if statErr != nil { t.Fatal(statErr) }
					if err := os.Remove(marker + suffix); err != nil { t.Fatal(err) }
				} else if !os.IsNotExist(statErr) {
					t.Fatalf("unexpected payload marker: %v", statErr)
				}
			}
			if after := snapshot(); !reflect.DeepEqual(before, after) {
				t.Fatalf("guarded state changed across fault: before=%v after=%v", before, after)
			}
		})
	}
}

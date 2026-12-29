//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

type controllerResponseObservation struct {
	Host string `json:"host"`
	Version string `json:"version"`
	IPv4 []string `json:"ipv4"`
	TimeNS int64 `json:"time_ns"`
}

func (s *strictControllerFixture) responses(t *testing.T) []controllerResponseObservation {
	t.Helper()
	raw, err := os.ReadFile(s.logPath)
	if err != nil {
		t.Fatal(err)
	}
	var out []controllerResponseObservation
	for _, line := range strings.Split(string(raw), "\n") {
		if value, ok := strings.CutPrefix(line, "CONTROLLER RESPONSE "); ok {
			var response controllerResponseObservation
			if err := json.Unmarshal([]byte(value), &response); err != nil {
				t.Fatal("invalid actual response observation")
			}
			out = append(out, response)
		}
	}
	return out
}

func proveStrictControllerRotation(t *testing.T, parent string, baseline *hostBaselinePolicy, root string,
	argv func(string) []string, allow, deny *net.TCPListener, count func(*net.TCPListener, int)) {
	t.Helper()
	host := linuxHostID()
	key := strictFixtureDigest("sc07e-primary-fixture")
	registry := map[string]string{host: strictFixtureDigest(key)}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	v1 := startStrictControllerOn(t, listener, registry, "127.0.0.2", "sc07e-v1")
	t.Setenv("GAVEL_ENGINE_URL", v1.url)
	t.Setenv("GAVEL_MACHINE_KEY", key)
	t.Setenv("GAVEL_POLICY_AUTHORITY", "remote-required")
	client, err := newComposedPolicyClient("remote-required", v1.url, key, host)
	if err != nil {
		t.Fatal(err)
	}
	preflight := runLinuxCapabilityPreflight()
	q := RuntimePolicyRequest{HostID: host, RuntimeOS: "linux", RuntimeArch: preflight.RuntimeArch,
		RuntimeMode: "enforce", EnforcementCapable: true, AgentID: "linux-runtime", Component: "linux-runtime"}

	// Capture one unchanged strict local contract for independently deriving
	// each approval from an actual response. No live map mutations.
	local, err := loadGuardedComposedLocal()
	if err != nil { t.Fatal(err) }
	budget, err := guardedResourceBudgetFromEnv(true)
	if err != nil { t.Fatal(err) }
	aggregate, err := aggregateParentFromEnv(true)
	if err != nil { t.Fatal(err) }
	fs, err := guardedFilesystemArguments()
	if err != nil { t.Fatal(err) }
	approval := func(version, denied string) string {
		t.Helper()
		response, err := client.fetch(context.Background(), q)
		if err != nil || response.PolicyVersion != version ||
			!reflect.DeepEqual(response.BlockedIPv4, []string{denied}) ||
			len(response.BlockedIPv6) != 0 {
			t.Fatalf("actual controller policy %s did not match expected denial", version)
		}
		filter, err := guardedSeccompFile(true)
		if err != nil { t.Fatal(err) }
		defer filter.Close()
		_, digest, err := buildGuardedComposedPolicy(local, 421361, 421361, fs, filter, budget, aggregate, baseline, host, response)
		if err != nil { t.Fatal(err) }
		t.Logf("CONTROLLER ROTATION approval version=%s deny=%s digest=%s", version, denied, digest)
		return digest
	}
	oldApproval := approval("sc07e-v1", "127.0.0.2")
	t.Setenv(guardedExpectedDigestEnv, oldApproval)
	marker := func(mode string) string { return filepath.Join(root, "storage", "work", mode) }
	assertAbsent := func(mode string) {
		t.Helper()
		if _, err := os.Lstat(marker(mode)); !os.IsNotExist(err) {
			t.Fatalf("unexpected rotation payload marker %s", mode)
		}
	}
	assertRan := func(mode string) {
		t.Helper()
		if raw, err := os.ReadFile(marker(mode)); err != nil || string(raw) != "ran" {
			t.Fatalf("missing rotation payload marker %s", mode)
		}
	}
	assertClean := func(name string) {
		t.Helper()
		if !guardedCgroupName.MatchString(name) { t.Fatal("missing guarded cgroup identity") }
		base, err := guardedPinPath(name)
		if err != nil { t.Fatal(err) }
		paths := []string{filepath.Join(parent, name), guardedLaunchRecordPath(name), recoveryReceiptPath(name)}
		for _, suffix := range guardedNetworkPinSuffixes {
			paths = append(paths, base+suffix)
		}
		for _, path := range paths {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatalf("rotation cleanup incomplete: %s", path)
			}
		}
	}
	childNames := func() []string {
		t.Helper()
		entries, err := os.ReadDir(parent)
		if err != nil { t.Fatal(err) }
		var names []string
		for _, entry := range entries {
			if guardedCgroupName.MatchString(entry.Name()) {
				names = append(names, entry.Name())
			}
		}
		return names
	}
	originalChildren := childNames()
	names := make(chan string, 1)
	finished := make(chan error, 1)
	args := argv("controller-rotation-live")
	go func() {
		finished <- runGuardedAgentWithPinCheckpoint(args, "", func(pin string) error {
			if strings.HasSuffix(pin, "_udp6") {
				names <- strings.TrimSuffix(filepath.Base(pin), "_udp6")
			}
			return nil
		})
	}()
	joined := false
	defer func() {
		// Even a failed assertion must allow the actual supervisor to
		// terminate and finish its cleanup before fixture destruction.
		if !joined {
			select {
			case <-finished:
			case <-time.After(35*time.Second):
				t.Error("rotation supervisor failed to finish; discard isolated VM")
			}
		}
	}()
	var previous string
	select {
	case previous = <-names:
	case err := <-finished:
		joined = true
		t.Fatalf("v1 launch ended before pinning: %v", err)
	case <-time.After(8*time.Second):
		t.Fatal("v1 launch did not pin within bound")
	}
	deadline := time.Now().Add(8*time.Second)
	for {
		if raw, err := os.ReadFile(marker("controller-rotation-live")); err == nil && string(raw) == "ran" {
			break
		}
		select {
		case err := <-finished:
			joined = true
			t.Fatalf("v1 launch ended before live marker: %v", err)
		default:
		}
		if time.Now().After(deadline) { t.Fatal("live v1 marker timeout") }
		time.Sleep(20*time.Millisecond)
	}
	id, pins, err := inspectGuardedRecoveryTarget(parent, previous)
	if err != nil || pins != len(guardedNetworkPinSuffixes) {
		t.Fatal("live v1 identity or pins unavailable")
	}
	record, err := readGuardedLaunchRecord(id)
	if err != nil || record == nil || record.Schema != guardedComposedPolicySchema || record.Digest != oldApproval {
		t.Fatal("live v1 record mismatch")
	}
	pidRaw, err := os.ReadFile(marker("controller-rotation-pid"))
	if err != nil { t.Fatal(err) }
	pid, err := strconv.Atoi(string(pidRaw))
	if err != nil || pid <= 1 || syscall.Kill(pid, 0) != nil {
		t.Fatal("v1 protected payload not independently observed alive")
	}
	if v1.events(t, host) != 3 {
		t.Fatal("expected v1 approval fetch, initial acquisition and pre-spawn acquisition")
	}
	// Rotate immediately after observed live admission. Keep the bound
	// listener, so an in-flight request may queue for the next process.
	// No policy requests are made by the test to v2 until the watchdog
	// has returned; its first actual policy response is therefore evidence
	// of the active supervisor's own refresh, not the test's approval fetch.
	rotationStart := time.Now()
	v1.stop(t)
	v2 := startStrictControllerOn(t, listener, registry, "127.0.0.1", "sc07e-v2")
	if v2.url != v1.url { t.Fatal("controller origin changed") }
	var launchErr error
	select {
	case launchErr = <-finished:
		joined = true
	case <-time.After(guardedPolicyWatchInterval+composedPolicyTimeout+5*time.Second):
		t.Fatal("watchdog containment timeout")
	}
	if launchErr == nil || !strings.Contains(launchErr.Error(), "active guarded policy authorization lost: effective composed policy changed; new guarded launch required") {
		t.Fatalf("expected actual changed-policy containment, not outage or normal exit: %v", launchErr)
	}
	observations := v2.responses(t)
	if v2.events(t, host) != 1 || len(observations) != 1 ||
		observations[0].Host != host || observations[0].Version != "sc07e-v2" ||
		!reflect.DeepEqual(observations[0].IPv4, []string{"127.0.0.1"}) {
		t.Fatal("active watchdog did not acquire actual changed policy")
	}
	afterResponse := time.Since(time.Unix(0, observations[0].TimeNS))
	if afterResponse < 0 || afterResponse > guardedPolicyWatchInterval+3*time.Second {
		t.Fatalf("containment after changed response exceeded bound: %v", afterResponse)
	}
	if !errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
		t.Fatal("v1 protected payload not observed terminated")
	}
	assertRan("controller-rotation-live")
	count(allow, 1)
	count(deny, 0)
	assertClean(previous)
	if !reflect.DeepEqual(childNames(), originalChildren) {
		t.Fatal("live rotation retained unexpected child cgroup")
	}
	t.Logf("KERNEL PROOF: actual v2 response acquired during active v1 workload; pid=%d terminated, rotation=%v response-to-cleanup=%v; old receiver=1 denied=0; cgroup/pins/record/receipt removed", pid, time.Since(rotationStart), afterResponse)

	// The old immutable approval cannot start a new workload under v2.
	if err := os.Unsetenv(guardedExpectedDigestEnv); err != nil { t.Fatal(err) }
	stale := func(digest string) {
		t.Helper()
		if err := restartGuardedAgent(previous, digest, argv("controller-rotation-stale")); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
			t.Fatalf("stale approval was not refused: %v", err)
		}
		assertAbsent("controller-rotation-stale")
		count(allow, 0)
		count(deny, 0)
		assertClean(previous)
		if !reflect.DeepEqual(childNames(), originalChildren) {
			t.Fatal("stale approval retained unexpected child cgroup")
		}
	}
	stale(oldApproval)
	newApproval := approval("sc07e-v2", "127.0.0.1")
	if newApproval == oldApproval { t.Fatal("changed policy did not alter digest") }
	before := v2.events(t, host)
	t.Setenv(guardedExpectedDigestEnv, newApproval)
	if err := restartGuardedAgent(previous, newApproval, argv("controller-rotation-new")); err != nil {
		t.Fatalf("fresh approved v2 restart: %v", err)
	}
	assertRan("controller-rotation-new")
	count(allow, 0)
	count(deny, 1)
	if v2.events(t, host)-before != 2 || !reflect.DeepEqual(childNames(), originalChildren) {
		t.Fatal("fresh approved restart acquisition or cleanup mismatch")
	}
	t.Log("KERNEL PROOF: stale v1 restart refused; fresh approved v2 restart reversed observed receivers (0,1) under unchanged local allowlist")

	// Version-only rotation must also invalidate a stale v7 approval.
	v2.stop(t)
	v3 := startStrictControllerOn(t, listener, registry, "127.0.0.1", "sc07e-v3")
	if v3.url != v1.url { t.Fatal("version-only controller origin changed") }
	if err := os.Unsetenv(guardedExpectedDigestEnv); err != nil { t.Fatal(err) }
	stale(newApproval)
	versionOnly := approval("sc07e-v3", "127.0.0.1")
	if versionOnly == newApproval { t.Fatal("version-only change did not invalidate digest") }
	t.Log("KERNEL PROOF: identical canonical deny set with new policy version rejected stale v2 restart before payload or sockets")
	v3.stop(t)
}

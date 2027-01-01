//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

// This fixture runs only through the authorized disposable kernel runner.
// The listener is inherited from the trusted supervisor, not chosen by a
// racy free-port probe. No production credentials or external services.
type strictControllerFixture struct {
	url     string
	logPath string
	cmd     *exec.Cmd
	done    chan error
	stopped bool
}

func (s *strictControllerFixture) stop(t *testing.T) {
	t.Helper()
	if s.stopped {
		return
	}
	s.stopped = true
	select {
	case err := <-s.done:
		t.Errorf("controller exited before shutdown: %v", err)
		return
	default:
	}
	if err := s.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		t.Errorf("stop controller: %v", err)
	}
	select {
	case <-s.done:
	case <-time.After(3 * time.Second):
		t.Error("controller was not reaped")
	}
}

func (s *strictControllerFixture) events(t *testing.T, host string) int {
	t.Helper()
	raw, err := os.ReadFile(s.logPath)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(raw), "CONTROLLER EVENT host="+host+" reason=POLICY_SYNC_READY\n")
}

func strictFixtureDigest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func startStrictController(t *testing.T, registry map[string]string, blocked string) *strictControllerFixture {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return startStrictControllerOn(t, listener, registry, blocked, "sc07d-v1")
}

// The rotation fixture retains the supervisor listener while each actual
// Python process is stopped and reaped, then starts its replacement on a
// duplicate of that same bound socket. The HTTP address never changes.
func startStrictControllerOn(t *testing.T, listener *net.TCPListener, registry map[string]string, blocked, version string) *strictControllerFixture {
	t.Helper()
	python := os.Getenv("GAVEL_FIXTURE_CONTROLLER_PYTHON")
	if !filepath.IsAbs(python) {
		t.Fatal("mandatory controller fixture requires an absolute Python interpreter")
	}
	repo, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(repo, "scripts", "strict_controller_fixture.py")
	if _, err := os.Stat(source); err != nil {
		t.Fatal("controller fixture source unavailable")
	}
	private := t.TempDir()
	logPath := filepath.Join(private, "controller.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()
	fd, err := listener.File()
	if err != nil {
		t.Fatal(err)
	}
	defer fd.Close()
	raw, err := json.Marshal(registry)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(python, source)
	cmd.Dir = repo
	cmd.Env = []string{
		"PATH=/usr/bin:/bin", "HOME="+private, "LANG=C.UTF-8",
		"PYTHONPATH="+filepath.Join(repo, "control-plane"), "PYTHONDONTWRITEBYTECODE=1",
		"ENV=development", "ALLOW_INSECURE_DEV_AUTH=false", "REDIS_URL=",
		"JWT_PRIVATE_KEY_PATH="+filepath.Join(private, "private.pem"),
		"JWT_PUBLIC_KEY_PATH="+filepath.Join(private, "public.pem"),
		"GAVEL_RUN_KERNEL_TESTS=1", "GAVEL_RUNTIME_MACHINE_PRINCIPALS="+string(raw),
		"GAVEL_RUNTIME_BLOCKED_IPS="+blocked, "GAVEL_RUNTIME_POLICY_VERSION="+version,
	}
	cmd.ExtraFiles = []*os.File{fd}
	cmd.Stdout, cmd.Stderr = logFile, logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	s := &strictControllerFixture{
		url: "http://"+listener.Addr().String(), logPath: logPath,
		cmd: cmd, done: make(chan error, 1),
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { s.done <- cmd.Wait() }()
	t.Cleanup(func() { s.stop(t) })
	fd.Close()
	client := &http.Client{
		Timeout: 300 * time.Millisecond,
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
	}
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := client.Get(s.url + "/health")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return s
			}
		}
		select {
		case err := <-s.done:
			s.stopped = true
			t.Fatalf("controller startup failed: %v", err)
		default:
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("controller readiness timeout")
	return nil
}

func controllerPolicyStatus(t *testing.T, client *composedPolicyClient, body RuntimePolicyRequest, host, key string) int {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, client.endpoint, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Gavel-Host-Id", host)
	req.Header.Set("X-Gavel-Machine-Key", key)
	resp, err := client.client.Do(req)
	if err != nil {
		t.Fatal("controller HTTP control failed")
	}
	defer resp.Body.Close()
	_, err = io.Copy(io.Discard, io.LimitReader(resp.Body, composedPolicyMaxResponse))
	if err != nil {
		t.Fatal("controller response read failed")
	}
	return resp.StatusCode
}

func proveStrictControllerKernel(t *testing.T, parent string, baseline *hostBaselinePolicy, root string,
	argv func(string) []string, allow, deny *net.TCPListener, count func(*net.TCPListener, int)) {
	t.Helper()
	host := linuxHostID()
	other := "sc07d-other-amd64"
	if host == other {
		t.Fatal("fixture principals must be distinct")
	}
	key, otherKey := strictFixtureDigest("sc07d-primary-fixture"), strictFixtureDigest("sc07d-secondary-fixture")
	registry := map[string]string{host: strictFixtureDigest(key), other: strictFixtureDigest(otherKey)}
	// Use the exact real launch request identity and supported architecture.
	preflight := runLinuxCapabilityPreflight()
	q := RuntimePolicyRequest{HostID: host, RuntimeOS: "linux", RuntimeArch: preflight.RuntimeArch,
		RuntimeMode: "enforce", EnforcementCapable: true, AgentID: "linux-runtime", Component: "linux-runtime"}
	s := startStrictController(t, registry, "127.0.0.2, 127.0.0.2")
	client, err := newComposedPolicyClient("remote-required", s.url, key, host)
	if err != nil {
		t.Fatal(err)
	}
	second, err := newComposedPolicyClient("remote-required", s.url, otherKey, other)
	if err != nil {
		t.Fatal(err)
	}
	q2 := q
	q2.HostID = other
	for _, tc := range []struct {
		client *composedPolicyClient
		req RuntimePolicyRequest
	}{{client, q}, {second, q2}} {
		response, err := tc.client.fetch(context.Background(), tc.req)
		if err != nil || response.HostID != tc.req.HostID || response.PolicyVersion != "sc07d-v1" ||
			!reflect.DeepEqual(response.BlockedIPv4, []string{"127.0.0.2"}) || len(response.BlockedIPv6) != 0 {
			t.Fatal("actual controller canonical response or principal binding failed")
		}
		t.Logf("CONTROLLER HTTP PROOF: host=%s version=%s IPv4=%v", response.HostID, response.PolicyVersion, response.BlockedIPv4)
	}
	for _, tc := range []struct {
		name string
		body RuntimePolicyRequest
		header, credential string
		status int
	}{
		{"other credential", q, host, otherKey, 401},
		{"unknown credential", q, host, strictFixtureDigest("unknown-fixture"), 401},
		{"wrong header", q, other, key, 401},
		{"wrong body", q2, host, key, 403},
	}{
		if status := controllerPolicyStatus(t, client, tc.body, tc.header, tc.credential); status != tc.status {
			t.Fatalf("%s: controller returned %d, want %d", tc.name, status, tc.status)
		}
		t.Logf("CONTROLLER HTTP PROOF: %s rejected status=%d", tc.name, tc.status)
	}
	if s.events(t, host) != 1 || s.events(t, other) != 1 {
		t.Fatal("rejected controller identities emitted successful policy event")
	}

	t.Setenv("GAVEL_ENGINE_URL", s.url)
	t.Setenv("GAVEL_MACHINE_KEY", key)
	t.Setenv("GAVEL_POLICY_AUTHORITY", "remote-required")
	marker := func(mode string) string { return filepath.Join(root, "storage", "work", mode) }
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
	refused := func() {
		t.Helper()
		before := childNames()
		err := runGuardedAgent(argv("controller-refused"))
		if err == nil || !strings.Contains(err.Error(), "composed agent policy unavailable") {
			t.Fatalf("expected controller admission refusal: %v", err)
		}
		if _, err := os.Lstat(marker("controller-refused")); !os.IsNotExist(err) {
			t.Fatal("refused controller launch ran payload")
		}
		count(allow, 0)
		count(deny, 0)
		if !reflect.DeepEqual(childNames(), before) {
			t.Fatal("refused controller launch retained unexpected child cgroup")
		}
	}
	t.Setenv("GAVEL_MACHINE_KEY", otherKey)
	refused()
	t.Setenv("GAVEL_MACHINE_KEY", key)
	if s.events(t, host) != 1 || s.events(t, other) != 1 {
		t.Fatal("cross-host launch emitted successful policy event")
	}
	t.Log("KERNEL PROOF: wrong principal refused before payload marker or connections")

	// Derive approval independently from a real strict HTTP response, not
	// a fabricated policy. Then run initial and post-pin policy acquisition.
	response, err := client.fetch(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	local, err := loadGuardedComposedLocal()
	if err != nil { t.Fatal(err) }
	budget, err := guardedResourceBudgetFromEnv(true)
	if err != nil { t.Fatal(err) }
	aggregate, err := aggregateParentFromEnv(true)
	if err != nil { t.Fatal(err) }
	fs, err := guardedFilesystemArguments()
	if err != nil { t.Fatal(err) }
	filter, err := guardedSeccompFile(true)
	if err != nil { t.Fatal(err) }
	_, approval, err := buildGuardedComposedPolicy(local, 421361, 421361, fs, filter, budget, aggregate, baseline, host, response)
	filter.Close()
	if err != nil { t.Fatal(err) }
	before := s.events(t, host)
	t.Setenv(guardedExpectedDigestEnv, approval)
	var name string
	observed := make(chan error, 1)
	checkpoint := func(pin string) error {
		if !strings.HasSuffix(pin, "_udp6") {
			return nil
		}
		name = strings.TrimSuffix(filepath.Base(pin), "_udp6")
		candidate := name
		go func() {
			err := func() error {
				deadline := time.Now().Add(6 * time.Second)
				for time.Now().Before(deadline) {
					if raw, err := os.ReadFile(marker("controller-remote")); err == nil && string(raw) == "ran" {
						id, count, err := inspectGuardedRecoveryTarget(parent, candidate)
						if err != nil || count != len(guardedNetworkPinSuffixes) {
							return fmt.Errorf("live controller cgroup identity unavailable")
						}
						record, err := readGuardedLaunchRecord(id)
						if err != nil || record == nil || record.Schema != guardedComposedPolicySchema || record.Digest != approval {
							return fmt.Errorf("live controller v7 record mismatch")
						}
						return nil
					}
					time.Sleep(20 * time.Millisecond)
				}
				return fmt.Errorf("live controller payload marker absent")
			}()
			releaseErr := os.WriteFile(marker("controller-release"), []byte("release"), 0644)
			if err == nil { err = releaseErr }
			observed <- err
		}()
		return nil
	}
	launchErr := runGuardedAgentWithPinCheckpoint(argv("controller-remote"), "", checkpoint)
	if name != "" {
		if err := <-observed; err != nil { t.Fatal(err) }
	}
	if launchErr != nil || !guardedCgroupName.MatchString(name) {
		t.Fatalf("actual controller launch failed: %v", launchErr)
	}
	if s.events(t, host)-before != 2 {
		t.Fatal("expected exactly initial and pre-spawn successful policy acquisitions")
	}
	count(allow, 1)
	count(deny, 0)
	t.Logf("KERNEL PROOF: actual controller host=%s initial+pre-spawn acquisitions=2; retained=1 denied=0; live provenance schema=%s digest=%s", host, guardedComposedPolicySchema, approval)
	pinBase, err := guardedPinPath(name)
	if err != nil { t.Fatal(err) }
	artifacts := []string{filepath.Join(parent, name), guardedLaunchRecordPath(name), recoveryReceiptPath(name)}
	for _, suffix := range guardedNetworkPinSuffixes {
		artifacts = append(artifacts, pinBase+suffix)
	}
	for _, path := range artifacts {
		if _, err := os.Lstat(path); !os.IsNotExist(err) { t.Fatalf("controller launch cleanup incomplete: %s", path) }
	}
	t.Log("KERNEL PROOF: actual controller guarded cgroup, pins, launch record and recovery receipt removed")
	s.stop(t)
	refused()
	t.Log("KERNEL PROOF: stopped controller refuses launch before payload or sockets")

	bad := startStrictController(t, registry, "127.0.0.2,synthetic-invalid")
	t.Setenv("GAVEL_ENGINE_URL", bad.url)
	badClient, err := newComposedPolicyClient("remote-required", bad.url, key, host)
	if err != nil { t.Fatal(err) }
	if status := controllerPolicyStatus(t, badClient, q, host, key); status != 503 {
		t.Fatalf("actual malformed controller policy returned %d", status)
	}
	refused()
	if bad.events(t, host) != 0 || bad.events(t, other) != 0 {
		t.Fatal("malformed actual controller policy emitted a success event")
	}
	t.Log("KERNEL PROOF: actual mixed valid/invalid controller policy rejected HTTP503 and launch refused with no success event, marker or sockets")
	bad.stop(t)
}

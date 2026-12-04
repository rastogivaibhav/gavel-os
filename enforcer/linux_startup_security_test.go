//go:build linux

package main

import (
	"errors"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readyLinuxPreflight() LinuxPreflightResult {
	return LinuxPreflightResult{
		RuntimeOS: "linux", RuntimeArch: "amd64",
		RuntimeMode: "enforce", ReasonCode: "ENFORCEMENT_READY",
		CgroupPath: "/sys/fs/cgroup/gavel-test",
		EnforcementCapable: true,
	}
}

func TestEnforcementRequiredRefusesUnreadyPreflight(t *testing.T) {
	for _, reason := range []string{
		"INSUFFICIENT_PRIVILEGES", "CGROUP_V2_REQUIRED",
		"CONTROL_PLANE_POLICY_UNAVAILABLE", "NO_RUNTIME_POLICY",
		"EBPF_PROGRAM_UNAVAILABLE", "INVALID_RUNTIME_POLICY",
	} {
		called := false
		preflight := readyLinuxPreflight()
		preflight.RuntimeMode = "audit_only"
		preflight.ReasonCode = reason
		status, cleanup, err := prepareLinuxEnforcement(preflight,
			func(LinuxPreflightResult) (LinuxEnforcerConfig, string, error) {
				called = true
				return LinuxEnforcerConfig{}, "", nil
			},
			func(string, LinuxEnforcerConfig) (func(), error) {
				called = true
				return func() {}, nil
			})
		if err == nil || !strings.Contains(err.Error(), reason) {
			t.Errorf("%s: expected reason-preserving refusal, got %v", reason, err)
		}
		if status.EnforcementAttached || cleanup != nil || called {
			t.Errorf("%s: must never load policy, attach or claim protection after failed preflight", reason)
		}
	}
}

func TestEnforcementRequiredRefusesControlPlaneOutage(t *testing.T) {
	preflight := readyLinuxPreflight()
	didAttach := false
	status, cleanup, err := prepareLinuxEnforcement(preflight,
		func(LinuxPreflightResult) (LinuxEnforcerConfig, string, error) {
			return LinuxEnforcerConfig{}, "degraded", errors.New("policy server unavailable")
		},
		func(string, LinuxEnforcerConfig) (func(), error) {
			didAttach = true
			return func() {}, nil
		})
	if err == nil || cleanup != nil || didAttach || status.EnforcementAttached {
		t.Fatalf("policy outage may never produce a started enforcer: %+v, %v", status, err)
	}
	if status.RuntimeMode == "enforce" || status.ReasonCode != "CONTROL_PLANE_POLICY_UNAVAILABLE" {
		t.Fatalf("must report policy failure, not enforcement: %+v", status)
	}
}

func TestEnforcementRequiredRefusesPolicyRace(t *testing.T) {
	status, cleanup, err := prepareLinuxEnforcement(readyLinuxPreflight(),
		func(LinuxPreflightResult) (LinuxEnforcerConfig, string, error) {
			// Preflight said ready, but the second policy retrieval is empty.
			return LinuxEnforcerConfig{}, "online", nil
		},
		func(string, LinuxEnforcerConfig) (func(), error) {
			t.Fatal("empty or revoked policy must not attach")
			return func() {}, nil
		})
	if err == nil || cleanup != nil || status.EnforcementAttached || status.ReasonCode != "NO_RUNTIME_POLICY" {
		t.Fatalf("empty policy must block startup: %+v, %v", status, err)
	}
}

func TestEnforcementRequiredRefusesKernelAttachFailure(t *testing.T) {
	denied := LinuxEnforcerConfig{MonitoredPIDs: []uint32{200}, BlockedIPv4: []uint32{1}}
	status, cleanup, err := prepareLinuxEnforcement(readyLinuxPreflight(),
		func(LinuxPreflightResult) (LinuxEnforcerConfig, string, error) {
			return denied, "online", nil
		},
		func(string, LinuxEnforcerConfig) (func(), error) {
			return nil, errors.New("BPF verifier denied program")
		})
	if err == nil || cleanup != nil || status.EnforcementAttached || status.ReasonCode != "EBPF_ATTACH_FAILED" {
		t.Fatalf("attachment error must block startup: %+v, %v", status, err)
	}
}

func TestEnforcementActiveOnlyAfterAttachedHook(t *testing.T) {
	denied := LinuxEnforcerConfig{MonitoredPIDs: []uint32{200}, BlockedIPv4: []uint32{1}}
	cleanupCalled := false
	status, cleanup, err := prepareLinuxEnforcement(readyLinuxPreflight(),
		func(LinuxPreflightResult) (LinuxEnforcerConfig, string, error) {
			return denied, "online", nil
		},
		func(path string, cfg LinuxEnforcerConfig) (func(), error) {
			if path != "/sys/fs/cgroup/gavel-test" || len(cfg.MonitoredPIDs) != 1 {
				t.Fatalf("unexpected attachment args: %q %#v", path, cfg)
			}
			return func() { cleanupCalled = true }, nil
		})
	if err != nil || status.RuntimeMode != "enforce" || !status.EnforcementAttached || cleanup == nil {
		t.Fatalf("expected attached-only active status; got %+v %v", status, err)
	}
	if status.MonitoredPIDCount != 1 || status.BlockedIPv4Count != 1 {
		t.Fatalf("policy counts must be from attached policy: %+v", status)
	}
	cleanup()
	if !cleanupCalled {
		t.Fatal("cleanup must be owned by the active runtime")
	}
}

func TestEnforcementRefusesDegradedControlPlaneEvenWithPolicy(t *testing.T) {
	preflight := readyLinuxPreflight()
	preflight.PolicySource = "control_plane"
	valid := LinuxEnforcerConfig{MonitoredPIDs: []uint32{123}, BlockedIPv4: []uint32{1}}
	attached := false
	status, cleanup, err := prepareLinuxEnforcement(preflight,
		func(LinuxPreflightResult) (LinuxEnforcerConfig, string, error) {
			return valid, "degraded", nil
		},
		func(string, LinuxEnforcerConfig) (func(), error) {
			attached = true
			return func() {}, nil
		})
	if err == nil || attached || cleanup != nil || status.EnforcementAttached {
		t.Fatalf("degraded policy source must not start enforcement: %+v, %v", status, err)
	}
	if status.ReasonCode != "CONTROL_PLANE_POLICY_UNAVAILABLE" {
		t.Fatalf("expected failure reason: %+v", status)
	}
}

func TestEnforcementRejectsMissingLinkHandle(t *testing.T) {
	valid := LinuxEnforcerConfig{MonitoredPIDs: []uint32{123}, BlockedIPv4: []uint32{1}}
	status, cleanup, err := prepareLinuxEnforcement(readyLinuxPreflight(),
		func(LinuxPreflightResult) (LinuxEnforcerConfig, string, error) {
			return valid, "online", nil
		},
		func(string, LinuxEnforcerConfig) (func(), error) {
			return nil, nil
		})
	if err == nil || cleanup != nil || status.EnforcementAttached || status.RuntimeMode == "enforce" {
		t.Fatalf("nil link handle must not count as installed enforcement: %+v, %v", status, err)
	}
}

func TestLocalInvalidPolicyReasonIsNotMaskedAsRemoteOutage(t *testing.T) {
	preflight := readyLinuxPreflight()
	preflight.PolicySource = "local_env"
	status, cleanup, err := prepareLinuxEnforcement(preflight,
		func(LinuxPreflightResult) (LinuxEnforcerConfig, string, error) {
			return LinuxEnforcerConfig{}, "offline", errors.New("invalid PID")
		},
		func(string, LinuxEnforcerConfig) (func(), error) {
			t.Fatal("attach should not be attempted after bad policy")
			return nil, nil
		})
	if err == nil || cleanup != nil || status.ReasonCode != "INVALID_RUNTIME_POLICY" {
		t.Fatalf("expected invalid local policy rejection: %+v, %v", status, err)
	}
}

func TestAuditOnlyRequiresExplicitOperatorFlagPath(t *testing.T) {
	status := linuxStartupFailure(readyLinuxPreflight(), "OPERATOR_AUDIT_ONLY")
	if status.EnforcementAttached || status.RuntimeMode != "audit_only" || status.ReasonCode != "OPERATOR_AUDIT_ONLY" {
		t.Fatalf("explicit audit-only must never be reported as protection: %+v", status)
	}
	if status.ReasonDescription == "" || status.RecommendedAction == "" {
		t.Fatal("intentional audit-only requires visible warning and action")
	}
}

func TestExplicitCgroupPathNeverFallsBackToRoot(t *testing.T) {
	t.Setenv("GAVEL_CGROUP_PATH", t.TempDir())
	path, ok := resolveLinuxCgroupPath()
	if ok || path != "" {
		t.Fatalf("invalid explicit cgroup scope must fail closed, got %q %t", path, ok)
	}
}

func TestExplicitCgroupPathIsPreservedWhenValid(t *testing.T) {
	fake := t.TempDir()
	if err := os.WriteFile(filepath.Join(fake, "cgroup.controllers"), []byte("cpu io"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GAVEL_CGROUP_PATH", fake)
	path, ok := resolveLinuxCgroupPath()
	if !ok || path != fake {
		t.Fatalf("explicit cgroup selection was lost: %q %t", path, ok)
	}
}

func TestExplicitEmptyCgroupDoesNotDefaultToRoot(t *testing.T) {
	t.Setenv("GAVEL_CGROUP_PATH", "")
	path, ok := resolveLinuxCgroupPath()
	if ok || path != "" {
		t.Fatalf("explicit empty cgroup scope must fail, got %q %t", path, ok)
	}
}

func TestMandatoryRemoteAuthority(t *testing.T) {
	t.Setenv("GAVEL_POLICY_AUTHORITY", "remote-required")
	t.Setenv("GAVEL_BLOCKED_IPS", "192.0.2.1")
	t.Setenv("GAVEL_MONITORED_PIDS", "123")
	p := readyLinuxPreflight()
	p.PolicySource = linuxPolicySource("")
	if p.PolicySource != "control_plane" { t.Fatal("remote authority lost") }
	t.Setenv("GAVEL_MACHINE_KEY", "")
	if _, _, err := resolveLinuxRuntimePolicy(p); err == nil { t.Fatal("missing key allowed local fallback") }
	t.Setenv("GAVEL_MACHINE_KEY", "test-key")
	for _, tc := range []struct{name, auth, status, reason, host, version, ip string; ok bool}{
		{"valid","authenticated","online","POLICY_SYNC_READY",linuxHostID(),"v1","192.0.2.2",true},
		{"denied","invalid_machine_key","online","POLICY_SYNC_READY",linuxHostID(),"v1","192.0.2.2",false},
		{"offline","authenticated","offline","POLICY_SYNC_READY",linuxHostID(),"v1","192.0.2.2",false},
		{"revoked","authenticated","online","NO_RUNTIME_POLICY",linuxHostID(),"v1","192.0.2.2",false},
		{"wrong-host","authenticated","online","POLICY_SYNC_READY","wrong-host","v1","192.0.2.2",false},
		{"missing-version","authenticated","online","POLICY_SYNC_READY",linuxHostID(),"","192.0.2.2",false},
		{"invalid-ip","authenticated","online","POLICY_SYNC_READY",linuxHostID(),"v1","invalid",false},
	} {
		t.Run(tc.name,func(t *testing.T){
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
				_ = json.NewEncoder(w).Encode(RuntimePolicyResponse{HostID:tc.host,AuthStatus:tc.auth,ControlPlaneStatus:tc.status,ReasonCode:tc.reason,PolicyVersion:tc.version,BlockedIPv4:[]string{tc.ip},MonitoredPIDs:[]uint32{456}})
			}))
			defer s.Close()
			t.Setenv("GAVEL_ENGINE_URL",s.URL)
			cfg,_,err := resolveLinuxRuntimePolicy(p)
			if (err == nil) != tc.ok { t.Fatalf("unexpected authorization result: %v",err) }
			if tc.ok && (len(cfg.MonitoredPIDs)!=1 || cfg.MonitoredPIDs[0]!=456) { t.Fatal("local policy substituted") }
		})
	}
	t.Setenv("GAVEL_ENGINE_URL","http://127.0.0.1:1")
	if _,_,err := resolveLinuxRuntimePolicy(p); err == nil { t.Fatal("outage allowed fallback") }
	t.Setenv("GAVEL_POLICY_AUTHORITY","typo")
	if _,_,err := resolveLinuxRuntimePolicy(p); err == nil { t.Fatal("unknown authority accepted") }
}

func TestRemotePreflightCannotFallBackWhenCredentialsDisappear(t *testing.T) {
	t.Setenv("GAVEL_POLICY_AUTHORITY", "")
	t.Setenv("GAVEL_MACHINE_KEY", "")
	t.Setenv("GAVEL_MONITORED_PIDS", "123")
	t.Setenv("GAVEL_BLOCKED_IPS", "192.0.2.1")
	p := readyLinuxPreflight()
	p.PolicySource = "control_plane"
	if _, _, err := resolveLinuxRuntimePolicy(p); err == nil {
		t.Fatal("remote-selected preflight fell back to local policy")
	}
	p.PolicySource = "local_env"
	cfg, status, err := resolveLinuxRuntimePolicy(p)
	if err != nil || status != "offline" || !linuxPolicyConfigured(cfg) {
		t.Fatalf("explicit local deployment regressed: status=%s err=%v", status, err)
	}
	t.Setenv("GAVEL_POLICY_AUTHORITY", "remote-required")
	t.Setenv("GAVEL_MACHINE_KEY", "   ")
	if _, _, err := resolveLinuxRuntimePolicy(p); err == nil {
		t.Fatal("whitespace credential allowed local fallback")
	}
}

func TestLinuxProtectionStateRequiresActualAttachment(t *testing.T) {
	for _, tc := range []struct {
		mode, reason string
		attached bool
		want string
	}{
		{"enforce", "ENFORCEMENT_READY", false, "preflight_ready_not_attached"},
		{"enforce", "ENFORCEMENT_READY", true, "attached"},
		{"audit_only", "OPERATOR_AUDIT_ONLY", false, "explicit_unprotected_audit"},
		{"audit_only", "EBPF_ATTACH_FAILED", false, "blocked_not_attached"},
		{"audit_only", "INSUFFICIENT_PRIVILEGES", false, "blocked_not_attached"},
		{"audit_only", "CONTROL_PLANE_POLICY_UNAVAILABLE", false, "blocked_not_attached"},
		{"audit_only", "EBPF_ATTACH_FAILED", true, "blocked_not_attached"},
		{"unknown", "", true, "blocked_not_attached"},
	} {
		p := LinuxPreflightResult{RuntimeMode:tc.mode, ReasonCode:tc.reason, EnforcementAttached:tc.attached}
		if got := linuxProtectionState(p); got != tc.want {
			t.Errorf("mode=%s reason=%s attached=%v: got %q want %q",tc.mode,tc.reason,tc.attached,got,tc.want)
		}
	}
}

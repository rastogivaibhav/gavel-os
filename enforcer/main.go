//go:build linux

package main

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go bpf gavel.bpf.c -- -I../headers

import (
	"context"
	"bytes"
	"encoding/json"
	"fmt"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf/rlimit"
)

const linuxHeartbeatInterval = 30 * time.Second

type LinuxPreflightResult struct {
	RuntimeOS          string `json:"runtime_os"`
	RuntimeArch        string `json:"runtime_arch"`
	RuntimeMode        string `json:"runtime_mode"`
	ProtectionState    string `json:"protection_state"`
	EnforcementCapable bool   `json:"enforcement_capable"`
	EnforcementAttached bool  `json:"enforcement_attached"`
	ReasonCode         string `json:"reason_code"`
	ReasonDescription  string `json:"reason_description"`
	RecommendedAction  string `json:"recommended_action"`
	PolicySource       string `json:"policy_source"`
	KernelVersion      string `json:"kernel_version"`
	CgroupPath         string `json:"cgroup_path,omitempty"`
	CgroupV2           bool   `json:"cgroup_v2"`
	HasCapBPF          bool   `json:"has_cap_bpf"`
	HasCapSysAdmin     bool   `json:"has_cap_sys_admin"`
	MemlockReady       bool   `json:"memlock_ready"`
	EBPFProgramStatus  string `json:"ebpf_program_status"`
	AuthStatus         string `json:"auth_status"`
	ControlPlaneStatus string `json:"control_plane_status,omitempty"`
	MonitoredPIDCount  int    `json:"monitored_pid_count"`
	BlockedIPv4Count   int    `json:"blocked_ipv4_count"`
	BlockedIPv6Count   int    `json:"blocked_ipv6_count"`
	ProxyRedirect      bool   `json:"proxy_redirect"`
}

type LinuxHeartbeatRequest struct {
	HostID             string `json:"host_id"`
	RuntimeOS          string `json:"runtime_os"`
	RuntimeArch        string `json:"runtime_arch"`
	RuntimeMode        string `json:"runtime_mode"`
	EnforcementCapable bool   `json:"enforcement_capable"`
	EnforcementAttached bool `json:"enforcement_attached"`
	ProtectionState string `json:"protection_state"`
	ProtectionReason string `json:"protection_reason"`
	AuthStatus         string `json:"auth_status,omitempty"`
	ControlPlaneStatus string `json:"control_plane_status,omitempty"`
	Component          string `json:"component"`
}

type LinuxRuntimeEvent struct {
	EventType   string                 `json:"event_type"`
	EventTime   string                 `json:"event_time"`
	HostID      string                 `json:"host_id"`
	RuntimeOS   string                 `json:"runtime_os"`
	RuntimeArch string                 `json:"runtime_arch"`
	AgentID     string                 `json:"agent_id,omitempty"`
	Target      string                 `json:"target"`
	Verdict     string                 `json:"verdict"`
	ReasonCode  string                 `json:"reason_code"`
	Metadata    map[string]interface{} `json:"metadata"`
}

func main() {
	if len(os.Args)>=2&&(os.Args[1]=="host-setns-install"||os.Args[1]=="host-setns-verify"||os.Args[1]=="host-setns-remove"){
		if len(os.Args)!=3{log.Fatal("usage: gavel-enforcer host-setns-install|host-setns-verify|host-setns-remove CGROUP")}
		var e hostSetnsEvidence
		var err error
		switch os.Args[1]{
		case "host-setns-install":e,err=installHostSetnsPolicy(os.Args[2])
		case "host-setns-verify":e,err=verifyHostSetnsPolicy(os.Args[2])
		case "host-setns-remove":err=removeHostSetnsPolicy(os.Args[2])
		}
		if err!=nil{log.Fatalf("SETNS POLICY NOT CONFIRMED: %v",err)}
		log.Printf("SETNS POLICY %s scope=%s evidence=%+v",os.Args[1],os.Args[2],e)
		return
	}
	if len(os.Args) >= 2 && (os.Args[1] == "host-userns-install" || os.Args[1] == "host-userns-verify" || os.Args[1] == "host-userns-remove") {
		if len(os.Args)!=3{log.Fatal("usage: gavel-enforcer host-userns-install|host-userns-verify|host-userns-remove CGROUP")}
		var evidence hostLSMEvidence
		var err error
		switch os.Args[1]{
		case "host-userns-install": evidence,err=installHostUserNSPolicy(os.Args[2])
		case "host-userns-verify": evidence,err=verifyHostUserNSPolicy(os.Args[2])
		case "host-userns-remove": err=removeHostUserNSPolicy(os.Args[2])
		}
		if err!=nil{log.Fatalf("USER NAMESPACE POLICY NOT CONFIRMED: %v",err)}
		log.Printf("USER NAMESPACE POLICY %s scope=%s program=%d link=%d",os.Args[1],os.Args[2],evidence.Program,evidence.Link)
		return
	}
	if len(os.Args) >= 2 && (os.Args[1] == "host-perf-install" || os.Args[1] == "host-perf-verify" || os.Args[1] == "host-perf-remove") {
		if len(os.Args) != 3 { log.Fatal("usage: gavel-enforcer host-perf-install|host-perf-verify|host-perf-remove CGROUP") }
		var evidence hostLSMEvidence
		var err error
		switch os.Args[1] {
		case "host-perf-install": evidence,err=installHostPerfPolicy(os.Args[2])
		case "host-perf-verify": evidence,err=verifyHostPerfPolicy(os.Args[2])
		case "host-perf-remove": err=removeHostPerfPolicy(os.Args[2])
		}
		if err!=nil{log.Fatalf("PERF POLICY NOT CONFIRMED: %v",err)}
		log.Printf("PERF POLICY %s scope=%s program=%d link=%d",os.Args[1],os.Args[2],evidence.Program,evidence.Link)
		return
	}
	if len(os.Args) >= 2 && (os.Args[1] == "host-bpf-subtree-install" || os.Args[1] == "host-bpf-subtree-verify" || os.Args[1] == "host-bpf-subtree-remove") {
		if len(os.Args) != 3 { log.Fatal("usage: gavel-enforcer host-bpf-subtree-install|host-bpf-subtree-verify|host-bpf-subtree-remove CGROUP") }
		var evidence hostLSMEvidence
		var err error
		switch os.Args[1] {
		case "host-bpf-subtree-install": evidence, err = installHostBPFSubtreePolicy(os.Args[2])
		case "host-bpf-subtree-verify": evidence, err = verifyHostBPFSubtreePolicy(os.Args[2])
		case "host-bpf-subtree-remove": err = removeHostBPFSubtreePolicy(os.Args[2])
		}
		if err != nil { log.Fatalf("BPF SUBTREE POLICY NOT CONFIRMED: %v", err) }
		log.Printf("BPF SUBTREE POLICY %s scope=%s program=%d link=%d", os.Args[1], os.Args[2], evidence.Program, evidence.Link)
		return
	}
	if len(os.Args) >= 2 && (os.Args[1] == "host-bpf-map-install" || os.Args[1] == "host-bpf-map-verify" || os.Args[1] == "host-bpf-map-remove") {
		if len(os.Args) != 3 { log.Fatal("usage: gavel-enforcer host-bpf-map-install|host-bpf-map-verify|host-bpf-map-remove CGROUP") }
		var evidence hostLSMEvidence
		var err error
		switch os.Args[1] {
		case "host-bpf-map-install": evidence, err = installHostBPFMapPolicy(os.Args[2])
		case "host-bpf-map-verify": evidence, err = verifyHostBPFMapPolicy(os.Args[2])
		case "host-bpf-map-remove": err = removeHostBPFMapPolicy(os.Args[2])
		}
		if err != nil { log.Fatalf("BPF MAP POLICY NOT CONFIRMED: %v", err) }
		log.Printf("BPF MAP POLICY %s exact_leaf=%s program=%d link=%d", os.Args[1], os.Args[2], evidence.Program, evidence.Link)
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "host-lsm-preflight" {
		if len(os.Args) != 2 { log.Fatal("usage: gavel-enforcer host-lsm-preflight") }
		evidence, err := probeHostLSMCapability()
		if err != nil { log.Fatalf("BPF LSM CAPABILITY BLOCKED: %v", err) }
		log.Printf("BPF LSM CAPABILITY VERIFIED: hook=%s target_btf_id=%d program_id=%d link_id=%d cleanup=verified; no operative LSM policy installed", hostLSMHook, evidence.Target, evidence.Program, evidence.Link)
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "host-admit" {
		r, err := parseHostAdmission(os.Args[2:]); if err != nil { log.Fatal(err) }
		if err := runHostAdmission(r); err != nil { log.Fatalf("HOST ADMISSION FAILED: %v", err) }
		return
	}
	if len(os.Args) >= 2 && (os.Args[1] == "host-sysctl-install" || os.Args[1] == "host-sysctl-verify") {
		if len(os.Args) != 4 { log.Fatal("usage: gavel-enforcer host-sysctl-install|host-sysctl-verify CGROUP SYSCTL_NAME") }
		if err := rlimit.RemoveMemlock(); err != nil { log.Fatal(err) }
		var err error
		if os.Args[1] == "host-sysctl-install" { err = installHostSysctlRule(os.Args[2], os.Args[3]) } else { err = verifyHostSysctlRule(os.Args[2], os.Args[3]) }
		if err != nil { log.Fatalf("SYSCTL POLICY NOT CONFIRMED: %v", err) }
		log.Printf("SYSCTL POLICY CONFIRMED: %s", hostSysctlPolicyID(os.Args[3])); return
	}
	if len(os.Args) >= 2 && (os.Args[1] == "host-device-install" || os.Args[1] == "host-device-events") {
		if len(os.Args) != 6 { log.Fatal("usage: gavel-enforcer host-device-install|host-device-events CGROUP char|block MAJOR MINOR") }
		r, err := parseHostDeviceRule(os.Args[3:]); if err != nil { log.Fatal(err) }
		if err := rlimit.RemoveMemlock(); err != nil { log.Fatal(err) }
		if os.Args[1] == "host-device-install" {
			if err := installHostDeviceRule(os.Args[2], r); err != nil { log.Fatalf("DEVICE POLICY NOT CONFIRMED: %v", err) }
			log.Printf("DEVICE POLICY PINNED: %s", r.policyID()); return
		}
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM); defer cancel()
		if err := observeHostDeviceRule(ctx, os.Args[2], r, os.Stdout); err != nil { log.Fatalf("DEVICE OBSERVATION FAILED: %v", err) }
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "host-response" {
		r, err := parseHostResponse(os.Args[2:]); if err != nil { log.Fatal(err) }
		parent, ok := resolveLinuxCgroupPath(); if !ok { log.Fatal("response cgroup parent unavailable") }
		if err := executeHostResponse(parent, r); err != nil { log.Fatalf("HOST RESPONSE NOT CONFIRMED: %v", err) }
		log.Printf("HOST RESPONSE CONFIRMED: %s %s cgroup_id=%d", r.Action, r.Name, r.CgroupID)
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "host-denials" {
		if len(os.Args) != 2 { log.Fatal("usage: gavel-enforcer host-denials") }
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		if err := rlimit.RemoveMemlock(); err != nil { log.Fatal(err) }
		if err := hostDenialsCommand(ctx, os.Stdout); err != nil { log.Fatalf("HOST DENIAL OBSERVATION FAILED: %v", err) }
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "host-observe" {
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		if err := hostObserveCommand(ctx, os.Args[2:], os.Stdout); err != nil { log.Fatalf("HOST OBSERVATION FAILED: %v", err) }
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "run" {
		if err := runGuardedAgent(os.Args[2:]); err != nil {
			log.Fatalf("SECURITY BLOCKER: guarded agent run failed: %v", err)
		}
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "restart" {
		if len(os.Args) < 5 {
			log.Fatal("usage: gavel-enforcer restart <previous-cgroup> <approved-digest> <absolute-executable> [args...]")
		}
		if err := restartGuardedAgent(os.Args[2], os.Args[3], os.Args[4:]); err != nil {
			log.Fatalf("SECURITY BLOCKER: guarded restart refused or failed: %v",err)
		}
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "recover" {
		if len(os.Args) != 3 {
			log.Fatal("usage: gavel-enforcer recover <gavel-agent-NAME>; requires trusted privileged operator")
		}
		if err := recoverGuardedAgent(os.Args[2]); err != nil {
			log.Fatalf("SECURITY BLOCKER: protected workload recovery failed: %v", err)
		}
		log.Printf("guarded workload %s recovered: terminated, unpinned and removed", os.Args[2])
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "boot-init" {
		if len(os.Args) != 2 { log.Fatal("usage: gavel-enforcer boot-init") }
		if err := initializeGuardedBoot(); err != nil { log.Fatalf("SECURITY BLOCKER: guarded boot initialization failed: %v",err) }
		log.Print("guarded boot initialization complete")
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "recover-orphans" {
		if len(os.Args) != 2 {
			log.Fatal("usage: gavel-enforcer recover-orphans; requires trusted privileged operator")
		}
		result, err := sweepGuardedOrphans()
		log.Printf("orphan recovery sweep recovered=%v busy=%v gone=%v", result.Recovered, result.Busy, result.Gone)
		if err != nil {
			log.Fatalf("SECURITY BLOCKER: orphan recovery incomplete: %v", err)
		}
		return
	}
	if _,set:=os.LookupEnv(hostCompositeScopeEnv);set{log.Fatal("SECURITY BLOCKER: mandatory host protection is not daemon admission")}
	if _,set:=os.LookupEnv(hostSetnsScopeEnv);set{log.Fatal("SECURITY BLOCKER: setns contract is not daemon admission")}
	if _, set := os.LookupEnv(hostUserNSScopeEnv); set {
		log.Fatal("SECURITY BLOCKER: user namespace policy contract is not daemon admission")
	}
	if _, set := os.LookupEnv(hostPerfScopeEnv); set {
		log.Fatal("SECURITY BLOCKER: perf policy contract is not daemon admission")
	}
	if _, set := os.LookupEnv(hostBPFSubtreeScopeEnv); set {
		log.Fatal("SECURITY BLOCKER: BPF subtree contract is not daemon admission")
	}
	if _, set := os.LookupEnv(hostBPFMapScopeEnv); set {
		log.Fatal("SECURITY BLOCKER: exact-leaf BPF map policy is not daemon admission")
	}
	if _, set := os.LookupEnv(hostLSMCapabilityEnv); set {
		log.Fatal("SECURITY BLOCKER: BPF LSM capability contract requires guarded run/restart or host-admit; daemon is not workload admission")
	}
	if _, set := os.LookupEnv(guardedHostProfileEnv); set {
		log.Fatal("SECURITY BLOCKER: host protection profile requires guarded run or restart; daemon monitoring is not strict containment")
	}
	preflightOnly := flag.Bool("preflight", false, "print runtime preflight and exit")
	auditOnly := flag.Bool("audit-only", false, "explicitly start in UNPROTECTED audit-only mode; never use for protected agents")
	flag.Parse()

	preflight := runLinuxPreflight()
	if *auditOnly {
		preflight = linuxStartupFailure(preflight, "OPERATOR_AUDIT_ONLY")
	}
	log.Printf(
		"Gavel Shield (linux) preflight on %s/%s mode=%s protection_state=%s reason=%s detail=%s",
		preflight.RuntimeOS, preflight.RuntimeArch, preflight.RuntimeMode, linuxProtectionState(preflight),
		preflight.ReasonCode, preflight.ReasonDescription,
	)

	if *preflightOnly {
		printPreflight(preflight)
		return
	}

	if *auditOnly {
		log.Printf("SECURITY WARNING: deliberately running without kernel enforcement; this mode cannot protect an agent")
		startLinuxRuntime(preflight, nil)
		return
	}

	// Default is enforcement-required: any prerequisite, policy or attachment
	// failure aborts startup. An enforcer process exiting is NOT a quarantine
	// for a separately running agent; the agent launcher must gate startup.
	active, cleanup, err := prepareLinuxEnforcement(preflight, resolveLinuxRuntimePolicy, attachEnforcer)
	if err != nil {
		log.Fatalf("SECURITY BLOCKER: GavelOS kernel enforcement not active (%s): %v. Refuse to start protected agents; stopping enforcer with nonzero status.", active.ReasonCode, err)
	}
	log.Printf("Gavel Shield kernel enforcement attached at %s protection_state=%s", active.CgroupPath, linuxProtectionState(active))
	startLinuxRuntime(active, cleanup)
}

// prepareLinuxEnforcement does not start the runtime or an agent. Successful
// return is possible only when an applicable policy has been revalidated and
// the caller-supplied kernel attach function has returned successfully.
func prepareLinuxEnforcement(
	preflight LinuxPreflightResult,
	getPolicy func(LinuxPreflightResult) (LinuxEnforcerConfig, string, error),
	attach func(string, LinuxEnforcerConfig) (func(), error),
) (LinuxPreflightResult, func(), error) {
	if preflight.RuntimeMode != "enforce" {
		return preflight, nil, fmt.Errorf("preflight rejected enforcement: %s", preflight.ReasonCode)
	}
	config, controlPlaneStatus, err := getPolicy(preflight)
	if controlPlaneStatus != "" {
		preflight.ControlPlaneStatus = controlPlaneStatus
	}
	if err != nil {
		reason := "CONTROL_PLANE_POLICY_UNAVAILABLE"
		if preflight.PolicySource == "local_env" {
			reason = "INVALID_RUNTIME_POLICY"
		}
		preflight = linuxStartupFailure(preflight, reason)
		return preflight, nil, fmt.Errorf("runtime policy unavailable: %w", err)
	}
	if preflight.PolicySource == "control_plane" && controlPlaneStatus != "online" {
		preflight = linuxStartupFailure(preflight, "CONTROL_PLANE_POLICY_UNAVAILABLE")
		return preflight, nil, fmt.Errorf("control plane reported non-online policy status: %s", controlPlaneStatus)
	}
	if !linuxPolicyConfigured(config) {
		preflight = linuxStartupFailure(preflight, "NO_RUNTIME_POLICY")
		return preflight, nil, fmt.Errorf("runtime policy changed or empty after preflight")
	}
	cleanup, err := attach(preflight.CgroupPath, config)
	if err != nil {
		preflight = linuxStartupFailure(preflight, "EBPF_ATTACH_FAILED")
		return preflight, nil, fmt.Errorf("kernel program attachment failed: %w", err)
	}
	if cleanup == nil {
		preflight = linuxStartupFailure(preflight, "EBPF_ATTACH_FAILED")
		return preflight, nil, fmt.Errorf("kernel attach returned no live link handle")
	}
	preflight.EnforcementAttached = true
	preflight.MonitoredPIDCount = len(config.MonitoredPIDs)
	preflight.BlockedIPv4Count = len(config.BlockedIPv4)
	preflight.BlockedIPv6Count = len(config.BlockedIPv6)
	preflight.ProxyRedirect = config.Proxy.Enabled == 1
	return preflight, cleanup, nil
}

// A failed or explicitly disabled startup must never report an active hook.
// The command exits nonzero on failure; it does not attempt to keep a
// non-enforcing daemon alive under a misleading "protected" status.
func linuxStartupFailure(preflight LinuxPreflightResult, reason string) LinuxPreflightResult {
	preflight.RuntimeMode = "audit_only"
	preflight.EnforcementAttached = false
	preflight.ReasonCode = reason
	preflight.ReasonDescription = linuxReasonDescription(reason)
	preflight.RecommendedAction = linuxRecommendedAction(reason)
	return preflight
}

func startLinuxRuntime(preflight LinuxPreflightResult, cleanup func()) {
	done := make(chan struct{})
	go linuxHeartbeatLoop(done, preflight)
	reportLinuxComponentHealth(preflight)

	if cleanup != nil {
		defer cleanup()
	}
	if preflight.RuntimeMode != "enforce" {
		waitForStop(done)
		return
	}
	waitForStop(done)
}

// Capability-only preflight performs no remote policy acquisition.
func runLinuxCapabilityPreflight() LinuxPreflightResult {
	result := LinuxPreflightResult{
		RuntimeOS:         runtime.GOOS,
		RuntimeArch:       runtime.GOARCH,
		KernelVersion:     readKernelVersion(),
		EBPFProgramStatus: ebpfProgramStatus(),
		AuthStatus:        linuxAuthStatus(),
		PolicySource:      linuxPolicySource(os.Getenv("GAVEL_MACHINE_KEY")),
	}
	archSupported := archSupportsEnforcement(runtime.GOARCH)
	cgroupPath, cgroupV2 := resolveLinuxCgroupPath()
	result.CgroupPath = cgroupPath
	result.CgroupV2 = cgroupV2

	capMask := readEffectiveCapabilityMask()
	result.HasCapBPF = hasCapability(capMask, 39)
	result.HasCapSysAdmin = hasCapability(capMask, 21)

	memlockReady := true
	if err := rlimit.RemoveMemlock(); err != nil {
		memlockReady = false
	}
	result.MemlockReady = memlockReady

	hasPrivilege := result.HasCapBPF || result.HasCapSysAdmin
	result.EnforcementCapable = archSupported && cgroupV2 && hasPrivilege && memlockReady
	return result
}

func runLinuxPreflight() LinuxPreflightResult {
	result := runLinuxCapabilityPreflight()
	archSupported := archSupportsEnforcement(result.RuntimeArch)
	cgroupV2 := result.CgroupV2
	hasPrivilege := result.HasCapBPF || result.HasCapSysAdmin
	// Actual BPF load and attach remain mandatory after preflight.
	ebpfReady := linuxEBPFProgramReady(result.EBPFProgramStatus) && result.MemlockReady

	config, controlPlaneStatus, policyErr := resolveLinuxRuntimePolicy(result)
	result.ControlPlaneStatus = controlPlaneStatus
	if policyErr == nil {
		result.MonitoredPIDCount = len(config.MonitoredPIDs)
		result.BlockedIPv4Count = len(config.BlockedIPv4)
		result.BlockedIPv6Count = len(config.BlockedIPv6)
		result.ProxyRedirect = config.Proxy.Enabled == 1
	}

	if policyErr != nil {
		result.RuntimeMode = "audit_only"
		if result.PolicySource == "control_plane" {
			result.ReasonCode = "CONTROL_PLANE_POLICY_UNAVAILABLE"
		} else {
			result.ReasonCode = "INVALID_RUNTIME_POLICY"
		}
		result.ReasonDescription = linuxReasonDescription(result.ReasonCode)
		result.RecommendedAction = linuxRecommendedAction(result.ReasonCode)
		return result
	}

	policyConfigured := linuxPolicyConfigured(config)
	mode, reason := decideLinuxRuntimeMode(archSupported, cgroupV2, hasPrivilege, ebpfReady, policyConfigured)
	result.RuntimeMode = mode
	result.ReasonCode = reason
	result.ReasonDescription = linuxReasonDescription(result.ReasonCode)
	result.RecommendedAction = linuxRecommendedAction(result.ReasonCode)
	return result
}

// linuxEBPFProgramReady reports whether the executable includes a usable BPF
// loader implementation. This is not evidence that a BPF program has loaded
// or attached; callers must verify attachEnforcer succeeds separately.
func linuxEBPFProgramReady(status string) bool {
	return status == "available" || status == "runtime-generated"
}

func resolveLinuxRuntimePolicy(preflight LinuxPreflightResult) (LinuxEnforcerConfig, string, error) {
	authority := os.Getenv("GAVEL_POLICY_AUTHORITY")
	if authority != "" && authority != "remote-required" {
		return LinuxEnforcerConfig{}, "offline", fmt.Errorf("invalid GAVEL_POLICY_AUTHORITY")
	}
	key := strings.TrimSpace(os.Getenv("GAVEL_MACHINE_KEY"))
	if authority == "remote-required" || preflight.PolicySource == "control_plane" || key != "" {
		if key == "" {
			return LinuxEnforcerConfig{}, "offline", fmt.Errorf("remote policy requires machine credentials")
		}
		policy, err := fetchRuntimePolicy(
			linuxHostID(),
			preflight.RuntimeOS,
			preflight.RuntimeArch,
			preflight.RuntimeMode,
			preflight.EnforcementCapable,
			"linux-runtime",
			"linux-runtime",
		)
		if err != nil {
			return LinuxEnforcerConfig{}, "degraded", err
		}
		if authority == "remote-required" && (policy.AuthStatus != "authenticated" || policy.ControlPlaneStatus != "online" || policy.ReasonCode != "POLICY_SYNC_READY" || policy.HostID != linuxHostID() || strings.TrimSpace(policy.PolicyVersion) == "") {
			return LinuxEnforcerConfig{}, policy.ControlPlaneStatus, fmt.Errorf("remote policy authorization rejected")
		}
		config, err := linuxEnforcerConfigFromRuntimePolicy(policy)
		if err != nil {
			return LinuxEnforcerConfig{}, policy.ControlPlaneStatus, err
		}
		return config, policy.ControlPlaneStatus, nil
	}

	config, err := loadLinuxEnforcerConfigFromEnv()
	if err != nil {
		return LinuxEnforcerConfig{}, "offline", err
	}
	return config, "offline", nil
}

func resolveLinuxCgroupPath() (string, bool) {
	// A user-selected enforcement scope must NEVER silently widen to the
	// host root cgroup when a typo, missing mount, or permissions break it.
	if explicit, set := os.LookupEnv("GAVEL_CGROUP_PATH"); set {
		return linuxCgroupV2Path(strings.TrimSpace(explicit))
	}
	for _, candidate := range []string{"/sys/fs/cgroup", "/sys/fs/cgroup/unified"} {
		if path, ok := linuxCgroupV2Path(candidate); ok {
			return path, true
		}
	}
	return "", false
}

func linuxCgroupV2Path(candidate string) (string, bool) {
	if candidate == "" {
		return "", false
	}
	info, err := os.Stat(candidate)
	if err != nil || !info.IsDir() {
		return "", false
	}
	if _, err := os.Stat(candidate + "/cgroup.controllers"); err != nil {
		return "", false
	}
	return candidate, true
}

func readKernelVersion() string {
	data, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(data))
}

func readEffectiveCapabilityMask() uint64 {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "CapEff:") {
			mask, err := parseCapabilityMask(strings.TrimSpace(strings.TrimPrefix(line, "CapEff:")))
			if err == nil {
				return mask
			}
		}
	}
	return 0
}

func linuxAuthStatus() string {
	if os.Getenv("GAVEL_MACHINE_KEY") == "" {
		return "missing_machine_key"
	}
	return "authenticated"
}

// RuntimeMode remains the compatibility mode; protection_state distinguishes
// a candidate from an actual successful attachment. This is a local runtime
// snapshot, not continuous attestation or proof of universal workload coverage.
func linuxProtectionState(result LinuxPreflightResult) string {
	if result.RuntimeMode == "enforce" {
		if result.EnforcementAttached { return "attached" }
		return "preflight_ready_not_attached"
	}
	if result.RuntimeMode == "audit_only" && result.ReasonCode == "OPERATOR_AUDIT_ONLY" { return "explicit_unprotected_audit" }
	return "blocked_not_attached"
}

func printPreflight(result LinuxPreflightResult) {
	result.ProtectionState = linuxProtectionState(result)
	payload, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		log.Printf("failed to encode preflight output: %v", err)
		return
	}
	os.Stdout.Write(payload)
	os.Stdout.Write([]byte("\n"))
}

func linuxHeartbeatLoop(done <-chan struct{}, preflight LinuxPreflightResult) {
	ticker := time.NewTicker(linuxHeartbeatInterval)
	defer ticker.Stop()

	sendLinuxHeartbeat(preflight, "starting")
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			sendLinuxHeartbeat(preflight, "online")
		}
	}
}

func sendLinuxHeartbeat(preflight LinuxPreflightResult, controlPlaneStatus string) {
	if os.Getenv("GAVEL_MACHINE_KEY") == "" {
		return
	}
	req := LinuxHeartbeatRequest{
		HostID:             linuxHostID(),
		RuntimeOS:          preflight.RuntimeOS,
		RuntimeArch:        preflight.RuntimeArch,
		RuntimeMode:        preflight.RuntimeMode,
		EnforcementCapable: preflight.EnforcementCapable,
		EnforcementAttached: preflight.EnforcementAttached,
		ProtectionState: linuxProtectionState(preflight),
		ProtectionReason: preflight.ReasonCode,
		AuthStatus:         preflight.AuthStatus,
		ControlPlaneStatus: controlPlaneStatus,
		Component:          "linux-runtime",
	}
	_, err := postLinuxJSON("/external/heartbeat", req)
	if err != nil {
		log.Printf("Linux heartbeat failed: %v", err)
	}
}

func reportLinuxComponentHealth(preflight LinuxPreflightResult) {
	if os.Getenv("GAVEL_MACHINE_KEY") == "" {
		return
	}

	verdict := "ALLOW"
	if linuxProtectionState(preflight) != "attached" {
		verdict = "AUDIT"
	}

	event := LinuxRuntimeEvent{
		EventType:   "component_health",
		EventTime:   time.Now().UTC().Format(time.RFC3339),
		HostID:      linuxHostID(),
		RuntimeOS:   preflight.RuntimeOS,
		RuntimeArch: preflight.RuntimeArch,
		AgentID:     "linux-runtime",
		Target:      "linux-runtime",
		Verdict:     verdict,
		ReasonCode:  preflight.ReasonCode,
		Metadata: map[string]interface{}{
			"component":            "linux-runtime",
			"runtime_mode":         preflight.RuntimeMode,
			"protection_state":     linuxProtectionState(preflight),
			"enforcement_capable":  preflight.EnforcementCapable,
			"enforcement_attached": preflight.EnforcementAttached,
			"reason_description":   preflight.ReasonDescription,
			"recommended_action":   preflight.RecommendedAction,
			"policy_source":        preflight.PolicySource,
			"kernel_version":       preflight.KernelVersion,
			"cgroup_v2":            preflight.CgroupV2,
			"ebpf_program_status":  preflight.EBPFProgramStatus,
			"control_plane_status": preflight.ControlPlaneStatus,
			"monitored_pid_count":  preflight.MonitoredPIDCount,
			"blocked_ipv4_count":   preflight.BlockedIPv4Count,
			"blocked_ipv6_count":   preflight.BlockedIPv6Count,
			"proxy_redirect":       preflight.ProxyRedirect,
		},
	}

	if _, err := postLinuxJSON("/internal/telemetry/push", event); err != nil {
		log.Printf("Linux component health telemetry failed: %v", err)
	}
}

func linuxHostID() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "linux-host"
	}
	return host + "-" + runtime.GOARCH
}

func linuxGovernorURL() string {
	if value := os.Getenv("GAVEL_ENGINE_URL"); value != "" {
		return strings.TrimRight(value, "/")
	}
	return "http://localhost:8000"
}

func postLinuxJSON(path string, payload interface{}) (*http.Response, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, linuxGovernorURL()+path, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if key := os.Getenv("GAVEL_MACHINE_KEY"); key != "" {
		req.Header.Set("X-Gavel-Machine-Key", key)
	}
	req.Header.Set("X-Gavel-Host-Id", linuxHostID())
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return resp, nil
}

func waitForStop(done chan<- struct{}) {
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	close(done)
	log.Println("Gavel Shield shutting down")
}

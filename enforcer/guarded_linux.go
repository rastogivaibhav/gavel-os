//go:build linux

package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// runGuardedAgent launches ONLY new, unprivileged workloads in a dedicated
// cgroup after all required network BPF hooks are attached and pinned. Existing PID-based monitoring
// and its policy model are unchanged by this opt-in path.
//
// Security scope: IP connect and unconnected UDP destination blocklists. Requires a modern pinnable BPF link;
// the kernel hook survives a supervisor SIGKILL, but independent recovery is
// required to kill any surviving descendants and remove the pin.
func runGuardedAgent(argv []string) error {
	return runGuardedAgentWithApproval(argv, "")
}

func runGuardedAgentWithApproval(argv []string, approval string) error {
	return runGuardedAgentWithPinCheckpoint(argv, approval, nil)
}

// checkpoint is an internal test observer, never supplied by the CLI or environment.
func runGuardedAgentWithPinCheckpoint(argv []string, approval string, checkpoint func(string) error) (resultErr error) {
	if len(argv) == 0 || argv[0] == "" {
		return fmt.Errorf("usage: gavel-enforcer run <absolute-executable> [args...]")
	}
	if !filepath.IsAbs(argv[0]) {
		return fmt.Errorf("guarded executable path must be absolute: %q", argv[0])
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("guarded runner requires a privileged supervisor in an isolated cgroup-v2 host")
	}
	mandatory,err:=guardedHostComposite()
	if err!=nil{return fmt.Errorf("SECURITY BLOCKER: mandatory host protection: %w",err)}
	if err := requireHostBPFMapAdmission(); err != nil {
		return fmt.Errorf("SECURITY BLOCKER: BPF map policy prerequisite: %w", err)
	}
	// Capture the explicit subtree contract before acquiring any lease.
	subtree, err := guardedHostBPFSubtreeAdmission()
	if err != nil { return fmt.Errorf("SECURITY BLOCKER: BPF subtree prerequisite: %w", err) }
	perf, err := guardedHostPerfAdmission()
	if err != nil { return fmt.Errorf("SECURITY BLOCKER: perf policy prerequisite: %w", err) }
	userns, err := guardedHostUserNSAdmission()
	if err != nil { return fmt.Errorf("SECURITY BLOCKER: user namespace policy prerequisite: %w",err) }
	setns,err:=guardedHostSetnsAdmission()
	if err!=nil{return fmt.Errorf("SECURITY BLOCKER: setns policy prerequisite: %w",err)}
	if mandatory!=nil{
		if err:=mandatory.verify(mandatory.baseline.Parent,nil,subtree,perf,userns,setns);err!=nil{return fmt.Errorf("SECURITY BLOCKER: mandatory host protection: %w",err)}
	}
	// Explicit capability contract is independent of the existing cgroup
	// policy; refusal precedes leases, policy acquisition and child creation.
	if err := requireHostLSMCapability(); err != nil {
		return fmt.Errorf("SECURITY BLOCKER: BPF LSM prerequisite: %w", err)
	}
	// Select before preflight: composed mode must never call the legacy
	// policy resolver, including on an invalid or unavailable remote policy.
	composed,err:=guardedComposedClientForLaunch()
	if err!=nil{return fmt.Errorf("SECURITY BLOCKER: composed authority: %w",err)}
	strict, err := guardedHostProfileForComposed(composed!=nil)
	if err != nil {
		return fmt.Errorf("SECURITY BLOCKER: host profile: %w", err)
	}
	baseline,err:=guardedHostBaselineFromEnv()
	if err!=nil{return fmt.Errorf("SECURITY BLOCKER: host baseline contract: %w",err)}
	if composed!=nil&&baseline==nil{return fmt.Errorf("SECURITY BLOCKER: composed admission requires mandatory host baseline")}
	if mandatory!=nil&&(baseline==nil||*baseline!=mandatory.baseline){return fmt.Errorf("SECURITY BLOCKER: mandatory host protection baseline changed")}
	aggregate, err := aggregateParentFromEnv(strict)
	if err != nil { return fmt.Errorf("SECURITY BLOCKER: aggregate parent contract: %w",err) }
	budget, err := guardedResourceBudgetFromEnv(strict)
	if err != nil {
		return fmt.Errorf("SECURITY BLOCKER: resource budget: %w", err)
	}
	bootLease, err := acquireGuardedBootLease(false)
	if err != nil { return fmt.Errorf("SECURITY BLOCKER: boot lifecycle: %w",err) }
	defer bootLease.Close()
	if value, set := os.LookupEnv(guardedBootRequiredEnv); set {
		if value != "1" { return fmt.Errorf("SECURITY BLOCKER: invalid boot initialization requirement") }
		parent, ok := resolveLinuxCgroupPath()
		if !ok { return fmt.Errorf("SECURITY BLOCKER: cannot resolve boot cgroup parent") }
		if err := requireGuardedBootReady(parent); err != nil { return fmt.Errorf("SECURITY BLOCKER: boot initialization: %w",err) }
	}
	uid, gid, err := guardedUnprivilegedIdentity()
	if err != nil {
		return err
	}
	// Refuse a concurrently used identity before any workload starts.
	// Hold the lease for the complete supervisor lifetime, including cleanup.
	lease, err := acquireGuardedUIDLease(uid)
	if err != nil {
		return fmt.Errorf("SECURITY BLOCKER: dedicated agent identity: %w", err)
	}
	defer lease.Close()
	fsArgs, err := guardedFilesystemArguments()
	if err != nil {
		return fmt.Errorf("SECURITY BLOCKER: filesystem policy: %w", err)
	}
	if strict {
		if err:=verifyGuardedStorage(budget,uid,gid,fsArgs);err!=nil{return fmt.Errorf("SECURITY BLOCKER: storage budget: %w",err)}
	}
	var preflight LinuxPreflightResult
	if composed!=nil {
		preflight=runLinuxCapabilityPreflight()
		preflight.PolicySource="control_plane"
		preflight.RuntimeMode,preflight.ReasonCode=decideLinuxRuntimeMode(archSupportsEnforcement(preflight.RuntimeArch),preflight.CgroupV2,preflight.HasCapBPF||preflight.HasCapSysAdmin,linuxEBPFProgramReady(preflight.EBPFProgramStatus)&&preflight.MemlockReady,true)
	}else{
		preflight=runLinuxPreflight()
	}
	if approval != "" && preflight.PolicySource != "control_plane" {
		return fmt.Errorf("SECURITY BLOCKER: approved restart requires remote policy authority")
	}
	if !preflight.EnforcementCapable || !linuxEBPFProgramReady(preflight.EBPFProgramStatus) || !preflight.CgroupV2 {
		return fmt.Errorf("SECURITY BLOCKER: kernel or cgroup preflight failed: %s", preflight.ReasonCode)
	}
	var config LinuxEnforcerConfig
	if composed!=nil{
		config,err=loadGuardedComposedLocal()
		if err!=nil{return fmt.Errorf("SECURITY BLOCKER: strict local policy: %w",err)}
		if err:=validateGuardedCgroup(preflight.CgroupPath);err!=nil{return fmt.Errorf("SECURITY BLOCKER: untrusted cgroup parent: %w",err)}
		if err:=baseline.verify(preflight.CgroupPath);err!=nil{return fmt.Errorf("SECURITY BLOCKER: host baseline: %w",err)}
		if err:=aggregate.verify(preflight.CgroupPath,budget);err!=nil{return fmt.Errorf("SECURITY BLOCKER: aggregate parent: %w",err)}
	}else{
		var status string
		config,status,err=resolveLinuxRuntimePolicy(preflight)
		if err!=nil{return fmt.Errorf("SECURITY BLOCKER: agent policy unavailable: %w",err)}
		if preflight.PolicySource=="control_plane"&&status!="online"{return fmt.Errorf("SECURITY BLOCKER: control-plane runtime policy is not online: %s",status)}
		// Never substitute host-supplied PIDs for guarded workload attribution.
		config.MonitoredPIDs=nil
		config.ProtectAll=true
		if err:=configureGuardedTCPProfile(&config);err!=nil{return fmt.Errorf("SECURITY BLOCKER: TCP service profile: %w",err)}
	}
	if strict && (len(fsArgs) == 0 || !config.TCPOnly || (composed==nil&&preflight.PolicySource != "local_env")) {
		return fmt.Errorf("SECURITY BLOCKER: strict host profile requires effective filesystem and default-deny TCP policy")
	}
	if !linuxPolicyConfigured(config) {
		return fmt.Errorf("SECURITY BLOCKER: guarded workload requires a block or redirect policy")
	}

	filter, err := guardedSeccompFile(config.TCPOnly)
	if err != nil {
		return fmt.Errorf("SECURITY BLOCKER: cannot prepare syscall policy: %w", err)
	}
	defer filter.Close()
	var digest string
	schema:=guardedPolicySchemaForBaseline(aggregate,baseline)
	var remoteCheck func(context.Context)error
	if composed!=nil{
		resolver,err:=newGuardedComposedResolver(composed,preflight,config,uid,gid,fsArgs,filter,budget,aggregate,baseline)
		if err!=nil{return fmt.Errorf("SECURITY BLOCKER: composed policy contract: %w",err)}
		config,digest,err=resolver.resolve(context.Background())
		if err!=nil{return fmt.Errorf("SECURITY BLOCKER: composed agent policy unavailable: %w",err)}
		schema=guardedComposedPolicySchema
		remoteCheck=func(ctx context.Context)error{return resolver.check(ctx,digest)}
	}else{
		digest,err=guardedPolicyDigestWithHostBaseline(config,uid,gid,preflight.PolicySource,fsArgs,filter,budget,aggregate,baseline)
		if err!=nil{return fmt.Errorf("SECURITY BLOCKER: policy digest: %w",err)}
		if preflight.PolicySource=="control_plane"{
			remoteCheck=func(ctx context.Context)error{return checkGuardedRemotePolicy(ctx,preflight,uid,gid,fsArgs,filter,digest)}
		}
	}
	if approval != "" {
		if err := verifyGuardedApprovedDigest(approval, digest); err != nil {
			return fmt.Errorf("SECURITY BLOCKER: restart approval: %w", err)
		}
	}
	if err := verifyGuardedPolicyDigest(digest); err != nil {
		return fmt.Errorf("SECURITY BLOCKER: policy digest: %w", err)
	}

	if err := validateGuardedCgroup(preflight.CgroupPath); err != nil {
		return fmt.Errorf("SECURITY BLOCKER: untrusted cgroup parent: %w", err)
	}
	if baseline!=nil{
		if err:=baseline.verify(preflight.CgroupPath);err!=nil{return fmt.Errorf("SECURITY BLOCKER: host baseline: %w",err)}
	}
	if err := aggregate.verify(preflight.CgroupPath,budget); err != nil { return fmt.Errorf("SECURITY BLOCKER: aggregate parent: %w",err) }
	cg, err := os.MkdirTemp(preflight.CgroupPath, "gavel-agent-")
	if err != nil {
		return fmt.Errorf("SECURITY BLOCKER: cannot create dedicated child cgroup: %w", err)
	}
	// Serialize startup, execution and teardown against independent recovery.
	// Hold this lease until AFTER the deferred pin/cgroup cleanup. If recovery
	// acquired it in the interval after mkdir, do not race its cleanup.
	lifecycle, err := acquireGuardedLifecycleLease(filepath.Base(cg))
	if err != nil {
		return fmt.Errorf("SECURITY BLOCKER: guarded lifecycle lease for empty cgroup %s: %w", cg, err)
	}
	defer lifecycle.Close()
	if receipt, err := readGuardedRecoveryReceipt(filepath.Base(cg)); err != nil || receipt != nil {
		return fmt.Errorf("SECURITY BLOCKER: stale or unreadable recovery receipt for %s: %v", cg, err)
	}

	// The BPF link is pinned *before* the unprivileged child is launched.
	// A Go defer cannot execute under SIGKILL; the persisted bpffs link
	// continues to mediate this cgroup when this supervisor dies.
	started := false
	terminated := true
	pinned := false
	pinName := filepath.Base(cg)
	var launchRecord *guardedLaunchRecord
	var cleanupJournal guardedRecoveryJournal
	defer func() {
		if started && !terminated {
			log.Printf("SECURITY CRITICAL: workload may survive supervisor termination in %s; kernel BPF link remains pinned for independent recovery", cg)
			return
		}
		if !terminated {
			return
		}
		// Journal independently verified empty state before unpinning a
		// published launch, so interrupted normal teardown can use the
		// existing trusted recovery path even after the last pin is gone.
		if launchRecord != nil {
			id, count, err := inspectGuardedRecoveryTarget(preflight.CgroupPath, pinName)
			if err != nil || id != launchRecord.Identity || count != len(guardedNetworkPinSuffixes) {
				resultErr = fmt.Errorf("SECURITY BLOCKER: launch cleanup identity or pins changed: %v", err)
				return
			}
			if err := waitProtectedCgroupEmpty(cg, 0); err != nil {
				resultErr = fmt.Errorf("SECURITY BLOCKER: launch cleanup not empty: %w", err)
				return
			}
			cleanupJournal,err=newGuardedRecoveryJournal(id,launchRecord)
			if err!=nil{resultErr=err;return}
			if _,err:=readGuardedRecoveryBinding(cleanupJournal,false);err!=nil{resultErr=err;return}
			if err := writeGuardedRecoveryJournal(cleanupJournal); err != nil {
				resultErr = fmt.Errorf("SECURITY BLOCKER: journal launch cleanup: %w", err)
				return
			}
		}
		if pinned {
			if err := unpinGuardedEnforcer(pinName); err != nil {
				resultErr = fmt.Errorf("SECURITY BLOCKER: safe link cleanup failed (cgroup %s): %w", cg, err)
				return // Never remove cgroup while we still own a pinned link.
			}
		}
		if err := os.Remove(cg); err != nil {
			resultErr = fmt.Errorf("SECURITY BLOCKER: remove protected cgroup %s: %w", cg, err)
			return
		}
		if launchRecord != nil {
			if err := finishGuardedRecoveryJournal(cleanupJournal,nil); err != nil {
				resultErr = fmt.Errorf("SECURITY BLOCKER: clear launch cleanup receipt: %w", err)
			}
		}
	}()
	if _, err := os.Lstat(guardedLaunchRecordPath(pinName)); !os.IsNotExist(err) {
		return fmt.Errorf("SECURITY BLOCKER: stale or unreadable launch provenance for %s: %v", cg, err)
	}

	if err := validateGuardedCgroup(cg); err != nil {
		return fmt.Errorf("SECURITY BLOCKER: untrusted protected cgroup: %w", err)
	}
	if strict {
		if err := applyGuardedResourceBudget(cg, budget); err != nil {
			return fmt.Errorf("SECURITY BLOCKER: install resource budget: %w", err)
		}
	}
	pin, err := attachPinnedGuardedEnforcerWithCheckpoint(cg, config, checkpoint)
	if err != nil {
		// If rollback failed, retain the empty cgroup for operator recovery.
		// No workload has been launched.
		if base, pathErr := guardedPinPath(pinName); pathErr == nil {
			for _, suffix := range guardedNetworkPinSuffixes {
				if _, statErr := os.Lstat(base + suffix); !os.IsNotExist(statErr) {
					terminated = false
					break
				}
			}
		}
		return fmt.Errorf("SECURITY BLOCKER: cannot pin kernel policy before agent execution: %w", err)
	}
	pinned = true
	log.Printf("persistent protected kernel link pinned at %s", pin)
	log.Printf("guarded_policy_snapshot schema=%s digest=%s cgroup=%s uid=%d gid=%d source=%s", schema, digest, cg, uid, gid, preflight.PolicySource)

	cgfd, err := os.Open(cg)
	if err != nil {
		return fmt.Errorf("SECURITY BLOCKER: cannot open protected cgroup: %w", err)
	}
	defer cgfd.Close()

	// The trusted util-linux launcher must drop the capability bounding set
	// while it still has CAP_SETPCAP, then drop all identities/groups before
	// untrusted exec. No fallback to an incomplete credential transition.
	// The privileged supervisor environment is host-controlled, not agent input.
	launcher := "/usr/bin/setpriv"
	info, err := os.Lstat(launcher)
	if err != nil {
		return fmt.Errorf("SECURITY BLOCKER: trusted setpriv unavailable: %w", err)
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("SECURITY BLOCKER: setpriv must be a trusted root-owned executable")
	}
	if err := validateTrustedDirectoryChain(filepath.Dir(launcher)); err != nil {
		return fmt.Errorf("SECURITY BLOCKER: untrusted setpriv parent: %w", err)
	}
	args := append([]string{
		"--no-new-privs", "--bounding-set=-all", "--inh-caps=-all", "--ambient-caps=-all",
		"--reuid="+strconv.FormatUint(uint64(uid), 10), "--regid="+strconv.FormatUint(uint64(gid), 10),
		"--clear-groups", "--pdeathsig", "keep", "--seccomp-filter", "/proc/self/fd/3",
	}, fsArgs...)
	args = append(args, "--")
	args = append(args, argv...)
	if len(fsArgs) != 0 {
		log.Print("guarded launch requires Landlock filesystem allowlist")
	} else {
		log.Print("guarded launch: filesystem policy not configured; filesystem access is not governed by GavelOS")
	}
	cmd := exec.Command(launcher, args...)
	// FD 3 contains only the immutable public filter, never a privileged socket.
	cmd.ExtraFiles = []*os.File{filter}
	if err := configureGuardedDescriptors(cmd); err != nil {
		return fmt.Errorf("SECURITY BLOCKER: descriptor isolation: %w", err)
	}
	if strict {
		cmd.Env = strictGuardedEnvironment()
		cmd.Dir = "/"
	} else {
		cmd.Env = guardedWorkloadEnvironment(os.Environ())
	}
	// Atomic cgroup assignment at process creation eliminates the interval
	// between fork and userspace moving the process into a cgroup.
	// No insecure fallback if clone3/CLONE_INTO_CGROUP is unsupported.
	cmd.SysProcAttr = &syscall.SysProcAttr{
		UseCgroupFD: true,
		CgroupFD: int(cgfd.Fd()),
		Pdeathsig: syscall.SIGKILL,
	}
	// Revalidate remote authorization after attaching all links, immediately
	// before spawning. This narrows (but cannot eliminate) the remote race.
	if remoteCheck!=nil {
		if err:=remoteCheck(context.Background());err!=nil{return fmt.Errorf("SECURITY BLOCKER: pre-spawn remote authorization lost: %w",err)}
	}
	// Mark all ambient non-stdio descriptors close-on-exec. os/exec
	// deliberately remaps only the sealed filter from ExtraFiles to FD 3.
	if err := sealAmbientDescriptors(); err != nil {
		return fmt.Errorf("SECURITY BLOCKER: descriptor isolation unavailable: %w", err)
	}
	if strict {
		if err:=verifyGuardedStorage(budget,uid,gid,fsArgs);err!=nil{return fmt.Errorf("SECURITY BLOCKER: pre-spawn storage budget: %w",err)}
		if err := aggregate.verify(preflight.CgroupPath,budget); err != nil { return fmt.Errorf("SECURITY BLOCKER: pre-spawn aggregate parent: %w",err) }
		if err := verifyGuardedResourceBudget(cg, budget); err != nil {
			return fmt.Errorf("SECURITY BLOCKER: pre-spawn resource budget: %w", err)
		}
		log.Printf("guarded_resource_budget cgroup=%s cpu_millicores=%d memory_bytes=%d pids_max=%d swap_max=0 oom_group=1", cg, budget.CPUMillicores, budget.MemoryBytes, budget.PidsMax)
		log.Printf("guarded_storage_budget cgroup=%s root=%s bytes=%d inodes=%d medium=tmpfs noswap=true",cg,budget.StorageRoot,budget.StorageBytes,budget.StorageInodes)
	}
	// Verify the kernel-observed identity against the exact open cgroup FD
	// and all four pinned links before publishing resolved policy provenance.
	id, count, err := inspectGuardedRecoveryTarget(preflight.CgroupPath, pinName)
	if err != nil || count != len(guardedNetworkPinSuffixes) {
		return fmt.Errorf("SECURITY BLOCKER: launch provenance kernel identity unavailable: %v", err)
	}
	cgInfo, err := cgfd.Stat()
	if err != nil {
		return fmt.Errorf("SECURITY BLOCKER: launch provenance cgroup descriptor: %w", err)
	}
	cgStat, ok := cgInfo.Sys().(*syscall.Stat_t)
	if !ok || uint64(cgStat.Dev) != id.Device || cgStat.Ino != id.Inode {
		return fmt.Errorf("SECURITY BLOCKER: launch provenance cgroup descriptor mismatch")
	}
	boot, err := currentGuardedBootIdentity(preflight.CgroupPath)
	if err != nil {
		return fmt.Errorf("SECURITY BLOCKER: launch provenance boot identity: %w", err)
	}
	record := guardedLaunchRecord{Version: 1, BootID: boot.BootID, Identity: id, Schema: schema, Digest: digest}
	published, err := publishGuardedLaunchRecordAt(guardedLifecycleRoot, record)
	if published {
		launchRecord = &record
	}
	if err != nil {
		return fmt.Errorf("SECURITY BLOCKER: publish launch provenance: %w", err)
	}
	verified, err := readGuardedLaunchRecord(id)
	if err != nil || verified == nil || *verified != record {
		return fmt.Errorf("SECURITY BLOCKER: launch provenance readback mismatch: %v", err)
	}
	if baseline!=nil{
		if err:=baseline.verify(preflight.CgroupPath);err!=nil{return fmt.Errorf("SECURITY BLOCKER: pre-spawn host baseline: %w",err)}
	}
	if subtree != nil {
		if err := subtree.verifyPlacement(preflight.CgroupPath, cgfd); err != nil {
			return fmt.Errorf("SECURITY BLOCKER: pre-spawn BPF subtree prerequisite: %w", err)
		}
	}
	if perf != nil {
		if err := perf.verifyPlacementWith(preflight.CgroupPath,cgfd,verifyHostPerfPolicy); err != nil {
			return fmt.Errorf("SECURITY BLOCKER: pre-spawn perf policy prerequisite: %w",err)
		}
	}
	if userns != nil {
		if err:=userns.verifyPlacementWith(preflight.CgroupPath,cgfd,verifyHostUserNSPolicy);err!=nil{
			return fmt.Errorf("SECURITY BLOCKER: pre-spawn user namespace policy prerequisite: %w",err)
		}
	}
	if setns!=nil{
		if err:=setns.verifyPlacement(preflight.CgroupPath,cgfd);err!=nil{return fmt.Errorf("SECURITY BLOCKER: pre-spawn setns policy prerequisite: %w",err)}
	}
	if mandatory!=nil{
		if err:=mandatory.verify(preflight.CgroupPath,cgfd,subtree,perf,userns,setns);err!=nil{return fmt.Errorf("SECURITY BLOCKER: pre-spawn mandatory host protection: %w",err)}
	}
	// Re-seal immediately after final policy readbacks, before exec.
	// Only the intentionally supplied filter is remapped by os/exec.
	if err:=sealAmbientDescriptors();err!=nil{return fmt.Errorf("SECURITY BLOCKER: final descriptor isolation: %w",err)}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("SECURITY BLOCKER: protected process could not be spawned inside cgroup: %w", err)
	}
	started = true
	terminated = false
	log.Printf("protected child pid=%d cgroup=%s (connect4/connect6/sendmsg4/sendmsg6 policy; descendants inherit scope)", cmd.Process.Pid, cg)

	stops := make(chan os.Signal, 1)
	signal.Notify(stops, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(stops)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// A remote policy failure triggers termination of the entire cgroup,
	// while the original immutable enforcement remains installed.
	var watchdog <-chan error
	var watcherDone chan struct{}
	if remoteCheck!=nil {
		result := make(chan error, 1)
		watchdog = result
		watcherDone = make(chan struct{})
		go func() {
			defer close(watcherDone)
			result <- watchGuardedRemotePolicy(ctx, guardedPolicyWatchInterval, remoteCheck)
		}()
		defer func() { cancel(); <-watcherDone }()
	}
	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()
	var waitErr, policyErr error
	childExited := false
	stopRequested := false
	select {
	case waitErr = <-waited:
		childExited = true
	case <-stops:
		stopRequested = true
		log.Print("protected workload shutdown requested")
	case policyErr = <-watchdog:
		if policyErr == nil { policyErr = fmt.Errorf("remote policy watchdog stopped unexpectedly") }
		log.Printf("SECURITY BLOCKER: active guarded policy authorization lost: %v", policyErr)
	}
	cancel()
	// A successful direct child exit does NOT imply descendants have exited.
	// Kill the full cgroup before releasing the hook; fail the command if this
	// cannot be verified. Abnormal supervisor death remains out of scope.
	if err := killProtectedCgroup(cg); err != nil {
		return fmt.Errorf("SECURITY CRITICAL: cannot terminate protected descendants before detaching: %w", err)
	}
	if err := waitProtectedCgroupEmpty(cg, 3*time.Second); err != nil {
		return fmt.Errorf("SECURITY CRITICAL: cannot confirm protected workload exited: %w", err)
	}
	terminated = true
	if strict {
		if counters, err := guardedResourceCounters(cg); err != nil {
			log.Printf("guarded_resource_evidence unavailable: %v", err)
		} else {
			log.Printf("guarded_resource_evidence cgroup=%s %s", cg, counters)
		}
	}
	if !childExited { waitErr = <-waited }
	if policyErr != nil { return fmt.Errorf("SECURITY BLOCKER: active guarded policy authorization lost: %w", policyErr) }
	if waitErr != nil && !stopRequested {
		return fmt.Errorf("protected workload exited with error: %w", waitErr)
	}
	return nil
}

func guardedUnprivilegedIdentity() (uint32, uint32, error) {
	parse := func(name string) (uint32, error) {
		raw := strings.TrimSpace(os.Getenv(name))
		if raw == "" {
			return 0, fmt.Errorf("%s is required (use a dedicated unprivileged account)", name)
		}
		value, err := strconv.ParseUint(raw, 10, 32)
		if err != nil || value == 0 || value >= 4294967295 {
			return 0, fmt.Errorf("%s must be a valid nonzero unprivileged ID", name)
		}
		return uint32(value), nil
	}
	uid, err := parse("GAVEL_AGENT_UID")
	if err != nil {
		return 0, 0, err
	}
	gid, err := parse("GAVEL_AGENT_GID")
	if err != nil {
		return 0, 0, err
	}
	return uid, gid, nil
}

func guardedWorkloadEnvironment(env []string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		// The agent must not inherit the supervisor's policy or machine secrets.
		if strings.HasPrefix(entry, "LD_") ||
			strings.HasPrefix(entry, "MALLOC_") ||
			strings.HasPrefix(entry, "GLIBC_TUNABLES=") ||
			strings.HasPrefix(entry, "GCONV_PATH=") ||
			strings.HasPrefix(entry, "LOCPATH=") ||
			strings.HasPrefix(entry, "NLSPATH=") ||
			strings.HasPrefix(entry, "TZDIR=") ||
			strings.HasPrefix(entry, hostCompositeScopeEnv+"=") ||
			strings.HasPrefix(entry, hostSetnsScopeEnv+"=") ||
			strings.HasPrefix(entry, hostUserNSScopeEnv+"=") ||
			strings.HasPrefix(entry, hostPerfScopeEnv+"=") ||
			strings.HasPrefix(entry, hostBPFSubtreeScopeEnv+"=") ||
			strings.HasPrefix(entry, hostBPFMapScopeEnv+"=") ||
			strings.HasPrefix(entry, hostLSMCapabilityEnv+"=") ||
			strings.HasPrefix(entry, guardedHostProfileEnv+"=") ||
			strings.HasPrefix(entry, guardedHostBaselineEnv+"=") ||
			strings.HasPrefix(entry, guardedCPUBudgetEnv+"=") ||
			strings.HasPrefix(entry, guardedMemoryBudgetEnv+"=") ||
			strings.HasPrefix(entry, guardedPidsBudgetEnv+"=") ||
			strings.HasPrefix(entry, guardedStorageRootEnv+"=") ||
			strings.HasPrefix(entry, guardedStorageBytesEnv+"=") ||
			strings.HasPrefix(entry, guardedStorageInodesEnv+"=") ||
			strings.HasPrefix(entry, "GAVEL_AGENT_FS_POLICY=") ||
			strings.HasPrefix(entry, "GAVEL_AGENT_FS_PROFILE=") ||
			strings.HasPrefix(entry, "GAVEL_AGENT_NET_PROFILE=") ||
			strings.HasPrefix(entry, "GAVEL_AGENT_TCP_ALLOW=") ||
			strings.HasPrefix(entry, "GAVEL_AGENT_EXPECTED_POLICY_DIGEST=") ||
			strings.HasPrefix(entry, "GAVEL_MACHINE_KEY=") ||
			strings.HasPrefix(entry, "GAVEL_AGENT_UID=") ||
			strings.HasPrefix(entry, "GAVEL_AGENT_GID=") ||
			strings.HasPrefix(entry, "GAVEL_BLOCKED_IPS=") ||
			strings.HasPrefix(entry, "GAVEL_BLOCKED_IPV6=") ||
			strings.HasPrefix(entry, "GAVEL_MONITORED_PIDS=") ||
			strings.HasPrefix(entry, "GAVEL_ENGINE_URL=") ||
			strings.HasPrefix(entry, "GAVEL_PROXY_") ||
			strings.HasPrefix(entry, "GAVEL_CGROUP_PATH=") ||
			strings.HasPrefix(entry, guardedBootRequiredEnv+"=") {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func killProtectedCgroup(cg string) error {
	return os.WriteFile(filepath.Join(cg, "cgroup.kill"), []byte("1"), 0600)
}

func waitProtectedCgroupEmpty(cg string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		data, err := os.ReadFile(filepath.Join(cg, "cgroup.events"))
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(data), "\n") {
			if strings.TrimSpace(line) == "populated 0" {
				return nil
			}
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("cgroup remains populated after %s", timeout)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// This is intentionally conservative: refuse delegated, symlinked or writable
// paths rather than assuming that the workload cannot manipulate its ancestry.
// Host root, mount namespace and privileged supervisor are trusted assumptions.
func validateTrustedDirectoryChain(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("expected clean absolute directory path: %q", path)
	}
	for current := path; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		owner, ok := info.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid != 0 || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
			return fmt.Errorf("directory must be root-owned and not group/world writable: %s", current)
		}
		if current == "/" {
			return nil
		}
	}
}

func validateGuardedCgroup(path string) error {
	if err := validateTrustedDirectoryChain(path); err != nil {
		return err
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(path, &fs); err != nil {
		return err
	}
	if fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return fmt.Errorf("expected real cgroup v2 filesystem: %s", path)
	}
	// Migration needs write access to the destination and common ancestor.
	// Check control files for the entire cgroup ancestry on this mount.
	for current := path; ; current = filepath.Dir(current) {
		if err := unix.Statfs(current, &fs); err != nil {
			return err
		}
		if fs.Type != unix.CGROUP2_SUPER_MAGIC {
			break
		}
		for _, name := range []string{"cgroup.procs", "cgroup.threads"} {
			file := filepath.Join(current, name)
			info, err := os.Lstat(file)
			if err != nil {
				return err
			}
			owner, ok := info.Sys().(*syscall.Stat_t)
			if !ok || owner.Uid != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
				return fmt.Errorf("migration control must be root-owned and not group/world writable: %s", file)
			}
		}
		if current == "/" {
			break
		}
	}
	return nil
}

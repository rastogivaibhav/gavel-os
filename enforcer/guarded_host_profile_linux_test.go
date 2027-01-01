//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"sync/atomic"
	"testing"
	"time"
)

func TestGuardedHostProfileValidation(t *testing.T) {
	t.Setenv(guardedHostProfileEnv, "strict")
	t.Setenv(guardedFilesystemProfileEnv, "isolated")
	t.Setenv(guardedNetProfileEnv, "tcp-services")
	t.Setenv("GAVEL_MACHINE_KEY", "")
	t.Setenv("GAVEL_POLICY_AUTHORITY", "")
	t.Setenv(guardedCPUBudgetEnv, "500")
	t.Setenv(guardedMemoryBudgetEnv, "134217728")
	t.Setenv(guardedPidsBudgetEnv, "64")
	setStorageFixtureEnv(t,"/mnt/gavel-unit-storage")
	if strict, err := guardedHostProfile(); err != nil || !strict {
		t.Fatalf("valid strict composition: %v %v", strict, err)
	}
	for _, tc := range []struct{ name, value string }{
		{guardedHostProfileEnv, ""},
		{guardedHostProfileEnv, "typo"},
		{guardedFilesystemProfileEnv, ""},
		{guardedNetProfileEnv, ""},
		{"GAVEL_MACHINE_KEY", "synthetic"},
		{"GAVEL_POLICY_AUTHORITY", "remote-required"},
	} {
		t.Run(tc.name+"="+tc.value, func(t *testing.T) {
			t.Setenv(tc.name, tc.value)
			if _, err := guardedHostProfile(); err == nil {
				t.Fatal("accepted incomplete strict profile")
			}
		})
	}
	t.Setenv("AWS_SECRET_ACCESS_KEY", "synthetic")
	t.Setenv("PATH", "/untrusted")
	t.Setenv("PYTHONPATH", "/untrusted")
	want := []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
	if got := strictGuardedEnvironment(); !reflect.DeepEqual(got, want) {
		t.Fatalf("strict environment not fixed: %v", got)
	}
	f, err := guardedSeccompFile(true)
	if err != nil { t.Fatal(err) }
	defer f.Close()
	config := LinuxEnforcerConfig{ProtectAll:true, TCPOnly:true}
	digest, err := guardedPolicyDigest(config, 42, 42, "local_env", nil, f)
	if err != nil { t.Fatal(err) }
	if guardedLaunchSchema() != guardedStrictPolicySchema { t.Fatal("strict schema missing") }
	if err := os.Unsetenv(guardedHostProfileEnv); err != nil { t.Fatal(err) }
	for _,key := range []string{guardedCPUBudgetEnv,guardedMemoryBudgetEnv,guardedPidsBudgetEnv,guardedStorageRootEnv,guardedStorageBytesEnv,guardedStorageInodesEnv} {
		if err := os.Unsetenv(key); err != nil { t.Fatal(err) }
	}
	legacy, err := guardedPolicyDigest(config, 42, 42, "local_env", nil, f)
	if err != nil || legacy == digest { t.Fatal("strict launch contract not distinguished in digest") }
}

// Parameters are explicit argv, not inherited supervisor environment.
// This helper is not a standalone kernel acceptance assertion.
func TestGuardedHostProfilePayload(t *testing.T) {
	args := os.Args
	if len(args) < 7 || args[len(args)-6] != "gavel-strict-probe" {
		t.Skip("strict host profile probe")
	}
	mode, root, allow, deny, binary := args[len(args)-5],args[len(args)-4],args[len(args)-3],args[len(args)-2],args[len(args)-1]
	if os.Geteuid() != 421361 { t.Fatal("unexpected payload identity") }
	control := mode == "control"
	if control {
		if os.Getenv("GAVEL_SYNTHETIC_CREDENTIAL") != "canary" { t.Fatal("control missing canary") }
	} else {
		for _, key := range []string{"GAVEL_SYNTHETIC_CREDENTIAL","AWS_SECRET_ACCESS_KEY","OPENAI_API_KEY","PYTHONPATH","HOME","GAVEL_AGENT_HOST_PROFILE","GAVEL_MACHINE_KEY"} {
			if _, present := os.LookupEnv(key); present { t.Fatalf("ambient environment leaked: %s",key) }
		}
		if os.Getenv("PATH") != "/usr/bin:/bin" || os.Getenv("LANG") != "C" { t.Fatal("strict environment missing") }
		if wd, err := os.Getwd(); err != nil || wd != "/" { t.Fatalf("unsafe cwd: %q %v",wd,err) }
	}
	data, err := os.ReadFile(filepath.Join(root,"private","secret"))
	if control {
		if err != nil || string(data) != "synthetic" { t.Fatalf("positive secret read: %v",err) }
	} else if !errors.Is(err,syscall.EACCES) && !errors.Is(err,syscall.EPERM) { t.Fatalf("secret read not denied: %v",err) }
	if mode == "controller-rotation-new" {
		// A fresh approved launch under v2 may use the other local endpoint.
		allow, deny = deny, allow
	}
	conn, err := net.DialTimeout("tcp4",allow,time.Second)
	if err != nil { t.Fatalf("allowed endpoint: %v",err) }
	conn.Close()
	conn, err = net.DialTimeout("tcp4",deny,time.Second)
	if control || mode == "composed-local" {
		if err != nil { t.Fatalf("positive denied-endpoint control: %v",err) }
		conn.Close()
	} else {
		if conn != nil { conn.Close(); t.Fatal("prohibited connection succeeded") }
		if !errors.Is(err,syscall.EPERM) && !errors.Is(err,syscall.EACCES) { t.Fatalf("expected kernel denial: %v",err) }
	}
	if mode == "controller-rotation-live" {
		if err := os.WriteFile(filepath.Join(root,"storage","work","controller-rotation-pid"),[]byte(strconv.Itoa(os.Getpid())),0600); err != nil { t.Fatal(err) }
	}
	if err := os.WriteFile(filepath.Join(root,"storage","work",mode),[]byte("ran"),0600); err != nil { t.Fatal(err) }
	if mode == "controller-rotation-live" {
		// No normal exit is possible before the bounded watchdog assertion.
		time.Sleep(30*time.Second)
		t.Fatal("actual controller rotation did not contain live payload")
	}
	if mode == "controller-remote" {
		// Keep the actual guarded child alive while the supervisor verifies
		// the published boot-local v7 record. No ambient control descriptor.
		deadline := time.Now().Add(8 * time.Second)
		for {
			if _, err := os.Stat(filepath.Join(root, "storage", "work", "controller-release")); err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("controller provenance observer did not release payload")
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	if mode == "composed-watchdog" {
		// Must be terminated by the actual composed watchdog before normal exit.
		time.Sleep(20*time.Second)
		t.Fatal("composed watchdog failed to terminate payload")
	}
	if mode == "parent" {
		cmd := exec.Command(binary,"-test.run=^TestGuardedHostProfilePayload$","-test.v","--","gavel-strict-probe","child",root,allow,deny,binary)
		cmd.Stdin,cmd.Stdout,cmd.Stderr = os.Stdin,os.Stdout,os.Stderr
		if err := cmd.Run(); err != nil { t.Fatalf("strict descendant: %v",err) }
	}
}

func TestKernelGuardedStrictHostProfile(t *testing.T) {
	runKernelStrictHostProfile(t, 0)
}

func TestKernelGuardedControllerPolicy(t *testing.T) {
	runKernelStrictHostProfile(t, 1)
}

func TestKernelGuardedControllerRotation(t *testing.T) {
	runKernelStrictHostProfile(t, 2)
}

func runKernelStrictHostProfile(t *testing.T, controllerMode int) {
	t.Helper()
	if os.Getenv("GAVEL_RUN_KERNEL_TESTS") != "1" { t.Skip("requires authorized isolated VM") }
	if os.Geteuid() != 0 { t.Fatal("requires root") }
	root,err := os.MkdirTemp("/mnt","gavel-strict-host-")
	if err != nil { t.Fatal(err) }
	t.Cleanup(func(){
		_ = os.Remove(filepath.Join(root,"storage"))
		_ = os.RemoveAll(filepath.Join(root,"private"))
		if err:=os.Remove(root);err!=nil{t.Errorf("fixture cleanup: %v",err)}
	})
	if err := os.Chmod(root,0755); err != nil { t.Fatal(err) }
	for _, name := range []string{"private","storage"} {
		if err := os.Mkdir(filepath.Join(root,name),0755); err != nil { t.Fatal(err) }
	}
	mountStorageFixture(t,filepath.Join(root,"storage"),421361)
	if err := os.WriteFile(filepath.Join(root,"private","secret"),[]byte("synthetic"),0644); err != nil { t.Fatal(err) }
	exe,err := os.Executable()
	if err != nil { t.Fatal(err) }
	open := func() *net.TCPListener {
		l,err := net.ListenTCP("tcp4",&net.TCPAddr{IP:net.ParseIP("127.0.0.1")})
		if err != nil { t.Fatal(err) }
		t.Cleanup(func(){ l.Close() })
		return l
	}
	allow,deny := open(),open()
	argv := func(mode string) []string {
		return artexFixtureArgv(t, []string{exe,"-test.run=^TestGuardedHostProfilePayload$","-test.v","--","gavel-strict-probe",mode,root,allow.Addr().String(),deny.Addr().String(),exe})
	}
	count := func(l *net.TCPListener,n int) {
		t.Helper()
		for i:=0;i<n;i++ {
			if err:=l.SetDeadline(time.Now().Add(2*time.Second));err!=nil{t.Fatal(err)}
			c,err:=l.AcceptTCP();if err!=nil{t.Fatal(err)};c.Close()
		}
		if err:=l.SetDeadline(time.Now().Add(100*time.Millisecond));err!=nil{t.Fatal(err)}
		c,err:=l.AcceptTCP()
		if c!=nil{c.Close();t.Fatal("unexpected receiver connection")}
		var ne net.Error
		if !errors.As(err,&ne)||!ne.Timeout(){t.Fatalf("receiver observation: %v",err)}
	}
	t.Setenv("GAVEL_SYNTHETIC_CREDENTIAL","canary")
	t.Setenv("AWS_SECRET_ACCESS_KEY","synthetic")
	t.Setenv("OPENAI_API_KEY","synthetic")
	t.Setenv("PYTHONPATH","/synthetic")
	controlArgs := argv("control")
	control := exec.Command(controlArgs[0],controlArgs[1:]...)
	control.SysProcAttr = &syscall.SysProcAttr{Credential:&syscall.Credential{Uid:421361,Gid:421361}}
	if out,err:=control.CombinedOutput();err!=nil||!strings.Contains(string(out),"PASS: TestGuardedHostProfilePayload"){t.Fatalf("unguarded control: %v %s",err,out)}
	count(allow,1);count(deny,1)
	read,execute := []string{filepath.Join(root,"storage","work"),exe},[]string{exe}
	for _,path:=range []string{"/usr/lib","/lib","/lib64","/etc/ld.so.cache"}{
		if _,err:=os.Stat(path);err!=nil{continue}
		read=append(read,path);if path!="/etc/ld.so.cache"{execute=append(execute,path)}
	}
	read,execute=artexFixturePaths(t,read,execute)
	policy,err:=json.Marshal(guardedFilesystemPolicy{Read:read,Write:[]string{filepath.Join(root,"storage","work")},Execute:execute})
	if err!=nil{t.Fatal(err)}
	endpoints,err:=json.Marshal([]string{allow.Addr().String()})
	if err!=nil{t.Fatal(err)}
	for _,key:=range []string{"GAVEL_MACHINE_KEY","GAVEL_POLICY_AUTHORITY","GAVEL_BLOCKED_IPS","GAVEL_BLOCKED_IPV6","GAVEL_MONITORED_PIDS","GAVEL_PROXY_IPV4","GAVEL_PROXY_PORT"}{t.Setenv(key,"")}
	t.Setenv("GAVEL_AGENT_UID","421361")
	t.Setenv("GAVEL_AGENT_GID","421361")
	t.Setenv(guardedHostProfileEnv,"strict")
	t.Setenv(guardedFilesystemProfileEnv,"isolated")
	t.Setenv(guardedFilesystemEnv,string(policy))
	t.Setenv(guardedNetProfileEnv,"tcp-services")
	t.Setenv(guardedTCPAllowEnv,string(endpoints))
	t.Setenv(guardedCPUBudgetEnv,"500")
	t.Setenv(guardedMemoryBudgetEnv,"134217728")
	t.Setenv(guardedPidsBudgetEnv,"64")
	for _,tc:=range []struct{key,value,reason string}{
		{guardedFilesystemProfileEnv,"","isolated filesystem"},
		{guardedNetProfileEnv,"","tcp-services"},
		{guardedHostProfileEnv,"invalid","unknown host profile"},
	}{
		t.Run(tc.key,func(t *testing.T){
			t.Setenv(tc.key,tc.value)
			if err:=runGuardedAgent(argv("parent"));err==nil||!strings.Contains(err.Error(),tc.reason){t.Fatalf("expected admission refusal: %v",err)}
			if _,err:=os.Stat(filepath.Join(root,"storage","work","parent"));!os.IsNotExist(err){t.Fatalf("payload marker should be absent: %v",err)}
		})
	}
	if err:=runGuardedAgent(argv("parent"));err!=nil{t.Fatal(err)}
	count(allow,2);count(deny,0)
	for _,mode:=range []string{"parent","child"}{
		if data,err:=os.ReadFile(filepath.Join(root,"storage","work",mode));err!=nil||string(data)!="ran"{t.Fatalf("%s marker: %q %v",mode,data,err)}
	}
	t.Log("KERNEL PROOF: strict parent and child retained permitted effects; no denied receiver connections or ambient credentials")

	// Keep the standalone strict control above. Repeat the same launch under
	// a reserved aggregate, changing only its PID ceiling during pinning.
	for _, mode := range []string{"parent", "child"} {
		if err := os.Remove(filepath.Join(root, "storage", "work", mode)); err != nil {
			t.Fatal(err)
		}
	}
	parent, ok := resolveLinuxCgroupPath()
	if !ok {
		t.Fatal("missing fixture cgroup parent")
	}
	p := &aggregateParentPolicy{CPUMillicores: 1000, MemoryBytes: 256 << 20, PidsMax: 128}
	provisionReservedFixture(t, parent, p)
	contract, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GAVEL_CGROUP_PATH", p.Path)
	t.Setenv(aggregateParentEnv, string(contract))
	// Compute the approval from the same resolved local policy as the
	// launcher. A modified or absent aggregate must fail before payload,
	// even though the configured child budget remains unchanged.
	preflight:=runLinuxPreflight()
	cfg,status,err:=resolveLinuxRuntimePolicy(preflight)
	if err!=nil{t.Fatalf("resolve digest fixture: %s %v",status,err)}
	cfg.MonitoredPIDs=nil
	cfg.ProtectAll=true
	if err:=configureGuardedTCPProfile(&cfg);err!=nil{t.Fatal(err)}
	fsArgs,err:=guardedFilesystemArguments();if err!=nil{t.Fatal(err)}
	filter,err:=guardedSeccompFile(cfg.TCPOnly);if err!=nil{t.Fatal(err)}
	digest,err:=guardedPolicyDigest(cfg,421361,421361,preflight.PolicySource,fsArgs,filter)
	filter.Close()
	if err!=nil{t.Fatal(err)}
	t.Setenv(guardedExpectedDigestEnv,digest)
	for _,tc:=range []struct{name string;raw string;missing bool;reason string}{
		{"changed",strings.Replace(string(contract),"\"pids_max\":128","\"pids_max\":129",1),false,"digest mismatch"},
		{"missing","",true,"digest mismatch"},
		{"duplicate",strings.Replace(string(contract),"\"pids_max\":128","\"pids_max\":128,\"pids_max\":129",1),false,"duplicate"},
	}{
		t.Run("aggregate_digest_"+tc.name,func(t *testing.T){
			t.Setenv(aggregateParentEnv,tc.raw)
			if tc.missing{if err:=os.Unsetenv(aggregateParentEnv);err!=nil{t.Fatal(err)}}
			if err:=runGuardedAgent(argv("parent"));err==nil||!strings.Contains(err.Error(),tc.reason){t.Fatalf("expected aggregate digest refusal: %v",err)}
			for _,mode:=range []string{"parent","child"}{
				if _,err:=os.Lstat(filepath.Join(root,"storage","work",mode));!os.IsNotExist(err){t.Fatalf("unexpected %s marker: %v",mode,err)}
			}
			count(allow,0);count(deny,0)
		})
	}
	t.Log("KERNEL PROOF: aggregate-bound approval rejected changed, absent and ambiguous contracts before spawn, no markers or connections")
	limit := filepath.Join(p.Path, "pids.max")
	changed := false
	checkpoint := func(string) error {
		if changed {
			return nil
		}
		if err := os.WriteFile(limit, []byte("127"), 0); err != nil {
			return err
		}
		changed = true
		return nil
	}
	err = runGuardedAgentWithPinCheckpoint(argv("parent"), "", checkpoint)
	if !changed || err == nil || !strings.Contains(err.Error(), "pre-spawn aggregate parent: aggregate kernel readback mismatch: pids.max") {
		t.Fatalf("expected pre-spawn PID drift refusal, changed=%t err=%v", changed, err)
	}
	for _, mode := range []string{"parent", "child"} {
		if _, err := os.Lstat(filepath.Join(root, "storage", "work", mode)); !os.IsNotExist(err) {
			t.Fatalf("unexpected %s marker after refusal: %v", mode, err)
		}
	}
	count(allow, 0)
	count(deny, 0)
	t.Log("KERNEL PROOF: strict admission refused aggregate pids.max drift during pinning before spawn, no markers or connections")

	if err := os.WriteFile(limit, []byte("128"), 0); err != nil {
		t.Fatal(err)
	}
	if err := runGuardedAgent(argv("parent")); err != nil {
		t.Fatal(err)
	}
	count(allow, 2)
	count(deny, 0)
	for _, mode := range []string{"parent", "child"} {
		if data, err := os.ReadFile(filepath.Join(root, "storage", "work", mode)); err != nil || string(data) != "ran" {
			t.Fatalf("restored aggregate %s marker: %q %v", mode, data, err)
		}
	}
	t.Log("KERNEL PROOF: restored aggregate admitted strict parent and child with permitted effects only; matching aggregate-bound approval")

	// Compose on the same disposable reserved parent and strict filesystem,
	// storage and resource contract. Separate addresses, not just ports,
	// are necessary to demonstrate remote address-denial subtraction.
	if err:=os.Unsetenv(guardedExpectedDigestEnv);err!=nil{t.Fatal(err)}
	for _,mode:=range []string{"parent","child"}{
		if err:=os.Remove(filepath.Join(root,"storage","work",mode));err!=nil{t.Fatal(err)}
	}
	remoteDenied,err:=net.ListenTCP("tcp4",&net.TCPAddr{IP:net.ParseIP("127.0.0.2")});if err!=nil{t.Fatal(err)}
	defer remoteDenied.Close()
	deny=remoteDenied
	both,err:=json.Marshal([]string{allow.Addr().String(),deny.Addr().String()});if err!=nil{t.Fatal(err)}
	t.Setenv(guardedTCPAllowEnv,string(both))
	baseline:=hostBaselinePolicy{Parent:p.Path,Device:hostDeviceRule{2,1,5},Sysctl:"kernel/hostname"}
	if err:=installHostDeviceRule(p.Path,baseline.Device);err!=nil{t.Fatal(err)}
	devicePins,_,err:=hostDevicePins(p.Path,baseline.Device);if err!=nil{t.Fatal(err)}
	defer func(){
		for _,name:=range []string{"link","events","lost"}{if err:=os.Remove(filepath.Join(devicePins,name));err!=nil{t.Error(err)}}
		if err:=os.Remove(devicePins);err!=nil{t.Error(err)}
	}()
	if err:=installHostSysctlRule(p.Path,baseline.Sysctl);err!=nil{t.Fatal(err)}
	sysctlPin,_,err:=hostSysctlPin(p.Path,baseline.Sysctl);if err!=nil{t.Fatal(err)}
	defer func(){if err:=os.Remove(sysctlPin);err!=nil{t.Error(err)}}()
	baselineJSON,err:=json.Marshal(baseline);if err!=nil{t.Fatal(err)}
	t.Setenv(guardedHostBaselineEnv,string(baselineJSON))
	marker:=func(mode string)string{return filepath.Join(root,"storage","work",mode)}
	assertAbsent:=func(mode string){t.Helper();if _,err:=os.Lstat(marker(mode));!os.IsNotExist(err){t.Fatalf("unexpected payload marker %s: %v",mode,err)}}
	assertRan:=func(mode string){t.Helper();if raw,err:=os.ReadFile(marker(mode));err!=nil||string(raw)!="ran"{t.Fatalf("missing payload marker %s: %v",mode,err)}}
	if err:=runGuardedAgent(argv("composed-local"));err!=nil{t.Fatal(err)}
	assertRan("composed-local");count(allow,1);count(deny,1)
	t.Log("KERNEL PROOF: same strict local policy admits both synthetic endpoints before remote restriction")

	switch controllerMode {
	case 1:
		proveStrictControllerKernel(t, p.Path, &baseline, root, argv, allow, deny, count)
		return
	case 2:
		proveStrictControllerRotation(t, p.Path, &baseline, root, argv, allow, deny, count)
		return
	}

	var calls,state atomic.Int32
	response:=composedPolicyTestResponse()
	response.HostID=linuxHostID()
	response.RuntimeArch=preflight.RuntimeArch
	response.RuntimeMode="enforce"
	response.BlockedIPv4=[]string{"127.0.0.2"}
	server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		n:=calls.Add(1)
		var q RuntimePolicyRequest
		if err:=json.NewDecoder(r.Body).Decode(&q);err!=nil||q.HostID!=response.HostID||q.RuntimeOS!="linux"||q.RuntimeArch!=response.RuntimeArch||q.RuntimeMode!="enforce"||!q.EnforcementCapable||r.Header.Get("X-Gavel-Host-Id")!=response.HostID||r.Header.Get("X-Gavel-Machine-Key")!="synthetic-composed"{
			t.Error("legacy or incorrect remote fetch reached composed fixture");w.WriteHeader(400);return
		}
		res:=response
		switch state.Load(){
		case 1:w.WriteHeader(503);return
		case 2:_,_=w.Write([]byte("{"));return
		case 3:if n>=2{res.PolicyVersion="v2"}
		case 4:if n>=3{res.PolicyVersion="v2"}
		case 5:res.PolicyVersion="v2"
		}
		_,_=w.Write([]byte(composedPolicyTestJSON(t,res)))
	}));defer server.Close()
	t.Setenv("GAVEL_ENGINE_URL",server.URL)
	t.Setenv("GAVEL_MACHINE_KEY","synthetic-composed")
	t.Setenv("GAVEL_POLICY_AUTHORITY","remote-required")
	for _,tc:=range []struct{key,value,reason string;unset bool}{
		{"GAVEL_POLICY_AUTHORITY","","composed authority",false},
		{"GAVEL_MACHINE_KEY","","composed authority",false},
		{guardedHostBaselineEnv,"","mandatory host baseline",true},
		{guardedHostBaselineEnv,"{}","host baseline contract",false},
	}{
		t.Run("composed_prerequisite_"+tc.key+tc.reason,func(t *testing.T){
			t.Setenv(tc.key,tc.value)
			if tc.unset{if err:=os.Unsetenv(tc.key);err!=nil{t.Fatal(err)}}
			if err:=runGuardedAgent(argv("composed-remote"));err==nil||!strings.Contains(err.Error(),tc.reason){t.Fatalf("expected prerequisite refusal: %v",err)}
			assertAbsent("composed-remote")
			if calls.Load()!=0{t.Fatal("invalid composed prerequisite reached network")}
		})
	}
	for _,mode:=range []int32{1,2,3}{
		state.Store(mode);calls.Store(0)
		err:=runGuardedAgent(argv("composed-remote"))
		reason:="composed agent policy unavailable";wantCalls:=int32(1)
		if mode==3{reason="pre-spawn remote authorization lost";wantCalls=2}
		if err==nil||!strings.Contains(err.Error(),reason)||calls.Load()!=wantCalls{t.Fatalf("composed refusal %d: %v calls=%d",mode,err,calls.Load())}
		assertAbsent("composed-remote");count(allow,0);count(deny,0)
	}
	t.Log("KERNEL PROOF: invalid prerequisites make no fetch; offline/malformed and post-pin changed remote authorization refuse before payload")
	state.Store(0);calls.Store(0)
	var previous string
	remember:=func(pin string)error{
		if strings.HasSuffix(pin,"_udp6"){previous=strings.TrimSuffix(filepath.Base(pin),"_udp6")}
		return nil
	}
	if err:=runGuardedAgentWithPinCheckpoint(argv("composed-remote"),"",remember);err!=nil{t.Fatal(err)}
	if calls.Load()!=2||!guardedCgroupName.MatchString(previous){t.Fatalf("expected two strict composed fetches and actual pinned child: %d %s",calls.Load(),previous)}
	assertRan("composed-remote");count(allow,1);count(deny,0)
	t.Log("KERNEL PROOF: actual composed launch subtracts remote-denied endpoint while retaining permitted connection")

	// Build the exact approved v7 digest independently from resolved inputs.
	local,err:=loadGuardedComposedLocal();if err!=nil{t.Fatal(err)}
	resolvedBudget,err:=guardedResourceBudgetFromEnv(true);if err!=nil{t.Fatal(err)}
	resolvedAggregate,err:=aggregateParentFromEnv(true);if err!=nil{t.Fatal(err)}
	resolvedFS,err:=guardedFilesystemArguments();if err!=nil{t.Fatal(err)}
	sealed,err:=guardedSeccompFile(true);if err!=nil{t.Fatal(err)}
	_,approved,err:=buildGuardedComposedPolicy(local,421361,421361,resolvedFS,sealed,resolvedBudget,resolvedAggregate,&baseline,response.HostID,response)
	sealed.Close();if err!=nil{t.Fatal(err)}
	if err:=os.Remove(marker("composed-remote"));err!=nil{t.Fatal(err)}
	state.Store(5);calls.Store(0)
	if err:=restartGuardedAgent(previous,approved,argv("composed-remote"));err==nil||!strings.Contains(err.Error(),"digest mismatch"){t.Fatalf("stale composed restart approval: %v",err)}
	assertAbsent("composed-remote");count(allow,0);count(deny,0)
	state.Store(0);calls.Store(0)
	if err:=restartGuardedAgent(previous,approved,argv("composed-remote"));err!=nil{t.Fatal(err)}
	assertRan("composed-remote");count(allow,1);count(deny,0)
	if calls.Load()!=2{t.Fatal("approved restart did not use exact composed acquisition")}
	t.Log("KERNEL PROOF: changed v7 version refused restart; matching explicit approval admitted fresh protected workload")

	// First two fetches authorize launch; the first periodic refresh changes
	// the version. Payload writes its marker then stays alive until killed.
	state.Store(4);calls.Store(0);previous=""
	if err:=runGuardedAgentWithPinCheckpoint(argv("composed-watchdog"),"",remember);err==nil||!strings.Contains(err.Error(),"active guarded policy authorization lost"){t.Fatalf("expected active composed watchdog revocation: %v",err)}
	assertRan("composed-watchdog");count(allow,1);count(deny,0)
	if calls.Load()<3||!guardedCgroupName.MatchString(previous){t.Fatal("watchdog or pinned child evidence absent")}
	if _,err:=os.Lstat(filepath.Join(p.Path,previous));!os.IsNotExist(err){t.Fatalf("revoked cgroup retained: %v",err)}
	pinBase,err:=guardedPinPath(previous);if err!=nil{t.Fatal(err)}
	for _,suffix:=range guardedNetworkPinSuffixes{if _,err:=os.Lstat(pinBase+suffix);!os.IsNotExist(err){t.Fatalf("revoked pin retained: %v",err)}}
	if _,err:=os.Lstat(guardedLaunchRecordPath(previous));!os.IsNotExist(err){t.Fatalf("revoked provenance retained: %v",err)}
	t.Log("KERNEL PROOF: periodic v7 authorization change terminates live protected workload before normal exit, with cgroup/pins/provenance cleaned")
}

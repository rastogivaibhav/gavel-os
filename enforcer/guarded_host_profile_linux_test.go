//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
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
		for _, key := range []string{"GAVEL_SYNTHETIC_CREDENTIAL","AWS_SECRET_ACCESS_KEY","OPENAI_API_KEY","PYTHONPATH","HOME","GAVEL_AGENT_HOST_PROFILE"} {
			if _, present := os.LookupEnv(key); present { t.Fatalf("ambient environment leaked: %s",key) }
		}
		if os.Getenv("PATH") != "/usr/bin:/bin" || os.Getenv("LANG") != "C" { t.Fatal("strict environment missing") }
		if wd, err := os.Getwd(); err != nil || wd != "/" { t.Fatalf("unsafe cwd: %q %v",wd,err) }
	}
	data, err := os.ReadFile(filepath.Join(root,"private","secret"))
	if control {
		if err != nil || string(data) != "synthetic" { t.Fatalf("positive secret read: %v",err) }
	} else if !errors.Is(err,syscall.EACCES) && !errors.Is(err,syscall.EPERM) { t.Fatalf("secret read not denied: %v",err) }
	conn, err := net.DialTimeout("tcp4",allow,time.Second)
	if err != nil { t.Fatalf("allowed endpoint: %v",err) }
	conn.Close()
	conn, err = net.DialTimeout("tcp4",deny,time.Second)
	if control {
		if err != nil { t.Fatalf("positive denied-endpoint control: %v",err) }
		conn.Close()
	} else {
		if conn != nil { conn.Close(); t.Fatal("prohibited connection succeeded") }
		if !errors.Is(err,syscall.EPERM) && !errors.Is(err,syscall.EACCES) { t.Fatalf("expected kernel denial: %v",err) }
	}
	if err := os.WriteFile(filepath.Join(root,"storage","work",mode),[]byte("ran"),0600); err != nil { t.Fatal(err) }
	if mode == "parent" {
		cmd := exec.Command(binary,"-test.run=^TestGuardedHostProfilePayload$","-test.v","--","gavel-strict-probe","child",root,allow,deny,binary)
		cmd.Stdin,cmd.Stdout,cmd.Stderr = os.Stdin,os.Stdout,os.Stderr
		if err := cmd.Run(); err != nil { t.Fatalf("strict descendant: %v",err) }
	}
}

func TestKernelGuardedStrictHostProfile(t *testing.T) {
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
}

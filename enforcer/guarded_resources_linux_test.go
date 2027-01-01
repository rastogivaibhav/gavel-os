//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestGuardedResourceBudgetValidation(t *testing.T) {
	t.Setenv(guardedCPUBudgetEnv,"250")
	t.Setenv(guardedMemoryBudgetEnv,"67108864")
	t.Setenv(guardedPidsBudgetEnv,"16")
	setStorageFixtureEnv(t,"/mnt/gavel-unit-storage")
	b,err:=guardedResourceBudgetFromEnv(true)
	if err!=nil||b.CPUMillicores!=250||b.MemoryBytes!=67108864||b.PidsMax!=16{t.Fatalf("budget: %+v %v",b,err)}
	if b.limits()[0].value!="25000 100000"{t.Fatal("CPU conversion")}
	if _,err:=guardedResourceBudgetFromEnv(false);err==nil{t.Fatal("legacy silently ignored budget")}
	for _,tc:=range []struct{key,value string}{
		{guardedCPUBudgetEnv,""},{guardedCPUBudgetEnv,"max"},{guardedCPUBudgetEnv,"0"},
		{guardedCPUBudgetEnv,"9"},{guardedCPUBudgetEnv,"100001"},
		{guardedMemoryBudgetEnv,"max"},{guardedMemoryBudgetEnv,"67108865"},
		{guardedMemoryBudgetEnv,"1"},{guardedPidsBudgetEnv,"0"},
		{guardedPidsBudgetEnv,"32769"},{guardedPidsBudgetEnv,"-1"},
		{guardedStorageRootEnv,""},{guardedStorageBytesEnv,"0"},{guardedStorageBytesEnv,"33554433"},{guardedStorageInodesEnv,"0"},
	}{
		t.Run(tc.key+"="+tc.value,func(t *testing.T){
			t.Setenv(tc.key,tc.value)
			if _,err:=guardedResourceBudgetFromEnv(true);err==nil{t.Fatal("invalid budget accepted")}
		})
	}
	if err:=applyGuardedResourceBudget(t.TempDir(),b);err==nil{t.Fatal("non-cgroup directory accepted")}
	t.Setenv(guardedHostProfileEnv,"strict")
	f,err:=guardedSeccompFile(true);if err!=nil{t.Fatal(err)};defer f.Close()
	cfg:=LinuxEnforcerConfig{ProtectAll:true,TCPOnly:true}
	a,err:=guardedPolicyDigestWithBudget(cfg,42,42,"local_env",nil,f,b);if err!=nil{t.Fatal(err)}
	changed:=*b;changed.PidsMax++
	d,err:=guardedPolicyDigestWithBudget(cfg,42,42,"local_env",nil,f,&changed)
	if err!=nil||a==d{t.Fatal("resource budget not bound to digest")}
	changed=*b;changed.StorageInodes++
	d,err=guardedPolicyDigestWithBudget(cfg,42,42,"local_env",nil,f,&changed)
	if err!=nil||a==d{t.Fatal("storage budget not bound to digest")}
}

// Only run bounded synthetic operations in a disposable kernel acceptance VM.
// Each mode has a finite work envelope even without cgroup enforcement.
func TestGuardedResourcePayload(t *testing.T) {
	args:=os.Args
	if len(args)<5||args[len(args)-4]!="gavel-resource-probe"{t.Skip("resource fixture")}
	mode,marker,binary:=args[len(args)-3],args[len(args)-2],args[len(args)-1]
	if os.Geteuid()!=421362{t.Fatal("unexpected fixture UID")}
	runtime.GOMAXPROCS(1)
	switch mode{
	case "cpu":
		// A bounded CPU-time demand; host verifies actual throttling counters.
		deadline:=time.Now().Add(1800*time.Millisecond)
		var n uint64=1
		for time.Now().Before(deadline){n=n*1664525+1013904223}
		runtime.KeepAlive(n)
	case "pids","pids-control","pids-artex","pids-artex-control":
		// Bounded synthetic controls only; the external wrapper comparison
		// has a separate finite envelope for its additional runtime tasks.
		limit:=16
		if mode=="pids-artex"||mode=="pids-artex-control"{limit=32}
		var children []*exec.Cmd
		denied:=false
		defer func(){for _,c:=range children{_ = c.Process.Kill();_ = c.Wait()}}()
		for i:=0;i<limit;i++{
			c:=exec.Command("/usr/bin/sleep","4")
			c.Stdin,c.Stdout,c.Stderr=os.Stdin,os.Stdout,os.Stderr
			err:=c.Start()
			if err!=nil{
				if !errors.Is(err,syscall.EAGAIN){t.Fatalf("unexpected process error: %v",err)}
				denied=true;break
			}
			children=append(children,c)
		}
		if (mode=="pids"||mode=="pids-artex")!=denied||len(children)==0{t.Fatalf("task limit result: children=%d denied=%v",len(children),denied)}
	case "memory","memory-control":
		// Exactly 96 MiB, with one write per page to force real charging.
		data,err:=unix.Mmap(-1,0,96<<20,unix.PROT_READ|unix.PROT_WRITE,unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
		if err!=nil{t.Fatal(err)}
		for i:=0;i<len(data);i+=os.Getpagesize(){data[i]=1}
		runtime.KeepAlive(data)
		if err:=unix.Munmap(data);err!=nil{t.Fatal(err)}
	case "child":
		// This is an ordinary descendant, not another supervisor.
		if err:=os.WriteFile(marker,[]byte("ran"),0600);err!=nil{t.Fatal(err)}
		return
	case "normal":
		c:=exec.Command(binary,"-test.run=^TestGuardedResourcePayload$","--","gavel-resource-probe","child",marker+".child",binary)
		c.Stdin,c.Stdout,c.Stderr=os.Stdin,os.Stdout,os.Stderr
		if err:=c.Run();err!=nil{t.Fatal(err)}
	default:t.Fatal("unexpected fixture mode")
	}
	if err:=os.WriteFile(marker,[]byte("ran"),0600);err!=nil{t.Fatal(err)}
}

func TestKernelGuardedResourceBudgets(t *testing.T) {
	if os.Getenv("GAVEL_RUN_KERNEL_TESTS")!="1"{t.Skip("requires authorized disposable VM")}
	if os.Geteuid()!=0{t.Fatal("requires root")}
	mountRoot,err:=os.MkdirTemp("/mnt","gavel-budget-");if err!=nil{t.Fatal(err)}
	t.Cleanup(func(){_ = os.Remove(mountRoot)})
	mountStorageFixture(t,mountRoot,421362)
	root:=filepath.Join(mountRoot,"work")
	exe,err:=os.Executable();if err!=nil{t.Fatal(err)}
	argv:=func(mode string)[]string{return artexFixtureArgv(t, []string{exe,"-test.run=^TestGuardedResourcePayload$","-test.v","--","gavel-resource-probe",mode,filepath.Join(root,mode),exe})}
	marker:=func(mode string,want bool){
		t.Helper()
		data,err:=os.ReadFile(filepath.Join(root,mode))
		if want{if err!=nil||string(data)!="ran"{t.Fatalf("marker %s: %q %v",mode,data,err)}}else if !os.IsNotExist(err){t.Fatalf("unexpected marker %s: %v",mode,err)}
	}
	pidsMode,pidsControl,pidsBudget:="pids","pids-control","16"
	if os.Getenv("GAVEL_ARTEX_COMPONENT")!=""{
		pidsMode,pidsControl,pidsBudget="pids-artex","pids-artex-control","32"
		t.Log("ARTEX fixture-specific finite task budget: 32; original fixture remains 16")
	}
	for _,mode:=range []string{pidsControl,"memory-control"}{
		controlArgs:=argv(mode)
		cmd:=exec.Command(controlArgs[0],controlArgs[1:]...)
		cmd.SysProcAttr=&syscall.SysProcAttr{Credential:&syscall.Credential{Uid:421362,Gid:421362}}
		if out,err:=cmd.CombinedOutput();err!=nil{t.Fatalf("positive control %s: %v %s",mode,err,out)}
		marker(mode,true)
	}
	read,execute:=[]string{root,exe,"/usr/bin/sleep"},[]string{exe,"/usr/bin/sleep"}
	for _,path:=range []string{"/usr/lib","/lib","/lib64","/etc/ld.so.cache"}{
		if _,err:=os.Stat(path);err!=nil{continue}
		read=append(read,path);if path!="/etc/ld.so.cache"{execute=append(execute,path)}
	}
	read,execute=artexFixturePaths(t,read,execute)
	raw,err:=json.Marshal(guardedFilesystemPolicy{Read:read,Write:[]string{root},Execute:execute});if err!=nil{t.Fatal(err)}
	for _,key:=range []string{"GAVEL_MACHINE_KEY","GAVEL_POLICY_AUTHORITY","GAVEL_BLOCKED_IPS","GAVEL_BLOCKED_IPV6","GAVEL_MONITORED_PIDS","GAVEL_PROXY_IPV4","GAVEL_PROXY_PORT"}{t.Setenv(key,"")}
	t.Setenv("GAVEL_AGENT_UID","421362")
	t.Setenv("GAVEL_AGENT_GID","421362")
	t.Setenv(guardedHostProfileEnv,"strict")
	t.Setenv(guardedFilesystemProfileEnv,"isolated")
	t.Setenv(guardedFilesystemEnv,string(raw))
	t.Setenv(guardedNetProfileEnv,"tcp-services")
	t.Setenv(guardedTCPAllowEnv,"[]")
	t.Setenv(guardedCPUBudgetEnv,"250")
	t.Setenv(guardedMemoryBudgetEnv,"67108864")
	t.Setenv(guardedPidsBudgetEnv,pidsBudget)

	// Fail closed before the payload if a budget is invalid or missing.
	for _,key:=range []string{guardedCPUBudgetEnv,guardedMemoryBudgetEnv,guardedPidsBudgetEnv}{
		t.Run(key,func(t *testing.T){
			t.Setenv(key,"")
			if err:=runGuardedAgent(argv("normal"));err==nil||!strings.Contains(err.Error(),"resource budget"){t.Fatalf("missing limit accepted: %v",err)}
			marker("normal",false)
		})
	}
	// A real private cgroup with controllers intentionally not enabled:
	// the strict launcher must refuse instead of silently running unlimited.
	parent,ok:=resolveLinuxCgroupPath();if !ok{t.Fatal("no cgroup parent")}
	empty,err:=os.MkdirTemp(parent,"gavel-budget-unavailable-");if err!=nil{t.Fatal(err)}
	defer os.Remove(empty)
	t.Run("unavailable controllers",func(t *testing.T){
		t.Setenv("GAVEL_CGROUP_PATH",empty)
		if err:=runGuardedAgent(argv("normal"));err==nil||!strings.Contains(err.Error(),"install resource budget"){t.Fatalf("missing controller not refused: %v",err)}
		marker("normal",false)
	})
	run:=func(mode string,wantError bool)string{
		t.Helper()
		var output bytes.Buffer
		old:=log.Writer();log.SetOutput(&output);defer log.SetOutput(old)
		err:=runGuardedAgent(argv(mode))
		if (err!=nil)!=wantError{t.Fatalf("%s: unexpected exit %v\n%s",mode,err,output.String())}
		t.Logf("%s kernel counters: %s",mode,output.String())
		return output.String()
	}
	counter:=func(output,key string)uint64{
		t.Helper()
		match:=regexp.MustCompile(regexp.QuoteMeta(key)+`=(\d+)`).FindStringSubmatch(output)
		if len(match)!=2{t.Fatalf("missing counter %s",key)}
		value,err:=strconv.ParseUint(match[1],10,64);if err!=nil{t.Fatal(err)}
		return value
	}
	// Verify the permitted parent/child completes without hitting the task ceiling.
	output:=run("normal",false)
	marker("normal",true);marker("normal.child",true)
	if os.Getenv("GAVEL_ARTEX_COMPONENT")!=""&&counter(output,"pids.events.max")!=0{t.Fatal("permitted ARTEX fixture hit task ceiling")}
	output=run("cpu",false)
	marker("cpu",true)
	if counter(output,"cpu.stat.nr_throttled")==0||counter(output,"cpu.stat.usage_usec")>900000{t.Fatal("CPU throttle evidence missing or excessive usage")}
	output=run(pidsMode,false)
	marker(pidsMode,true)
	if counter(output,"pids.events.max")==0{t.Fatal("kernel task-limit rejection missing")}
	output=run("memory",true)
	marker("memory",false)
	if counter(output,"memory.events.oom_kill")==0{t.Fatal("no cgroup OOM kill evidence")}
	t.Log("KERNEL PROOF: strict limits refused missing controllers, throttled CPU, denied excess tasks and killed over-budget memory workload; permitted parent/child completed")
}

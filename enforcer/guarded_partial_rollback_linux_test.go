//go:build linux

package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf/link"
)

func TestRollbackSurvivorSupervisor(t *testing.T) {
	if os.Getenv("GAVEL_TEST_ROLLBACK_SUPERVISOR") != "1" { t.Skip("fixture only") }
	if os.Geteuid() != 0 || os.Getenv("GAVEL_RUN_KERNEL_TESTS") != "1" { t.Fatal("requires isolated VM") }
	exe, err := os.Executable()
	if err != nil { t.Fatal(err) }
	if err := runGuardedAgent([]string{exe,"-test.run=^TestRollbackSurvivorPayload$","-test.v"}); err != nil { t.Fatal(err) }
}

func TestRollbackSurvivorPayload(t *testing.T) {
	role := os.Getenv("GAVEL_TEST_ROLLBACK_ROLE")
	if role == "" { t.Skip("fixture only") }
	if os.Geteuid() != 421347 { t.Fatal("unexpected payload identity") }
	dir := os.Getenv("GAVEL_TEST_ROLLBACK_DIR")
	var child *exec.Cmd
	if role == "parent" {
		exe, err := os.Executable()
		if err != nil { t.Fatal(err) }
		child = exec.Command(exe,"-test.run=^TestRollbackSurvivorPayload$","-test.v")
		child.Env = append(os.Environ(),"GAVEL_TEST_ROLLBACK_ROLE=child")
		if err := child.Start(); err != nil { t.Fatal(err) }
		defer func(){ if child.ProcessState == nil { _ = child.Process.Kill(); _ = child.Wait() } }()
	} else if role != "child" { t.Fatal("unexpected role") }
	probe := func(phase string) {
		c, err := net.DialTimeout("tcp4",os.Getenv("GAVEL_TEST_ROLLBACK_ALLOW"),time.Second)
		if err != nil { t.Fatal(err) }
		c.Close()
		c, err = net.DialTimeout("tcp4",os.Getenv("GAVEL_TEST_ROLLBACK_DENY"),time.Second)
		if c != nil { c.Close() }
		if err == nil || (!strings.Contains(err.Error(),"operation not permitted") && !strings.Contains(err.Error(),"permission denied")) {
			t.Fatalf("expected kernel denial: %v",err)
		}
		if err := os.WriteFile(filepath.Join(dir,phase+"-"+role),[]byte(strconv.Itoa(os.Getpid())),0600); err != nil { t.Fatal(err) }
	}
	probe("before")
	if _,err := waitForProofFile(filepath.Join(dir,"release"),25*time.Second); err != nil { t.Fatal(err) }
	probe("after")
	if child != nil { if err := child.Wait(); err != nil { t.Fatal(err) } }
}

func TestKernelGuardedPartialRollbackSurvivor(t *testing.T) {
	if os.Getenv("GAVEL_RUN_KERNEL_TESTS") != "1" { t.Skip("requires isolated privileged VM") }
	if os.Geteuid() != 0 { t.Fatal("requires root") }
	if err := prepareGuardedPinRoot(); err != nil { t.Fatal(err) }
	parent, ok := resolveLinuxCgroupPath()
	if !ok { t.Fatal("missing cgroup parent") }
	inventory := func() string {
		t.Helper()
		var names []string
		for _, dir := range []string{parent,guardedBPFFSRoot} {
			entries,err := os.ReadDir(dir)
			if err != nil { t.Fatal(err) }
			for _, entry := range entries {
				if strings.HasPrefix(entry.Name(),"gavel-agent-") { names=append(names,filepath.Join(dir,entry.Name())) }
			}
		}
		return strings.Join(names,"\n")
	}
	baseline := inventory()
	dir,err := os.MkdirTemp("/tmp","gavel-rollback-survivor-")
	if err != nil { t.Fatal(err) }
	defer os.RemoveAll(dir)
	if err := os.Chown(dir,421347,421347); err != nil { t.Fatal(err) }
	faultDir,err := os.MkdirTemp("/tmp","gavel-rollback-fault-")
	if err != nil { t.Fatal(err) }
	defer os.RemoveAll(faultDir)
	if err := os.Chown(faultDir,421346,421346); err != nil { t.Fatal(err) }
	allow,err := net.ListenTCP("tcp4",&net.TCPAddr{IP:net.ParseIP("127.0.0.1")})
	if err != nil { t.Fatal(err) }
	defer allow.Close()
	deny,err := net.ListenTCP("tcp4",&net.TCPAddr{IP:net.ParseIP("127.0.0.2")})
	if err != nil { t.Fatal(err) }
	defer deny.Close()
	exe,err := os.Executable()
	if err != nil { t.Fatal(err) }
	env := append(os.Environ(),"GAVEL_MACHINE_KEY=","GAVEL_POLICY_AUTHORITY=","GAVEL_BLOCKED_IPS=127.0.0.2","GAVEL_MONITORED_PIDS=123")
	ctx,cancel := context.WithTimeout(context.Background(),45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx,exe,"-test.run=^TestRollbackSurvivorSupervisor$","-test.v","-test.timeout=40s")
	cmd.Env = append(append([]string{},env...),"GAVEL_AGENT_UID=421347","GAVEL_AGENT_GID=421347","GAVEL_TEST_ROLLBACK_SUPERVISOR=1","GAVEL_TEST_ROLLBACK_ROLE=parent","GAVEL_TEST_ROLLBACK_DIR="+dir,"GAVEL_TEST_ROLLBACK_ALLOW="+allow.Addr().String(),"GAVEL_TEST_ROLLBACK_DENY="+deny.Addr().String())
	var logs bytes.Buffer
	cmd.Stdout=&logs
	cmd.Stderr=&logs
	if err:=cmd.Start();err!=nil {t.Fatal(err)}
	done:=make(chan error,1)
	go func(){done<-cmd.Wait()}()
	defer func(){
		_ = os.WriteFile(filepath.Join(dir,"release"),[]byte("go"),0644)
		if done!=nil {
			select { case <-done: case <-time.After(5*time.Second): cancel(); <-done }
			t.Log(logs.String())
		}
	}()
	proofPID:=func(phase,role string) int {
		t.Helper()
		raw,err:=waitForProofFile(filepath.Join(dir,phase+"-"+role),10*time.Second)
		if err!=nil {t.Fatal(err)}
		pid,err:=strconv.Atoi(string(raw))
		if err!=nil {t.Fatal(err)}
		return pid
	}
	pp,cp:=proofPID("before","parent"),proofPID("before","child")
	if pp==cp {t.Fatal("parent and child must be distinct")}
	name,err:=guardedCgroupNameForPID(pp)
	if err!=nil {t.Fatal(err)}
	childName,err:=guardedCgroupNameForPID(cp)
	if err!=nil||childName!=name {t.Fatalf("descendant scope mismatch: %s %v",childName,err)}
	base,err:=guardedPinPath(name)
	if err!=nil {t.Fatal(err)}
	checkPins:=func(){
		t.Helper()
		for _,suffix:=range guardedNetworkPinSuffixes {
			l,err:=link.LoadPinnedLink(base+suffix,nil)
			if err!=nil {t.Fatal(err)}
			l.Close()
		}
	}
	checkPins()
	liveInventory:=inventory()
	if liveInventory==baseline {t.Fatal("survivor did not create guarded state")}
	marker:=filepath.Join(faultDir,"failed")
	fault:=exec.CommandContext(ctx,exe,"-test.run=^TestEnforcementFaultSupervisor$","-test.v","-test.timeout=15s")
	fault.Env=append(append([]string{},env...),"GAVEL_AGENT_UID=421346","GAVEL_AGENT_GID=421346","GAVEL_TEST_ENFORCEMENT_FAULT=partial-pin","GAVEL_TEST_ENFORCEMENT_MARKER="+marker)
	out,err:=fault.CombinedOutput()
	t.Log(string(out))
	if err!=nil || !strings.Contains(string(out),"KERNEL PROOF: partial-pin admission result:") {t.Fatalf("partial failure fixture failed: %v",err)}
	for _,suffix:=range []string{".parent",".child"} {
		if _,err:=os.Stat(marker+suffix);!os.IsNotExist(err){t.Fatalf("failed workload executed or marker uncertain: %v",err)}
	}
	if after:=inventory();after!=liveInventory {t.Fatalf("rollback changed unrelated guarded state: before=%q after=%q",liveInventory,after)}
	checkPins()
	if err:=syscallKillZero(pp);err!=nil {t.Fatal(err)}
	if err:=syscallKillZero(cp);err!=nil {t.Fatal(err)}
	if err:=os.WriteFile(filepath.Join(dir,"release"),[]byte("go"),0644);err!=nil {t.Fatal(err)}
	if proofPID("after","parent")!=pp || proofPID("after","child")!=cp {t.Fatal("survivor identities changed")}
	select {
	case err:=<-done:
		done=nil
		t.Log(logs.String())
		if err!=nil {t.Fatal(err)}
	case <-ctx.Done(): t.Fatal(ctx.Err())
	}
	if after:=inventory();after!=baseline {t.Fatalf("unexpected residual state: %q",after)}
	for i:=0;i<4;i++ {
		if err:=allow.SetDeadline(time.Now().Add(time.Second));err!=nil {t.Fatal(err)}
		c,err:=allow.AcceptTCP()
		if err!=nil {t.Fatal(err)}
		c.Close()
	}
	if err:=deny.SetDeadline(time.Now().Add(100*time.Millisecond));err!=nil {t.Fatal(err)}
	c,err:=deny.AcceptTCP()
	if c!=nil {c.Close();t.Fatal("denied receiver observed traffic")}
	if ne,ok:=err.(net.Error);!ok||!ne.Timeout(){t.Fatalf("negative receiver: %v",err)}
	t.Log("KERNEL PROOF: partial rollback left original parent and descendant enforcement intact; four allowed connections, zero denied receiver connections, no residual state")
}

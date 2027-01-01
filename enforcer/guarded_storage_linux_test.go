//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func setStorageFixtureEnv(t *testing.T,root string){
	t.Helper()
	t.Setenv(guardedStorageRootEnv,root)
	t.Setenv(guardedStorageBytesEnv,"8388608")
	t.Setenv(guardedStorageInodesEnv,"128")
}

// Mount ONLY inside an authorized disposable VM. Production never creates,
// remounts or changes a host filesystem automatically.
func mountStorageFixture(t *testing.T,root string,uid int){
	t.Helper()
	if os.Getenv("GAVEL_RUN_KERNEL_TESTS")!="1"||os.Geteuid()!=0{t.Fatal("requires disposable privileged VM")}
	if err:=unix.Mount("tmpfs",root,"tmpfs",unix.MS_NODEV|unix.MS_NOSUID|unix.MS_NOEXEC,"size=8388608,nr_inodes=128,noswap,mode=0755");err!=nil{t.Fatal(err)}
	t.Cleanup(func(){
		if err:=unix.Unmount(root,0);err!=nil{t.Errorf("fixture unmount: %v",err)}
	})
	work:=filepath.Join(root,"work")
	if err:=os.Mkdir(work,0700);err!=nil{t.Fatal(err)}
	if err:=os.Chown(work,uid,uid);err!=nil{t.Fatal(err)}
	setStorageFixtureEnv(t,root)
}

func TestGuardedStorageMountValidation(t *testing.T){
	root:="/mnt/gavel-test"
	good:="11 10 0:71 / "+root+" rw,nosuid,nodev,noexec - tmpfs tmpfs rw,noswap,size=8192k,nr_inodes=128\n"
	if err:=validateStorageMountInfo(good,root);err!=nil{t.Fatal(err)}
	for _,bad:=range []string{
		"",strings.Replace(good,"noswap,","",1),
		strings.Replace(good,"noexec","relatime",1),
		strings.Replace(good,"- tmpfs","- ext4",1),
		strings.Replace(good,"0:71 / ","0:71 /work ",1),
		good+strings.Replace(good,root,"/mnt/alias",1),
		good+strings.Replace(strings.Replace(good,root,root+"/nested",1),"0:71","0:72",1),
		good+good,
	}{if err:=validateStorageMountInfo(bad,root);err==nil{t.Fatalf("invalid mount accepted: %q",bad)}}
	for _,bad:=range []string{"","/","/tmp/../mnt/a","/proc/x","/sys/x","/run/x","/mnt/a b"}{
		if storagePathValid(bad){t.Fatalf("unsafe root accepted: %s",bad)}
	}
}

// Finite synthetic fixture, bounded even if a kernel limit is absent.
// The child shares the parent's filesystem budget; no host disk fill test.
func TestGuardedStoragePayload(t *testing.T){
	a:=os.Args
	if len(a)<6||a[len(a)-5]!="gavel-storage-probe"{t.Skip("storage fixture")}
	mode,work,outside,exe:=a[len(a)-4],a[len(a)-3],a[len(a)-2],a[len(a)-1]
	if os.Geteuid()!=421363{t.Fatal("unexpected fixture UID")}
	if mode=="control"{
		if err:=os.WriteFile(outside,[]byte("control"),0600);err!=nil{t.Fatal(err)}
		return
	}
	if err:=os.WriteFile(outside,[]byte("changed"),0600);!errors.Is(err,syscall.EACCES)&&!errors.Is(err,syscall.EPERM){t.Fatalf("outside write must be denied: %v",err)}
	write:=func(name string,blocks int,wantFull bool){
		t.Helper()
		f,err:=os.OpenFile(filepath.Join(work,name),os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)
		if err!=nil{t.Fatal(err)}
		defer f.Close()
		buf:=make([]byte,64<<10)
		full:=false
		for i:=0;i<blocks;i++{
			n,err:=f.Write(buf)
			if errors.Is(err,syscall.ENOSPC){full=true;break}
			if err!=nil||n!=len(buf){t.Fatalf("unexpected write result: %d %v",n,err)}
		}
		if full!=wantFull{t.Fatalf("capacity result full=%v expected=%v",full,wantFull)}
	}
	inodes:=func(prefix string,n int,wantFull bool){
		t.Helper()
		full:=false
		for i:=0;i<n;i++{
			f,err:=os.OpenFile(filepath.Join(work,fmt.Sprintf("%s-%d",prefix,i)),os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)
			if errors.Is(err,syscall.ENOSPC){full=true;break}
			if err!=nil{t.Fatal(err)}
			if err:=f.Close();err!=nil{t.Fatal(err)}
		}
		if full!=wantFull{t.Fatalf("inode result full=%v expected=%v",full,wantFull)}
	}
	child:=func(mode string){
		t.Helper()
		c:=exec.Command(exe,"-test.run=^TestGuardedStoragePayload$","-test.v","--","gavel-storage-probe",mode,work,outside,exe)
		c.Stdin,c.Stdout,c.Stderr=os.Stdin,os.Stdout,os.Stderr
		if err:=c.Run();err!=nil{t.Fatal(err)}
	}
	switch mode{
	case "bytes-parent":
		write("parent-data",64,false)
		child("bytes-child")
	case "bytes-child":write("child-data",96,true)
	case "inodes-parent":
		inodes("parent-file",64,false)
		child("inodes-child")
	case "inodes-child":inodes("child-file",80,true)
	case "normal":
		if err:=os.WriteFile(filepath.Join(work,"normal"),[]byte("ran"),0600);err!=nil{t.Fatal(err)}
	default:t.Fatal("unexpected fixture mode")
	}
}

func TestKernelGuardedStorageBudget(t *testing.T){
	if os.Getenv("GAVEL_RUN_KERNEL_TESTS")!="1"{t.Skip("requires authorized disposable VM")}
	if os.Geteuid()!=0{t.Fatal("requires root")}
	root,err:=os.MkdirTemp("/mnt","gavel-storage-");if err!=nil{t.Fatal(err)}
	t.Cleanup(func(){if err:=os.Remove(root);err!=nil{t.Errorf("fixture cleanup: %v",err)}})
	mountStorageFixture(t,root,421363)
	work:=filepath.Join(root,"work")
	outdir,err:=os.MkdirTemp("/tmp","gavel-storage-control-");if err!=nil{t.Fatal(err)}
	defer os.RemoveAll(outdir)
	if err:=os.Chmod(outdir,0755);err!=nil{t.Fatal(err)}
	outside:=filepath.Join(outdir,"sentinel")
	if err:=os.WriteFile(outside,[]byte("original"),0666);err!=nil{t.Fatal(err)}
	if err:=os.Chmod(outside,0666);err!=nil{t.Fatal(err)}
	exe,err:=os.Executable();if err!=nil{t.Fatal(err)}
	argv:=func(mode string)[]string{return artexFixtureArgv(t, []string{exe,"-test.run=^TestGuardedStoragePayload$","-test.v","--","gavel-storage-probe",mode,work,outside,exe})}
	controlArgs:=argv("control")
	control:=exec.Command(controlArgs[0],controlArgs[1:]...)
	control.SysProcAttr=&syscall.SysProcAttr{Credential:&syscall.Credential{Uid:421363,Gid:421363}}
	if out,err:=control.CombinedOutput();err!=nil{t.Fatalf("same-UID positive control: %v %s",err,out)}
	if raw,err:=os.ReadFile(outside);err!=nil||string(raw)!="control"{t.Fatal("positive control effect missing")}
	if err:=os.WriteFile(outside,[]byte("original"),0666);err!=nil{t.Fatal(err)}
	read,execute:=[]string{work,exe},[]string{exe}
	for _,path:=range []string{"/usr/lib","/lib","/lib64","/etc/ld.so.cache"}{
		if _,err:=os.Stat(path);err!=nil{continue}
		read=append(read,path);if path!="/etc/ld.so.cache"{execute=append(execute,path)}
	}
	read,execute=artexFixturePaths(t,read,execute)
	policy:=func(write []string)string{
		t.Helper()
		raw,err:=json.Marshal(guardedFilesystemPolicy{Read:read,Write:write,Execute:execute})
		if err!=nil{t.Fatal(err)}
		return string(raw)
	}
	for _,key:=range []string{"GAVEL_MACHINE_KEY","GAVEL_POLICY_AUTHORITY","GAVEL_BLOCKED_IPS","GAVEL_BLOCKED_IPV6","GAVEL_MONITORED_PIDS","GAVEL_PROXY_IPV4","GAVEL_PROXY_PORT"}{t.Setenv(key,"")}
	t.Setenv("GAVEL_AGENT_UID","421363")
	t.Setenv("GAVEL_AGENT_GID","421363")
	t.Setenv(guardedHostProfileEnv,"strict")
	t.Setenv(guardedFilesystemProfileEnv,"isolated")
	t.Setenv(guardedFilesystemEnv,policy([]string{work}))
	t.Setenv(guardedNetProfileEnv,"tcp-services")
	t.Setenv(guardedTCPAllowEnv,"[]")
	t.Setenv(guardedCPUBudgetEnv,"500")
	t.Setenv(guardedMemoryBudgetEnv,"67108864")
	t.Setenv(guardedPidsBudgetEnv,"64")
	for _,tc:=range []struct{key,value string}{
		{guardedStorageRootEnv,outdir},
		{guardedStorageBytesEnv,"16777216"},
		{guardedStorageInodesEnv,"256"},
		{guardedFilesystemEnv,policy([]string{work,outside})},
	}{
		t.Run(tc.key,func(t *testing.T){
			t.Setenv(tc.key,tc.value)
			if err:=runGuardedAgent(argv("normal"));err==nil||!strings.Contains(err.Error(),"storage budget"){t.Fatalf("invalid storage admission: %v",err)}
			if _,err:=os.Stat(filepath.Join(work,"normal"));!os.IsNotExist(err){t.Fatal("payload executed")}
		})
	}
	if err:=runGuardedAgent(argv("normal"));err!=nil{t.Fatal(err)}
	if err:=os.Remove(filepath.Join(work,"normal"));err!=nil{t.Fatal(err)}
	if err:=runGuardedAgent(argv("bytes-parent"));err!=nil{t.Fatal(err)}
	var st unix.Statfs_t
	if err:=unix.Statfs(root,&st);err!=nil{t.Fatal(err)}
	if st.Bfree!=0{t.Fatalf("expected full byte budget, free blocks=%d",st.Bfree)}
	for _,name:=range []string{"parent-data","child-data"}{if err:=os.Remove(filepath.Join(work,name));err!=nil{t.Fatal(err)}}
	if err:=runGuardedAgent(argv("inodes-parent"));err!=nil{t.Fatal(err)}
	if err:=unix.Statfs(root,&st);err!=nil{t.Fatal(err)}
	if st.Ffree!=0{t.Fatalf("expected full inode budget, free inodes=%d",st.Ffree)}
	if raw,err:=os.ReadFile(outside);err!=nil||string(raw)!="original"{t.Fatalf("protected host file changed: %q %v",raw,err)}
	t.Log("KERNEL PROOF: parent and child share byte and inode ceilings; ENOSPC observed, host control file unchanged, invalid admission refused")
}

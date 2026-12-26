//go:build linux

package main

import (
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "os"
 "os/exec"
 "path/filepath"
 "strconv"
 "strings"
 "syscall"
 "testing"
 "time"

 "golang.org/x/sys/unix"
)

// All writes are bounded and confined to synthetic, individually capped mounts.
func TestAggregatePoolPayload(t *testing.T){
 a:=os.Args
 if len(a)<4||a[len(a)-3]!="aggregate-pool-probe"{t.Skip("synthetic fixture")}
 mode,work:=a[len(a)-2],a[len(a)-1]
 uid:=os.Geteuid()
 if uid!=421371&&uid!=421372&&uid!=421366{t.Fatal("unexpected fixture identity")}
 sentinel:=func(){
  path:=filepath.Join(work,"recovered")
  data:=bytes.Repeat([]byte{0x5a},64<<10)
  if err:=os.WriteFile(path,data,0600);err!=nil{t.Fatal(err)}
  got,err:=os.ReadFile(path);if err!=nil||!bytes.Equal(got,data){t.Fatal("sentinel mismatch")}
  if err:=os.Remove(path);err!=nil{t.Fatal(err)}
 }
 if mode=="service"||mode=="recovery"{sentinel();fmt.Println("pool-recovery-verified");return}
 if uid==421366{t.Fatal("service cannot run pressure fixture")}
 var names []string
 full:=false
 switch mode{
 case "bytes":
  path:=filepath.Join(work,"data")
  f,err:=os.OpenFile(path,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600);if err!=nil{t.Fatal(err)}
  names=append(names,path)
  data:=bytes.Repeat([]byte{0x3c},64<<10)
  for i:=0;i<144;i++{
   n,e:=f.Write(data)
   if errors.Is(e,syscall.ENOSPC){full=true;break}
   if e!=nil||n!=len(data){f.Close();t.Fatalf("write: %d %v",n,e)}
  }
  if err:=f.Close();err!=nil{t.Fatal(err)}
 case "inodes":
  for i:=0;i<144;i++{
   path:=filepath.Join(work,fmt.Sprintf("file-%03d",i))
   f,e:=os.OpenFile(path,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
   if errors.Is(e,syscall.ENOSPC){full=true;break}
   if e!=nil{t.Fatal(e)}
   names=append(names,path)
   if e=f.Close();e!=nil{t.Fatal(e)}
  }
 default:t.Fatal("unknown pressure mode")
 }
 if !full{t.Fatal("expected ENOSPC")}
 fmt.Println("pool-pressure-ENOSPC")
 // Hold bounded pressure while the independent service is exercised.
 time.Sleep(3*time.Second)
 for _,name:=range names{if err:=os.Remove(name);err!=nil{t.Fatal(err)}}
 sentinel()
 fmt.Println("pool-recovery-verified")
}

func TestAggregatePoolSupervisor(t *testing.T){
 a:=os.Args
 if len(a)<4||a[len(a)-3]!="aggregate-pool-supervisor"{t.Skip("synthetic supervisor")}
 if os.Getenv("GAVEL_RUN_KERNEL_TESTS")!="1"||os.Geteuid()!=0{t.Fatal("requires authorized disposable VM")}
 exe,err:=os.Executable();if err!=nil{t.Fatal(err)}
 argv:=artexFixtureArgv(t,[]string{exe,"-test.run=^TestAggregatePoolPayload$","-test.v","--","aggregate-pool-probe",a[len(a)-2],a[len(a)-1]})
 if err:=runGuardedAgent(argv);err!=nil{t.Fatal(err)}
}

func TestKernelAggregateStorageConcurrent(t *testing.T){
 if os.Getenv("GAVEL_RUN_KERNEL_TESTS")!="1"{t.Skip("authorized disposable VM only")}
 if os.Geteuid()!=0{t.Fatal("requires root")}
 parent,ok:=resolveLinuxCgroupPath();if !ok{t.Fatal("no cgroup parent")}
 p:=&aggregateParentPolicy{CPUMillicores:1000,MemoryBytes:256<<20,PidsMax:128}
 provisionReservedFixture(t,parent,p)
 pool,err:=os.MkdirTemp("/mnt","gavel-concurrent-pool-");if err!=nil{t.Fatal(err)}
 t.Cleanup(func(){if err:=os.Remove(pool);err!=nil{t.Error(err)}})
 // Permit traversal to independently UID-restricted work directories.
 // The inventory remains root-owned and non-writable to workloads.
 if err:=os.Chmod(pool,0755);err!=nil{t.Fatal(err)}
 p.StoragePool=pool;p.StoragePoolBytes=16<<20;p.StoragePoolInodes=256
 roots:=[]string{filepath.Join(pool,"a"),filepath.Join(pool,"b")}
 for i,root:=range roots{
  if err:=os.Mkdir(root,0755);err!=nil{t.Fatal(err)}
  t.Cleanup(func(){if err:=os.Remove(root);err!=nil{t.Error(err)}})
  mountStorageFixture(t,root,421371+i)
 }
 serviceRoot,err:=os.MkdirTemp("/mnt","gavel-essential-storage-");if err!=nil{t.Fatal(err)}
 t.Cleanup(func(){if err:=os.Remove(serviceRoot);err!=nil{t.Error(err)}})
 mountStorageFixture(t,serviceRoot,421366)
 contract,err:=json.Marshal(p);if err!=nil{t.Fatal(err)}
 exe,err:=os.Executable();if err!=nil{t.Fatal(err)}
 worker:=func(ctx context.Context,i int,mode string)*exec.Cmd{
  t.Helper()
  root:=roots[i];work:=filepath.Join(root,"work")
  read,execute:=[]string{work,exe},[]string{exe}
  for _,path:=range []string{"/usr/lib","/lib","/lib64","/etc/ld.so.cache"}{
   if _,e:=os.Stat(path);e!=nil{continue}
   read=append(read,path);if path!="/etc/ld.so.cache"{execute=append(execute,path)}
  }
  read,execute=artexFixturePaths(t,read,execute)
  policy,e:=json.Marshal(guardedFilesystemPolicy{Read:read,Write:[]string{work},Execute:execute});if e!=nil{t.Fatal(e)}
  uid:=strconv.Itoa(421371+i)
  cmd:=exec.CommandContext(ctx,exe,"-test.run=^TestAggregatePoolSupervisor$","-test.v","--","aggregate-pool-supervisor",mode,work)
  cmd.Env=append(os.Environ(),"GOMAXPROCS=1","GAVEL_CGROUP_PATH="+p.Path,aggregateParentEnv+"="+string(contract),
   "GAVEL_AGENT_UID="+uid,"GAVEL_AGENT_GID="+uid,"GAVEL_MACHINE_KEY=","GAVEL_POLICY_AUTHORITY=","GAVEL_BLOCKED_IPS=","GAVEL_BLOCKED_IPV6=","GAVEL_MONITORED_PIDS=","GAVEL_PROXY_IPV4=","GAVEL_PROXY_PORT=",
   guardedHostProfileEnv+"=strict",guardedFilesystemProfileEnv+"=isolated",guardedFilesystemEnv+"="+string(policy),guardedNetProfileEnv+"=tcp-services",guardedTCPAllowEnv+"=[]",
   guardedCPUBudgetEnv+"=500",guardedMemoryBudgetEnv+"=67108864",guardedPidsBudgetEnv+"=32",guardedStorageRootEnv+"="+root,guardedStorageBytesEnv+"=8388608",guardedStorageInodesEnv+"=128")
  return cmd
 }
 full:=func(mode string)bool{
  for _,root:=range roots{
   var st unix.Statfs_t
   if err:=unix.Statfs(root,&st);err!=nil{t.Fatal(err)}
   if mode=="bytes"&&st.Bfree!=0||mode=="inodes"&&st.Ffree!=0{return false}
  }
  return true
 }
 for _,mode:=range []string{"bytes","inodes"}{
  t.Run(mode,func(t *testing.T){
   ctx,cancel:=context.WithTimeout(context.Background(),12*time.Second);defer cancel()
   type result struct{out []byte;err error}
   done:=make(chan result,2)
   for i:=0;i<2;i++{cmd:=worker(ctx,i,mode);go func(){out,err:=cmd.CombinedOutput();done<-result{out,err}}()}
   // Always join both supervisors before any fixture cleanup, even on failure.
   joined:=0
   defer func(){cancel();for joined<2{<-done;joined++}}()
   deadline:=time.Now().Add(6*time.Second)
   for !full(mode)&&time.Now().Before(deadline){time.Sleep(20*time.Millisecond)}
   if !full(mode){t.Fatal("both storage mounts did not reach exhaustion concurrently")}
   fd,err:=os.Open(p.EssentialPath);if err!=nil{t.Fatal(err)}
   defer fd.Close()
   service:=exec.CommandContext(ctx,exe,"-test.run=^TestAggregatePoolPayload$","-test.v","--","aggregate-pool-probe","service",filepath.Join(serviceRoot,"work"))
   service.SysProcAttr=&syscall.SysProcAttr{UseCgroupFD:true,CgroupFD:int(fd.Fd()),Credential:&syscall.Credential{Uid:421366,Gid:421366}}
   out,err:=service.CombinedOutput();if err!=nil||!strings.Contains(string(out),"pool-recovery-verified"){t.Fatalf("essential storage: %v %s",err,out)}
   if !full(mode){t.Fatal("essential storage operation did not complete during concurrent exhaustion")}
   for joined<2{r:=<-done;joined++;if r.err!=nil||!strings.Contains(string(r.out),"pool-pressure-ENOSPC")||!strings.Contains(string(r.out),"pool-recovery-verified"){t.Errorf("workload outcome: %v %s",r.err,r.out)}}
   if full(mode){t.Fatal("pool did not recover")}
   for i,root:=range roots{
    b:=&guardedResourceBudget{CPUMillicores:500,MemoryBytes:64<<20,PidsMax:32,StorageRoot:root,StorageBytes:8<<20,StorageInodes:128}
    if err:=p.verify(p.Path,b);err!=nil{t.Fatal(err)}
    out,err:=worker(ctx,i,"recovery").CombinedOutput();if err!=nil||!strings.Contains(string(out),"pool-recovery-verified"){t.Fatalf("fresh guarded recovery: %v %s",err,out)}
   }
   t.Logf("KERNEL PROOF: concurrent %s ENOSPC in both pool members, essential write/read succeeded during exhaustion, both fresh guarded recoveries succeeded",mode)
  })
 }
 entries,err:=os.ReadDir(p.Path);if err!=nil{t.Fatal(err)}
 for _,entry:=range entries{if entry.IsDir(){t.Fatalf("residual workload cgroup %s",entry.Name())}}
}

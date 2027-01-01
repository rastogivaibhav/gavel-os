//go:build linux

package main

import (
 "bytes"
 "context"
 "fmt"
 "os"
 "os/exec"
 "path/filepath"
 "sort"
 "strconv"
 "strings"
 "syscall"
 "testing"
 "time"

 "golang.org/x/sys/unix"
)

const ioFixtureBytes=4<<20

// Bounded direct I/O on synthetic regular files only. No raw device access,
// cache dropping or host-wide configuration.
func TestAggregateIOReadFixture(t *testing.T){
 a:=os.Args
 if len(a)<4||(a[len(a)-3]!="aggregate-io-read"&&a[len(a)-3]!="aggregate-io-write"){t.Skip("synthetic fixture")}
 writing:=a[len(a)-3]=="aggregate-io-write"
 if os.Geteuid()!=421373&&os.Geteuid()!=421374&&os.Geteuid()!=421366{t.Fatal("unexpected fixture UID")}
 start,err:=strconv.ParseInt(a[len(a)-1],10,64);if err!=nil{t.Fatal(err)}
 flags:=unix.O_RDONLY
 if writing{flags=unix.O_WRONLY}
 fd,err:=unix.Open(a[len(a)-2],flags|unix.O_DIRECT|unix.O_CLOEXEC|unix.O_NOFOLLOW,0);if err!=nil{t.Fatal(err)}
 var st unix.Stat_t
 if err:=unix.Fstat(fd,&st);err!=nil||st.Mode&unix.S_IFMT!=unix.S_IFREG||st.Size!=ioFixtureBytes{unix.Close(fd);t.Fatal("requires exact synthetic regular file")}
 defer unix.Close(fd)
 buf,err:=unix.Mmap(-1,0,64<<10,unix.PROT_READ|unix.PROT_WRITE,unix.MAP_PRIVATE|unix.MAP_ANONYMOUS);if err!=nil{t.Fatal(err)}
 defer unix.Munmap(buf)
 if wait:=time.Until(time.Unix(0,start));wait>0{
  if wait>5*time.Second{t.Fatal("invalid start window")};time.Sleep(wait)
 }
 if writing{for i:=range buf{buf[i]=0x7e}}
 begin:=time.Now().UnixNano()
 for offset:=0;offset<ioFixtureBytes;offset+=len(buf){
  if writing{
   n,e:=unix.Pwrite(fd,buf,int64(offset));if e!=nil||n!=len(buf){t.Fatalf("direct write: %d %v",n,e)}
  }else{
   n,e:=unix.Pread(fd,buf,int64(offset));if e!=nil||n!=len(buf){t.Fatalf("direct read: %d %v",n,e)}
   for _,v:=range buf{if v!=0x6d{t.Fatal("synthetic data integrity failure")}}
  }
 }
 if writing{if err:=unix.Fdatasync(fd);err!=nil{t.Fatal(err)}}
 fmt.Printf("io-observation=%d %d %d\n",begin,time.Now().UnixNano(),ioFixtureBytes)
}

func readFixtureIOStats(cg,key string)(map[string]uint64,error){
 raw,err:=os.ReadFile(filepath.Join(cg,"io.stat"));if err!=nil{return nil,err}
 out:=map[string]uint64{}
 for _,line:=range strings.Split(string(raw),"\n"){
  f:=strings.Fields(line);if len(f)==0{continue}
  for _,field:=range f[1:]{k,v,ok:=strings.Cut(field,"=");if ok&&k==key{
   n,e:=strconv.ParseUint(v,10,64);if e!=nil{return nil,e};out[f[0]]=n
  }}
 }
 return out,nil
}

type ioFixtureObservation struct{start,end int64}
func parseFixtureIOObservation(out []byte)(ioFixtureObservation,error){
 for _,line:=range strings.Split(string(out),"\n"){
  if !strings.HasPrefix(line,"io-observation="){continue}
  f:=strings.Fields(strings.TrimPrefix(line,"io-observation="));if len(f)!=3{break}
  a,e:=strconv.ParseInt(f[0],10,64);if e!=nil{return ioFixtureObservation{},e}
  b,e:=strconv.ParseInt(f[1],10,64);if e!=nil{return ioFixtureObservation{},e}
  n,e:=strconv.Atoi(f[2]);if e!=nil||n!=ioFixtureBytes||b<=a{break}
  return ioFixtureObservation{a,b},nil
 }
 return ioFixtureObservation{},fmt.Errorf("missing complete direct I/O observation")
}

func TestKernelAggregateIOConcurrent(t *testing.T){runAggregateIOFixture(t,false)}
func TestKernelAggregateIOWriteConcurrent(t *testing.T){runAggregateIOFixture(t,true)}

func runAggregateIOFixture(t *testing.T,writing bool){
 t.Helper()
 operation,key:="aggregate-io-read","rbytes"
 if writing{operation,key="aggregate-io-write","wbytes"}
 if os.Getenv("GAVEL_RUN_KERNEL_TESTS")!="1"{t.Skip("authorized disposable VM only")}
 if os.Geteuid()!=0{t.Fatal("requires root")}
 parent,ok:=resolveLinuxCgroupPath();if !ok{t.Fatal("no cgroup parent")}
 p:=&aggregateParentPolicy{CPUMillicores:1000,MemoryBytes:256<<20,PidsMax:128}
 provisionReservedFixture(t,parent,p)
 envelope:=filepath.Dir(p.Path)
 for _,dir:=range []string{envelope,p.Path}{
  if err:=os.WriteFile(filepath.Join(dir,"cgroup.subtree_control"),[]byte("+io"),0);err!=nil{t.Fatalf("required I/O controller unavailable in private fixture: %v",err)}
 }
 makeLeaf:=func(name string)string{
  path:=filepath.Join(p.Path,name)
  if err:=os.Mkdir(path,0755);err!=nil{t.Fatal(err)}
  t.Cleanup(func(){if err:=os.Remove(path);err!=nil{t.Error(err)}})
  return path
 }
 leaves:=[]string{makeLeaf("reader-a"),makeLeaf("reader-b")}
 scratch,err:=os.MkdirTemp("","gavel-direct-io-");if err!=nil{t.Fatal(err)}
 t.Cleanup(func(){if err:=os.RemoveAll(scratch);err!=nil{t.Error(err)}})
 if err:=os.Chmod(scratch,0755);err!=nil{t.Fatal(err)}
 files:=map[uint32]string{}
 for _,uid:=range []uint32{421373,421374,421366}{
  file:=filepath.Join(scratch,fmt.Sprintf("synthetic-%d",uid))
  f,err:=os.OpenFile(file,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0644);if err!=nil{t.Fatal(err)}
  data:=bytes.Repeat([]byte{0x6d},64<<10)
  for i:=0;i<ioFixtureBytes/len(data);i++{n,e:=f.Write(data);if e!=nil||n!=len(data){f.Close();t.Fatalf("fixture write: %d %v",n,e)}}
  if err:=f.Sync();err!=nil{f.Close();t.Fatal(err)}
  if err:=f.Close();err!=nil{t.Fatal(err)}
  if writing{if err:=os.Chown(file,int(uid),int(uid));err!=nil{t.Fatal(err)};if err:=os.Chmod(file,0600);err!=nil{t.Fatal(err)}}else{if err:=os.Chmod(file,0444);err!=nil{t.Fatal(err)}}
  files[uid]=file
 }
 exe,err:=os.Executable();if err!=nil{t.Fatal(err)}
 command:=func(ctx context.Context,cg string,uid uint32,start int64)(*exec.Cmd,*os.File){
  t.Helper()
  fd,e:=os.Open(cg);if e!=nil{t.Fatal(e)}
  argv:=artexFixtureArgv(t,[]string{exe,"-test.run=^TestAggregateIOReadFixture$","-test.v","--",operation,files[uid],strconv.FormatInt(start,10)})
  cmd:=exec.CommandContext(ctx,argv[0],argv[1:]...)
  cmd.Env=append(os.Environ(),"GOMAXPROCS=1")
  cmd.SysProcAttr=&syscall.SysProcAttr{UseCgroupFD:true,CgroupFD:int(fd.Fd()),Credential:&syscall.Credential{Uid:uid,Gid:uid}}
  return cmd,fd
 }
 // Calibrate against real block accounting, not guessed device names.
 ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second)
 before,err:=readFixtureIOStats(p.Path,key);if err!=nil{cancel();t.Fatal(err)}
 cmd,fd:=command(ctx,leaves[0],421373,time.Now().Add(300*time.Millisecond).UnixNano())
 out,err:=cmd.CombinedOutput();fd.Close();cancel()
 if err!=nil{t.Fatalf("direct I/O calibration: %v %s",err,out)}
 if _,err:=parseFixtureIOObservation(out);err!=nil{t.Fatal(err)}
 after,err:=readFixtureIOStats(p.Path,key);if err!=nil{t.Fatal(err)}
 // Stacked devices can report the same I/O at several layers. Do not
 // sum their counters or arbitrarily select a map iteration result.
 var devices []string
 for dev,n:=range after{if n>=before[dev]&&n-before[dev]>=ioFixtureBytes{devices=append(devices,dev)}}
 sort.Strings(devices)
 if len(devices)==0||len(devices)>8{t.Fatalf("unsupported block accounting inventory: %v",devices)}
 t.Logf("calibrated block device layers %v for %s; accounted separately",devices,key)
 type result struct{idx int;out []byte;err error}
 round:=func(binding bool)(time.Duration,time.Duration){
  t.Helper()
  ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second);defer cancel()
  start:=time.Now().Add(time.Second).UnixNano()
  a0,e:=readFixtureIOStats(p.Path,key);if e!=nil{t.Fatal(e)}
  s0,e:=readFixtureIOStats(p.EssentialPath,key);if e!=nil{t.Fatal(e)}
  done:=make(chan result,3)
  for i,cg:=range []string{leaves[0],leaves[1],p.EssentialPath}{
   uid:=uint32(421373+i);at:=start
   if i==2{uid=421366;at+=int64(500*time.Millisecond)}
   c,fd:=command(ctx,cg,uid,at)
   go func(i int,c *exec.Cmd,fd *os.File){defer fd.Close();out,e:=c.CombinedOutput();done<-result{i,out,e}}(i,c,fd)
  }
  var obs [3]ioFixtureObservation
  failed:=false
  for i:=0;i<3;i++{r:=<-done
   if r.err!=nil{t.Errorf("reader %d: %v %s",r.idx,r.err,r.out);failed=true;continue}
   o,e:=parseFixtureIOObservation(r.out);if e!=nil{t.Error(e);failed=true}else{obs[r.idx]=o}
  }
  if failed{t.FailNow()}
  a1,e:=readFixtureIOStats(p.Path,key);if e!=nil{t.Fatal(e)}
  s1,e:=readFixtureIOStats(p.EssentialPath,key);if e!=nil{t.Fatal(e)}
  for _,device:=range devices{if a1[device]<a0[device]+2*ioFixtureBytes||s1[device]<s0[device]+ioFixtureBytes{t.Fatalf("missing kernel block accounting for %s: aggregate=%v essential=%v",device,a1,s1)}}
  span:=time.Duration(max(obs[0].end,obs[1].end)-min(obs[0].start,obs[1].start))
  service:=time.Duration(obs[2].end-obs[2].start)
  if binding&&!(obs[2].start>max(obs[0].start,obs[1].start)&&obs[2].end<min(obs[0].end,obs[1].end)){
   t.Fatal("essential service did not complete within concurrent aggregate I/O interval")
  }
  for _,device:=range devices{t.Logf("I/O %s device=%s binding=%t aggregate_elapsed=%s essential_elapsed=%s aggregate_bytes=%d essential_bytes=%d",key,device,binding,span,service,a1[device]-a0[device],s1[device]-s0[device])}
  if writing{for _,file:=range files{raw,e:=os.ReadFile(file);if e!=nil||len(raw)!=ioFixtureBytes||!bytes.Equal(raw,bytes.Repeat([]byte{0x7e},ioFixtureBytes)){t.Fatal("direct write readback integrity failed")}}}
  return span,service
 }
 control,serviceControl:=round(false)
 // Binding aggregate: 1 MiB/s read bandwidth, bounded finite remaining limits.
 ioPath:=filepath.Join(p.Path,"io.max")
 for _,device:=range devices{
  limit:=device+" rbps=1048576 wbps=1048576 riops=1024 wiops=1024"
  if err:=os.WriteFile(ioPath,[]byte(limit),0);err!=nil{t.Fatalf("cannot apply limit to observed device %s: %v",device,err)}
  p.IOLimits=append(p.IOLimits,limit)
 }
 budget:=&guardedResourceBudget{CPUMillicores:500,MemoryBytes:64<<20,PidsMax:32}
 if err:=p.verify(p.Path,budget);err!=nil{t.Fatal(err)}
 binding,serviceBinding:=round(true)
 // Require a real observed rate effect with allowance for kernel bursts.
 if binding<4*time.Second||binding<2*control||serviceBinding>=binding/2{
  t.Fatalf("I/O throttle or service progress not established: control=%s binding=%s service_control=%s service_binding=%s",control,binding,serviceControl,serviceBinding)
 }
 if err:=p.verify(p.Path,budget);err!=nil{t.Fatal(err)}
 // A fresh read under the unchanged cap establishes post-pressure recovery.
 ctx,cancel=context.WithTimeout(context.Background(),12*time.Second)
 cmd,fd=command(ctx,leaves[0],421373,time.Now().Add(300*time.Millisecond).UnixNano())
 out,err=cmd.CombinedOutput();fd.Close();cancel()
 if err!=nil{t.Fatalf("fresh direct read: %v %s",err,out)}
 if _,err:=parseFixtureIOObservation(out);err!=nil{t.Fatal(err)}
 for _,cg:=range append(leaves,p.EssentialPath,p.Path){
  raw,e:=os.ReadFile(filepath.Join(cg,"pids.current"));if e!=nil||strings.TrimSpace(string(raw))!="0"{t.Fatalf("residual tasks %s: %q %v",cg,raw,e)}
 }
 t.Logf("KERNEL PROOF: aggregate %s throttling, independent essential I/O, unchanged limits and fresh recovery",key)
}

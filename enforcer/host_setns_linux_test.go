//go:build linux

package main

import(
 "fmt"
 "os"
 "os/exec"
 "path/filepath"
 "runtime"
 "strconv"
 "strings"
 "syscall"
 "testing"

 "github.com/cilium/ebpf/btf"
 "github.com/cilium/ebpf/link"
 "golang.org/x/sys/unix"
)

func TestHostSetnsABI(t *testing.T){
 ret:=&btf.Int{Name:"long int",Size:8,Encoding:btf.Signed}
 regs:=&btf.Pointer{Target:&btf.Const{Type:&btf.Struct{Name:"pt_regs"}}}
 p:=&btf.FuncProto{Return:ret,Params:[]btf.FuncParam{{Type:regs}}}
 for _,name:=range hostSetnsHooks{
  fn:=&btf.Func{Name:name,Type:p}
  if off,err:=hostSetnsReturnOffset(fn,name);err!=nil||off!=8{t.Fatalf("valid wrapper: %d %v",off,err)}
  p.Return=&btf.Int{Size:4,Encoding:btf.Signed}
  if _,err:=hostSetnsReturnOffset(fn,name);err==nil{t.Fatal("wrong return ABI accepted")}
  p.Return=ret
  p.Params[0].Type=&btf.Pointer{Target:&btf.Struct{Name:"cred"}}
  if _,err:=hostSetnsReturnOffset(fn,name);err==nil{t.Fatal("wrong argument accepted")}
  p.Params[0].Type=regs
 }
 if got:=guardedWorkloadEnvironment([]string{hostSetnsScopeEnv+"=/scope","PATH=/bin"});len(got)!=1||got[0]!="PATH=/bin"{t.Fatal("setns contract leaked")}
}

func TestHostNativeSetnsProbe(t *testing.T){
 a:=os.Args
 if len(a)<4||a[len(a)-3]!="gavel-native-setns-fixture"{t.Skip("synthetic fixture")}
 cg,abi:=a[len(a)-2],a[len(a)-1]
 runtime.LockOSThread()
 // Do not unlock a thread whose namespace transition was denied; Go
 // discards a locked thread when the goroutine exits.
 if os.Geteuid()!=0{t.Fatal("requires root")}
 raw,err:=os.ReadFile("/proc/self/cgroup");if err!=nil{t.Fatal(err)}
 rel,err:=filepath.Rel("/sys/fs/cgroup",cg);if err!=nil||strings.TrimSpace(string(raw))!="0::/"+rel{t.Fatal("wrong placement")}
 cap:=readEffectiveCapabilityMask()
 const path="/proc/thread-self/ns/uts"
 fd,err:=unix.Open(path,unix.O_RDONLY|unix.O_CLOEXEC,0);if err!=nil{t.Fatal(err)};defer unix.Close(fd)
 var before,created,after unix.Stat_t
 if err:=unix.Fstat(fd,&before);err!=nil{t.Fatal(err)}
 if err:=unix.Unshare(unix.CLONE_NEWUTS);err!=nil{t.Fatal(err)}
 if err:=unix.Stat(path,&created);err!=nil||created.Ino==before.Ino&&created.Dev==before.Dev{t.Fatalf("UTS creation: %v",err)}
 nr:=uintptr(unix.SYS_SETNS)
 if abi=="x32"{if runtime.GOARCH!="amd64"{t.Fatal("unsupported x32 probe")};nr|=0x40000000}else if abi!="amd64"{t.Fatal("invalid ABI")}
 _,_,errno:=unix.RawSyscall(nr,uintptr(fd),uintptr(unix.CLONE_NEWUTS),0)
 if err:=unix.Stat(path,&after);err!=nil{t.Fatal(err)}
 fmt.Printf("SETNS_RESULT abi=%s uid=0 capeff=%x errno=%d before=%d:%d created=%d:%d after=%d:%d placement=%s\n",abi,cap,errno,before.Dev,before.Ino,created.Dev,created.Ino,after.Dev,after.Ino,strings.TrimSpace(string(raw)))
 if after.Ino==before.Ino&&after.Dev==before.Dev{runtime.UnlockOSThread()}
}

func TestKernelHostSetnsSubtreePolicy(t *testing.T){
 if os.Getenv("GAVEL_RUN_KERNEL_TESTS")!="1"{t.Skip("authorized disposable VM only")}
 if os.Geteuid()!=0||runtime.GOARCH!="amd64"{t.Fatal("setns policy requires supported root amd64 host")}
 parent,ok:=resolveLinuxCgroupPath();if !ok{t.Fatal("missing parent")}
 makeChild:=func(parent string)string{
  cg,err:=os.MkdirTemp(parent,"gavel-setns-proof-");if err!=nil{t.Fatal(err)}
  t.Cleanup(func(){if err:=os.Remove(cg);err!=nil{t.Error(err)}});return cg
 }
 scope,outside:=makeChild(parent),makeChild(parent)
 child:=makeChild(scope);deep:=makeChild(child)
 exe,err:=os.Executable();if err!=nil{t.Fatal(err)}
 compat:=os.Getenv("GAVEL_FIXTURE_SETNS_COMPAT")
 if !filepath.IsAbs(compat){t.Fatal("compat fixture missing")}
 var initial unix.Stat_t
 if err:=unix.Stat("/proc/self/ns/uts",&initial);err!=nil{t.Fatal(err)}
 initialID:=fmt.Sprintf("%d:%d",initial.Dev,initial.Ino)
 probe:=func(cg,abi string)unix.Errno{
  t.Helper()
  f,err:=os.Open(cg);if err!=nil{t.Fatal(err)};defer f.Close()
  cmd:=exec.Command(exe,"-test.run=^TestHostNativeSetnsProbe$","-test.v","--","gavel-native-setns-fixture",cg,abi)
  if abi=="386"{cmd=exec.Command(compat,"gavel-setns-fixture")}
  cmd.Env=[]string{"PATH=/usr/bin:/bin","LANG=C"}
  cmd.SysProcAttr=&syscall.SysProcAttr{UseCgroupFD:true,CgroupFD:int(f.Fd())}
  out,err:=cmd.CombinedOutput();if err!=nil{t.Fatalf("setns %s fixture: %v %s",abi,err,out)}
  if abi!="386"&&!strings.Contains(string(out),"PASS: TestHostNativeSetnsProbe"){t.Fatalf("native result absent: %s",out)}
  rel,err:=filepath.Rel("/sys/fs/cgroup",cg);if err!=nil{t.Fatal(err)}
  count:=0
  var result unix.Errno
  for _,line:=range strings.Split(string(out),"\n"){
   if !strings.HasPrefix(line,"SETNS_RESULT "){continue}
   count++
   v:=strings.Fields(line)
   if len(v)!=9||v[1]!="abi="+abi||v[2]!="uid=0"||!strings.HasPrefix(v[3],"capeff=")||!strings.HasPrefix(v[4],"errno=")||v[5]!="before="+initialID||!strings.HasPrefix(v[6],"created=")||!strings.HasPrefix(v[7],"after=")||v[8]!="placement=0::/"+rel{t.Fatalf("invalid result: %s",line)}
   cap,err:=strconv.ParseUint(strings.TrimPrefix(v[3],"capeff="),16,64)
   if err!=nil||cap!=readEffectiveCapabilityMask(){t.Fatalf("credential mismatch: %s",line)}
   errno,err:=strconv.ParseUint(strings.TrimPrefix(v[4],"errno="),10,32);if err!=nil{t.Fatal(err)}
   result=unix.Errno(errno)
   created:=strings.TrimPrefix(v[6],"created=");after:=strings.TrimPrefix(v[7],"after=")
   if created==initialID||created==""{t.Fatal("no actual local namespace creation")}
   if result==0&&after!=initialID||result!=0&&after!=created{t.Fatalf("setns effect mismatch: %s",line)}
   t.Logf("KERNEL PROOF: %s",line)
  }
  if count!=1{t.Fatalf("expected one real result: %s",out)}
  return result
 }
 expect:=func(cg,abi string,want unix.Errno){t.Helper();if got:=probe(cg,abi);got!=want{t.Fatalf("%s %s: expected errno=%d got=%d",cg,abi,want,got)}}
 // x32 is an optional kernel ABI. Its common setns dispatch uses the
 // native target; test it if actually available, otherwise require ENOSYS
 // consistently and explicitly record unsupported rather than pretend pass.
 x32:=probe(outside,"x32")
 if x32!=0&&x32!=unix.ENOSYS{t.Fatalf("x32 baseline ambiguous: %v",x32)}
 if x32==unix.ENOSYS{t.Log("KERNEL PROOF: x32 ABI unavailable (ENOSYS); no x32 effect claim")}
 check:=func(cg string,denied bool){
  want:=unix.Errno(0);if denied{want=unix.EUCLEAN}
  expect(cg,"amd64",want);expect(cg,"386",want)
  xwant:=want;if x32==unix.ENOSYS{xwant=x32};expect(cg,"x32",xwant)
 }
 for _,cg:=range []string{scope,child,deep,outside}{check(cg,false)}
 // Preserve actual prior protected resources, independently of setns.
 bpf,err:=installHostBPFSubtreePolicy(scope);if err!=nil{t.Fatal(err)}
 defer func(){if err:=removeHostBPFSubtreePolicy(scope);err!=nil{t.Error(err)}}()
 perf,err:=installHostPerfPolicy(scope);if err!=nil{t.Fatal(err)}
 defer func(){if err:=removeHostPerfPolicy(scope);err!=nil{t.Error(err)}}()
 ns,err:=installHostUserNSPolicy(scope);if err!=nil{t.Fatal(err)}
 defer func(){if err:=removeHostUserNSPolicy(scope);err!=nil{t.Error(err)}}()
 check(deep,false)
 t.Setenv(hostBPFSubtreeScopeEnv,scope);t.Setenv(hostPerfScopeEnv,scope);t.Setenv(hostUserNSScopeEnv,scope);t.Setenv(hostSetnsScopeEnv,scope)
 guarded:=prepareGuardedDevicePrecedenceFixture(t,scope,exe)
 guarded("refuse:required setns policy absent or invalid")
 e,err:=installHostSetnsPolicy(scope);if err!=nil{t.Fatal(err)}
 removed:=false
 defer func(){if !removed{if err:=removeHostSetnsPolicy(scope);err!=nil{t.Error(err)}}}()
 if _,err:=installHostSetnsPolicy(scope);err==nil{t.Fatal("duplicate setns install")}
 if got,err:=verifyHostSetnsPolicy(scope);err!=nil||got!=e{t.Fatalf("setns readback: %v %v",got,err)}
 pins,id,err:=hostSetnsPins(scope,false);if err!=nil{t.Fatal(err)}
 l,err:=link.LoadPinnedLink(pins[0],nil);if err!=nil{t.Fatal(err)}
 wrong:=id;wrong.Level++
 _,wrongErr:=verifyHostSetnsLink(l,wrong,e[0].Target)
 _,foreignErr:=verifyHostSetnsLink(l,id,e[1].Target)
 if err:=l.Close();err!=nil{t.Fatal(err)}
 if wrongErr==nil||foreignErr==nil{t.Fatal("wrong level or ABI target accepted")}
 t.Logf("KERNEL PROOF: verified setns scope=%d level=%d native=%+v compat=%+v",id.ID,id.Level,e[0],e[1])
 newChild:=makeChild(deep)
 for _,cg:=range []string{scope,child,deep,newChild}{check(cg,true)}
 check(outside,false)
 t.Setenv(hostSetnsScopeEnv,child);guarded("refuse:required setns policy absent or invalid")
 t.Setenv(hostSetnsScopeEnv,scope);guarded("allowed")
 if _,err:=hostSetnsAdmission(outside);err==nil||!strings.Contains(err.Error(),"outside protected subtree"){t.Fatalf("wrong setns parent: %v",err)}
 verifyExisting:=func(){
  t.Helper()
  if got,err:=verifyHostBPFSubtreePolicy(scope);err!=nil||got!=bpf{t.Fatalf("BPF changed: %v %v",got,err)}
  if got,err:=verifyHostPerfPolicy(scope);err!=nil||got!=perf{t.Fatalf("perf changed: %v %v",got,err)}
  if got,err:=verifyHostUserNSPolicy(scope);err!=nil||got!=ns{t.Fatalf("userns changed: %v %v",got,err)}
  for _,kind:=range []string{"bpf","perf"}{
   name,fixture:="TestHostBPFMapCreateProbe","gavel-bpf-map-fixture"
   if kind=="perf"{name,fixture="TestHostPerfOpenProbe","gavel-perf-fixture"}
   for _,c:=range []string{newChild,outside}{
    want:="deny";if c==outside{want="allow"}
    f,err:=os.Open(c);if err!=nil{t.Fatal(err)}
    cmd:=exec.Command(exe,"-test.run=^"+name+"$","-test.v","--",fixture,c,want)
    cmd.Env=[]string{"PATH=/usr/bin:/bin","LANG=C"}
    cmd.SysProcAttr=&syscall.SysProcAttr{UseCgroupFD:true,CgroupFD:int(f.Fd())}
    out,err:=cmd.CombinedOutput();f.Close()
    if err!=nil||!strings.Contains(string(out),"PASS: "+name)||!strings.Contains(string(out),fmt.Sprintf("capeff=%x result=%s",readEffectiveCapabilityMask(),want)){t.Fatalf("prior %s operation: %v %s",kind,err,out)}
    t.Log(string(out))
   }
  }
  for _,c:=range []string{newChild,outside}{
   rel,err:=filepath.Rel("/sys/fs/cgroup",c);if err!=nil{t.Fatal(err)}
   f,err:=os.Open(c);if err!=nil{t.Fatal(err)}
   cmd:=exec.Command("/usr/bin/python3","-I","-S","-c",userNSFixtureScript,rel)
   cmd.Env=[]string{"PATH=/usr/bin:/bin","LANG=C"}
   cmd.SysProcAttr=&syscall.SysProcAttr{UseCgroupFD:true,CgroupFD:int(f.Fd())}
   out,err:=cmd.CombinedOutput();f.Close()
   fields:=strings.Fields(string(out))
   if err!=nil||len(fields)!=7||fields[0]!="USERNS_RESULT"||fields[1]!="uid=0"||fields[2]!=fmt.Sprintf("capeff=%x",readEffectiveCapabilityMask()){t.Fatalf("prior userns fixture: %v %s",err,out)}
   before:=strings.TrimPrefix(fields[5],"before=");after:=strings.TrimPrefix(fields[6],"after=")
   if c==outside{if fields[3]!="errno=0"||fields[4]!="rc=0"||before==after{t.Fatalf("outside userns: %s",out)}}else if fields[3]!="errno=117"||fields[4]!="rc=-1"||before!=after{t.Fatalf("protected userns: %s",out)}
   t.Log(string(out))
  }
 }
 verifyExisting()
 if err:=removeHostSetnsPolicy(scope);err!=nil{t.Fatal(err)};removed=true
 for _,pin:=range pins{if _,err:=os.Lstat(pin);!os.IsNotExist(err){t.Fatal("setns pin retained")}}
 if _,err:=verifyHostSetnsPolicy(scope);err==nil{t.Fatal("removed pair verified")}
 for _,cg:=range []string{scope,child,deep,newChild,outside}{check(cg,false)}
 verifyExisting()
 guarded("refuse:required setns policy absent or invalid")
 t.Log("KERNEL PROOF: scoped native and compatibility setns denial before transition, sibling allowed, both owned hooks removed, prior policies still effective")
}

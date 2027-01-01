//go:build linux

package main

import (
 "errors"
 "encoding/json"
 "fmt"
 "io"
 "os"
 "os/exec"
 "path/filepath"
 "runtime"
 "strconv"
 "strings"
 "syscall"
 "testing"
 "unsafe"

 "github.com/cilium/ebpf/rlimit"
 "golang.org/x/sys/unix"
)

func TestHostAdmissionValidation(t *testing.T){
 good:=[]string{"gavelproof.slice","421375","421375","char","1","5","kernel/hostname","--","/usr/bin/true"}
 if _,err:=parseHostAdmission(good);err!=nil{t.Fatal(err)}
 for _,idx:=range []int{0,1,2,7,8}{
  bad:=append([]string(nil),good...);bad[idx]="0"
  if _,err:=parseHostAdmission(bad);err==nil{t.Fatalf("invalid admission accepted: %v",bad)}
 }
}

// Valid, bounded syscall requests. A successful control closes every created
// descriptor immediately. The protected process must get the configured
// seccomp errno, not merely fail because the supplied arguments were invalid.
func probeHostKernelOperations(t *testing.T, denied bool) {
 t.Helper()
 // BPF_MAP_CREATE: one-entry array of uint32 values, no program execution.
 attr:=struct{MapType,KeySize,ValueSize,MaxEntries,MapFlags uint32}{2,4,4,1,0}
 fd,_,bpfErr:=unix.Syscall(unix.SYS_BPF,0,uintptr(unsafe.Pointer(&attr)),unsafe.Sizeof(attr))
 if bpfErr==0{unix.Close(int(fd))}
 // A disabled per-thread software event; never collect another task's data.
 perf:=unix.PerfEventAttr{Type:unix.PERF_TYPE_SOFTWARE,Config:unix.PERF_COUNT_SW_TASK_CLOCK,Bits:1}
 perf.Size=uint32(unsafe.Sizeof(perf))
 pfd,err:=unix.PerfEventOpen(&perf,0,-1,-1,unix.PERF_FLAG_FD_CLOEXEC)
 if err==nil{unix.Close(pfd)}
 // A valid no-op namespace operation, with no changes to the host.
 _,_,nsErr:=unix.Syscall(unix.SYS_UNSHARE,0,0,0)
 if denied{
  if bpfErr!=hostAdmissionFilterErrno||!errors.Is(err,hostAdmissionFilterErrno)||nsErr!=hostAdmissionFilterErrno{
   t.Fatalf("valid syscall denial mismatch: bpf=%v perf=%v unshare=%v",bpfErr,err,nsErr)
  }
 }else{
  // Root in the authorized disposable VM is the positive capability control.
  if bpfErr!=0||err!=nil||nsErr!=0{
   t.Fatalf("positive kernel operation control unavailable: bpf=%v perf=%v unshare=%v",bpfErr,err,nsErr)
  }
 }
 t.Logf("KERNEL PROOF: valid syscall probes denied=%t bpf=%v perf=%v unshare=%v",denied,bpfErr,err,nsErr)
}

// Use an isolated thread-local UTS namespace. Never change hostname or
// other namespace contents. Confirm inode transition and restoration.
func probeHostNamespaceTransition(t *testing.T, denied bool) {
 t.Helper()
 runtime.LockOSThread()
 restored:=true
 defer func(){if restored{runtime.UnlockOSThread()}}()
 const ns="/proc/thread-self/ns/uts"
 original,err:=unix.Open(ns,unix.O_RDONLY|unix.O_CLOEXEC,0)
 if err!=nil{t.Fatal(err)}
 defer unix.Close(original)
 var before,after unix.Stat_t
 if err:=unix.Fstat(original,&before);err!=nil{t.Fatal(err)}
 err=unix.Unshare(unix.CLONE_NEWUTS)
 if denied{
  if err==nil{restored=false;t.Fatal("unexpected UTS namespace creation")}
  if !errors.Is(err,hostAdmissionFilterErrno)&&!errors.Is(err,unix.EPERM){t.Fatalf("UTS creation expected policy denial: %v",err)}
  if err:=unix.Setns(original,unix.CLONE_NEWUTS);!errors.Is(err,hostAdmissionFilterErrno)&&!errors.Is(err,unix.EPERM){t.Fatalf("setns with valid UTS descriptor expected policy denial: %v",err)}
  if err:=unix.Stat(ns,&after);err!=nil||before.Ino!=after.Ino||before.Dev!=after.Dev{t.Fatalf("denied namespace identity changed: %v",err)}
  t.Logf("KERNEL PROOF: UTS creation and valid-descriptor setns denied; unchanged inode=%d",before.Ino)
  return
 }
 if err!=nil{t.Fatalf("positive UTS creation control: %v",err)}
 restored=false
 // Restore even when an intervening assertion fails. If restoration fails,
 // leave this thread locked so the Go runtime discards it on goroutine exit.
 defer func(){
  if !restored{
   if err:=unix.Setns(original,unix.CLONE_NEWUTS);err!=nil{t.Errorf("UTS cleanup: %v",err)}else{restored=true}
  }
 }()
 if err:=unix.Stat(ns,&after);err!=nil||before.Ino==after.Ino&&before.Dev==after.Dev{t.Fatalf("positive UTS identity did not change: %v",err)}
 created:=after.Ino
 if err:=unix.Setns(original,unix.CLONE_NEWUTS);err!=nil{t.Fatalf("positive setns control: %v",err)}
 restored=true
 if err:=unix.Stat(ns,&after);err!=nil||before.Ino!=after.Ino||before.Dev!=after.Dev{t.Fatalf("original UTS identity not restored: %v",err)}
 t.Logf("KERNEL PROOF: UTS inode %d -> %d -> %d",before.Ino,created,after.Ino)
}

func TestHostAdmissionProbe(t *testing.T){
 a:=os.Args
 if len(a)<5||a[len(a)-4]!="host-admission-fixture"{t.Skip("synthetic fixture")}
 mode,proof,inodeRaw:=a[len(a)-3],a[len(a)-2],a[len(a)-1]
 if os.Geteuid()!=421375{t.Fatal("unexpected fixture UID")}
 inode,err:=strconv.ParseUint(inodeRaw,10,64);if err!=nil{t.Fatal(err)}
 inherited:=false
 inheritedDevice:=false
 entries,err:=os.ReadDir("/proc/self/fd");if err!=nil{t.Fatal(err)}
 for _,entry:=range entries{
  n,e:=strconv.Atoi(entry.Name());if e!=nil{continue}
  var st unix.Stat_t
  if unix.Fstat(n,&st)==nil{
   if st.Ino==inode&&st.Mode&unix.S_IFMT==unix.S_IFREG{inherited=true}
   if st.Mode&unix.S_IFMT==unix.S_IFCHR&&unix.Major(uint64(st.Rdev))==1&&unix.Minor(uint64(st.Rdev))==5{inheritedDevice=true}
  }
 }
 if mode=="fd-control"{
  if !inherited||!inheritedDevice{t.Fatal("inherited file/device descriptor positive control absent")}
  return
 }
 if inherited||inheritedDevice{t.Fatal("caller file/device descriptor leaked into service")}
 // Harmless invalid arguments: do not create BPF objects, perf events or
 // namespaces in the control. EUCLEAN is the explicit seccomp marker.
 // Namespace calls are tested separately with valid arguments because
 // RestrictNamespaces can independently return EPERM.
 for _,nr:=range []uintptr{unix.SYS_BPF,unix.SYS_PERF_EVENT_OPEN}{
  _,_,errno:=unix.Syscall6(nr,^uintptr(0),0,0,0,0,0)
  if mode=="deny"&&errno!=hostAdmissionFilterErrno{t.Fatalf("syscall %d: expected profile EUCLEAN, got %v",nr,errno)}
  if mode=="allow"&&errno==hostAdmissionFilterErrno{t.Fatalf("control already returns profile marker for syscall %d",nr)}
 }
 if mode=="descendant"{probeHostKernelOperations(t,true);probeHostNamespaceTransition(t,true);return}
 if mode!="deny"&&mode!="direct"{return}
 if mode=="deny"{
 probeHostKernelOperations(t,true)
 probeHostNamespaceTransition(t,true)
 child:=exec.Command(os.Args[0],"-test.run=^TestHostAdmissionProbe$","-test.v","--","host-admission-fixture","descendant",proof,inodeRaw)
 if out,err:=child.CombinedOutput();err!=nil{t.Fatalf("descendant kernel operation denial: %v %s",err,out)}else{t.Logf("descendant evidence: %s",out)}
 }
 if _,err:=os.ReadFile("/proc/sys/kernel/hostname");!errors.Is(err,syscall.EPERM){t.Fatalf("sysctl baseline: %v",err)}
 if fd,err:=unix.Open("/dev/zero",unix.O_RDONLY|unix.O_CLOEXEC,0);!errors.Is(err,syscall.EPERM){if err==nil{unix.Close(fd)};t.Fatalf("device baseline: %v",err)}
 if _,err:=os.ReadFile(filepath.Join(filepath.Dir(proof),"sysctl-alias"));!errors.Is(err,syscall.EPERM){t.Fatalf("sysctl alias baseline: %v",err)}
 if fd,err:=unix.Open(filepath.Join(filepath.Dir(proof),"device-alias"),unix.O_RDONLY|unix.O_CLOEXEC,0);!errors.Is(err,syscall.EPERM){if err==nil{unix.Close(fd)};t.Fatalf("device alias baseline: %v",err)}
 if data,err:=os.ReadFile("/proc/sys/kernel/osrelease");err!=nil||len(data)==0{t.Fatalf("allowed kernel read: %v",err)}
 if fd,err:=unix.Open("/dev/null",unix.O_RDONLY|unix.O_CLOEXEC,0);err!=nil{t.Fatal(err)}else{unix.Close(fd)}
 status,err:=os.ReadFile("/proc/self/status");if err!=nil{t.Fatal(err)}
 if mode=="deny"{
 for _,key:=range []string{"CapEff:\t0000000000000000","CapBnd:\t0000000000000000","NoNewPrivs:\t1","Seccomp:\t2"}{
  if !strings.Contains(string(status),key){t.Fatalf("missing kernel state: %s",key)}
 }
 }
 cg,err:=os.ReadFile("/proc/self/cgroup");if err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(proof,cg,0600);err!=nil{t.Fatal(err)}
}

func TestKernelHostServiceAdmission(t *testing.T){runHostServiceAdmissionFixture(t,false,false)}

func TestKernelHostCompositePlacement(t *testing.T){runHostServiceAdmissionFixture(t,true,false)}

func TestKernelHostInheritedDescriptors(t *testing.T){runHostServiceAdmissionFixture(t,true,true)}

func runHostServiceAdmissionFixture(t *testing.T,composite,descriptors bool){
 t.Helper()
 if os.Getenv("GAVEL_RUN_KERNEL_TESTS")!="1"{t.Skip("authorized disposable VM only")}
 if os.Geteuid()!=0{t.Fatal("requires root")}
 if err:=rlimit.RemoveMemlock();err!=nil{t.Fatal(err)}
 probeHostKernelOperations(t,false)
 probeHostNamespaceTransition(t,false)
 // systemd resolves service credentials through NSS, unlike direct clone.
 // Provision a disposable, non-login fixture identity; never reuse an
 // existing account or remove an account we did not create.
 const fixture="gavel-admission-proof"
 for _,db:=range []string{"passwd","group"}{
  present,err:=admissionFixtureIdentityPresent(db,fixture,"421375",admissionFixtureLookup)
  if err!=nil||present{t.Fatalf("fixture identity must be absent before provisioning (%s): present=%t err=%v",db,present,err)}
 }
 if out,err:=exec.Command("/usr/sbin/groupadd","--gid","421375",fixture).CombinedOutput();err!=nil{t.Fatalf("fixture group: %v %s",err,out)}
 // Only successfully created identities are owned by this fixture.
 ownedUser:=false
 defer func(){
  if ownedUser {
   if err:=cleanupAdmissionFixtureIdentity("passwd",fixture,"421375",admissionFixtureLookup,admissionFixtureDelete);err!=nil{t.Errorf("fixture user cleanup: %v",err);return}
  }
  if err:=cleanupAdmissionFixtureIdentity("group",fixture,"421375",admissionFixtureLookup,admissionFixtureDelete);err!=nil{t.Errorf("fixture group cleanup: %v",err);return}
  if ownedUser {t.Log("KERNEL PROOF: fixture user and group absent by name and numeric identity")}
 }()
 if out,err:=exec.Command("/usr/sbin/useradd","--no-user-group","--uid","421375","--gid","421375","--no-create-home","--no-log-init","--shell","/usr/sbin/nologin",fixture).CombinedOutput();err!=nil{t.Fatalf("fixture user: %v %s",err,out)}
 ownedUser=true
 slice:=fmt.Sprintf("gavelproof%d.slice",os.Getpid())
 // Allocate an isolated transient service-manager slice; do not alter
 // system.slice, user.slice or any global policy.
 if out,err:=exec.Command("/usr/bin/systemd-run","--quiet","--wait","--collect","--slice="+slice,"/usr/bin/true").CombinedOutput();err!=nil{t.Fatalf("systemd fixture: %v %s",err,out)}
 defer func(){if out,err:=exec.Command("/usr/bin/systemctl","stop",slice).CombinedOutput();err!=nil{t.Errorf("slice cleanup: %v %s",err,out)}}()
 cg,err:=admissionSlicePath(slice);if err!=nil{t.Fatal(err)}
 dir,err:=os.MkdirTemp("/mnt","gavel-admission-");if err!=nil{t.Fatal(err)}
 defer os.RemoveAll(dir)
 if err:=os.Chmod(dir,0755);err!=nil{t.Fatal(err)}
 source,err:=os.Open(os.Args[0]);if err!=nil{t.Fatal(err)}
 exe:=filepath.Join(dir,"probe")
 target,err:=os.OpenFile(exe,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0755);if err!=nil{source.Close();t.Fatal(err)}
 _,copyErr:=io.Copy(target,source);source.Close();closeErr:=target.Close()
 if copyErr!=nil||closeErr!=nil{t.Fatal(copyErr,closeErr)}
 work:=filepath.Join(dir,"work")
 if err:=os.Mkdir(work,0700);err!=nil{t.Fatal(err)}
 if err:=os.Chown(work,421375,421375);err!=nil{t.Fatal(err)}
 proof:=filepath.Join(work,"proof")
 if err:=os.Symlink("/dev/zero",filepath.Join(work,"device-alias"));err!=nil{t.Fatal(err)}
 if err:=os.Symlink("/proc/sys/kernel/hostname",filepath.Join(work,"sysctl-alias"));err!=nil{t.Fatal(err)}
 sentinel:=filepath.Join(dir,"protected")
 if err:=os.WriteFile(sentinel,[]byte("synthetic"),0600);err!=nil{t.Fatal(err)}
 inherited,err:=os.Open(sentinel);if err!=nil{t.Fatal(err)}
 defer inherited.Close()
 inheritedDevice,err:=os.Open("/dev/zero");if err!=nil{t.Fatal(err)}
 defer inheritedDevice.Close()
 var st unix.Stat_t
 if err:=unix.Fstat(int(inherited.Fd()),&st);err!=nil{t.Fatal(err)}
 argv:=func(mode string)[]string{return []string{exe,"-test.run=^TestHostAdmissionProbe$","-test.v","--","host-admission-fixture",mode,proof,strconv.FormatUint(st.Ino,10)}}
 control:=func(mode string,passFD bool){
  a:=argv(mode);c:=exec.Command(a[0],a[1:]...)
  c.SysProcAttr=&syscall.SysProcAttr{Credential:&syscall.Credential{Uid:421375,Gid:421375,Groups:[]uint32{}}}
  if passFD{c.ExtraFiles=[]*os.File{inherited,inheritedDevice}}
  if out,err:=c.CombinedOutput();err!=nil{t.Fatalf("control %s: %v %s",mode,err,out)}
 }
 control("allow",false);control("fd-control",true)
 r:=hostAdmissionRequest{Slice:slice,UID:421375,GID:421375,Device:hostDeviceRule{2,1,5},Sysctl:"kernel/hostname",Argv:argv("deny")}
 var fdFixture *hostInheritedFixture
 if descriptors{
  // Open all four resources before any protection in this slice exists.
  fdFixture=newHostInheritedFixture(t,dir,exe,cg)
  fdFixture.positive(t,"",false)
  fdFixture.positive(t,"",true)
 }
 var guarded func(string)
 var baselineRaw string
 if composite{
  guarded=prepareGuardedDevicePrecedenceFixture(t,cg,exe)
  baseline:=hostBaselinePolicy{Parent:cg,Device:r.Device,Sysctl:r.Sysctl}
  raw,err:=json.Marshal(baseline);if err!=nil{t.Fatal(err)};baselineRaw=string(raw)
  t.Setenv(hostCompositeScopeEnv,hostCompositeRequired)
  t.Setenv(guardedHostBaselineEnv,baselineRaw)
  for _,name:=range hostCompositeComponents{t.Setenv(name,cg)}
 }
 if _,err:=hostAdmissionCommand(r);err==nil{t.Fatal("admitted without required policy")}
 if composite{guarded("refuse:required subtree policy")}
 if err:=installHostDeviceRule(cg,r.Device);err!=nil{t.Fatal(err)}
 pins,_,err:=hostDevicePins(cg,r.Device);if err!=nil{t.Fatal(err)}
 defer func(){for _,name:=range []string{"link","events","lost"}{if err:=os.Remove(filepath.Join(pins,name));err!=nil{t.Error(err)}};if err:=os.Remove(pins);err!=nil{t.Error(err)}}()
 if _,err:=hostAdmissionCommand(r);err==nil{t.Fatal("admitted without sysctl policy")}
 if err:=installHostSysctlRule(cg,r.Sysctl);err!=nil{t.Fatal(err)}
 pin,_,err:=hostSysctlPin(cg,r.Sysctl);if err!=nil{t.Fatal(err)}
 defer func(){if err:=os.Remove(pin);err!=nil{t.Error(err)}}()
 // Direct clone into a protected child cgroup, without systemd-run or the
 // guarded launcher. The inherited cgroup hooks must deny device/sysctl
 // access regardless of how the workload was launched.
 direct,err:=os.MkdirTemp(cg,"direct-proof-");if err!=nil{t.Fatal(err)}
 defer func(){if err:=os.Remove(direct);err!=nil{t.Error(err)}}()
 directFD,err:=os.Open(direct);if err!=nil{t.Fatal(err)}
 defer directFD.Close()
 da:=argv("direct")
 dc:=exec.Command(da[0],da[1:]...)
 dc.SysProcAttr=&syscall.SysProcAttr{Credential:&syscall.Credential{Uid:421375,Gid:421375,Groups:[]uint32{}},UseCgroupFD:true,CgroupFD:int(directFD.Fd())}
 if out,err:=dc.CombinedOutput();err!=nil{t.Fatalf("direct cgroup admission: %v %s",err,out)}
 directProof,err:=os.ReadFile(proof)
 if err!=nil||strings.TrimSpace(string(directProof))!="0::/"+slice+"/"+filepath.Base(direct){t.Fatalf("direct hierarchy proof: %q %v",directProof,err)}
 if err:=os.Remove(proof);err!=nil{t.Fatal(err)}
 t.Log("KERNEL PROOF: direct unregistered clone inherited device/sysctl denial without systemd admission")
 // SC09B: actual systemd admission must also honor the independent
 // subtree prerequisite, not merely construct an unverified command.
 t.Setenv(hostBPFSubtreeScopeEnv,cg)
 if _,err:=hostAdmissionCommand(r);err==nil||!strings.Contains(err.Error(),"BPF subtree prerequisite"){t.Fatalf("missing subtree policy admitted: %v",err)}
 if composite{guarded("refuse:required subtree policy")}
 if _,err:=installHostBPFSubtreePolicy(direct);err!=nil{t.Fatal(err)}
 wrongRemoved:=false
 defer func(){if !wrongRemoved{if err:=removeHostBPFSubtreePolicy(direct);err!=nil{t.Error(err)}}}()
 t.Setenv(hostBPFSubtreeScopeEnv,direct)
 if _,err:=hostAdmissionCommand(r);err==nil||(!composite&&!strings.Contains(err.Error(),"outside protected subtree"))||(composite&&!strings.Contains(err.Error(),"mandatory host protection")){t.Fatalf("insufficient descendant policy admitted: %v",err)}
 if err:=removeHostBPFSubtreePolicy(direct);err!=nil{t.Fatal(err)}
 wrongRemoved=true
 t.Setenv(hostBPFSubtreeScopeEnv,cg)
 if _,err:=installHostBPFSubtreePolicy(cg);err!=nil{t.Fatal(err)}
 defer func(){if err:=removeHostBPFSubtreePolicy(cg);err!=nil{t.Error(err)}}()
 t.Setenv(hostPerfScopeEnv,cg)
 if _,err:=hostAdmissionCommand(r);err==nil||!strings.Contains(err.Error(),"perf policy prerequisite"){t.Fatalf("missing perf policy admitted: %v",err)}
 if composite{guarded("refuse:required perf policy")}
 if _,err:=installHostPerfPolicy(cg);err!=nil{t.Fatal(err)}
 defer func(){if err:=removeHostPerfPolicy(cg);err!=nil{t.Error(err)}}()
 t.Setenv(hostUserNSScopeEnv,cg)
 if _,err:=hostAdmissionCommand(r);err==nil||!strings.Contains(err.Error(),"user namespace policy prerequisite"){t.Fatalf("missing user namespace policy admitted: %v",err)}
 if composite{guarded("refuse:required user namespace policy")}
 if _,err:=installHostUserNSPolicy(cg);err!=nil{t.Fatal(err)}
 defer func(){if err:=removeHostUserNSPolicy(cg);err!=nil{t.Error(err)}}()
 t.Setenv(hostSetnsScopeEnv,cg)
 if _,err:=hostAdmissionCommand(r);err==nil||!strings.Contains(err.Error(),"setns policy prerequisite"){t.Fatalf("missing setns policy admitted: %v",err)}
 if composite{guarded("refuse:required setns policy")}
 if _,err:=installHostSetnsPolicy(cg);err!=nil{t.Fatal(err)}
 defer func(){if err:=removeHostSetnsPolicy(cg);err!=nil{t.Error(err)}}()
 if composite{
  // All components now installed. Missing, wrong or downgraded contracts
  // must refuse before either actual launcher can execute a payload.
  refuse:=func(reason string){
   t.Helper()
   if cmd,err:=hostAdmissionCommand(r);err==nil||cmd!=nil||!strings.Contains(err.Error(),reason){t.Fatalf("service must refuse %s: %v",reason,err)}
   if _,err:=os.Lstat(proof);!os.IsNotExist(err){t.Fatalf("unexpected service payload: %v",err)}
   guarded("refuse:"+reason)
  }
  t.Setenv(hostCompositeScopeEnv,"");refuse("mandatory host protection mode")
  t.Setenv(hostCompositeScopeEnv,hostCompositeRequired)
  for _,name:=range hostCompositeComponents{
   t.Setenv(name,"");if err:=os.Unsetenv(name);err!=nil{t.Fatal(err)}
   refuse(name)
   t.Setenv(name,direct);refuse(name)
   t.Setenv(name,cg)
  }
  t.Setenv(guardedHostBaselineEnv,"");if err:=os.Unsetenv(guardedHostBaselineEnv);err!=nil{t.Fatal(err)}
  refuse("requires device/sysctl baseline")
  t.Setenv(guardedHostBaselineEnv,baselineRaw)
  wrong:=hostBaselinePolicy{Parent:cg,Device:hostDeviceRule{2,1,3},Sysctl:r.Sysctl}
  b,err:=json.Marshal(wrong);if err!=nil{t.Fatal(err)}
  t.Setenv(guardedHostBaselineEnv,string(b))
  if cmd,err:=hostAdmissionCommand(r);err==nil||cmd!=nil||!strings.Contains(err.Error(),"differs from service request"){t.Fatalf("incorrect service contract: %v",err)}
  guarded("refuse:required device policy")
  wrong=hostBaselinePolicy{Parent:cg,Device:r.Device,Sysctl:"kernel/domainname"}
  b,err=json.Marshal(wrong);if err!=nil{t.Fatal(err)}
  t.Setenv(guardedHostBaselineEnv,string(b))
  if cmd,err:=hostAdmissionCommand(r);err==nil||cmd!=nil||!strings.Contains(err.Error(),"differs from service request"){t.Fatalf("incorrect service sysctl contract: %v",err)}
  guarded("refuse:required sysctl policy")
  t.Setenv(guardedHostBaselineEnv,baselineRaw)
  t.Setenv("GAVEL_CGROUP_PATH",direct)
  guarded("refuse:parent mismatch")
  t.Setenv("GAVEL_CGROUP_PATH",cg)
  // Actual guarded payload validates birth and device effects, not just
  // generated command. Actual service fixture below observes all controls.
  guarded("denied")
  if fdFixture!=nil{
   // All six required policies are live. Deliberate direct inheritance
   // tests acquisition-only limitations, not an admitted payload.
   fdFixture.positive(t,direct,true)
   fdFixture.positive(t,direct,false)
   fdFixture.admitted(t,r)
   t.Log("KERNEL PROOF: inherited descriptor qualification completed under composite admission")
  }
  t.Log("KERNEL PROOF: composite guarded and service admission reject missing/wrong components and exact-parent mismatch")
 }
 cmd,err:=hostAdmissionCommand(r);if err!=nil{t.Fatal(err)}
 // Even a descriptor supplied to the systemd-run client must not reach
 // the independent service-manager-created workload.
 cmd.ExtraFiles=[]*os.File{inherited,inheritedDevice}
 if out,err:=cmd.CombinedOutput();err!=nil{journal,_:=exec.Command("/usr/bin/journalctl","--no-pager","-n","40","-u",slice).CombinedOutput();t.Fatalf("service admission: %v %s journal=%s",err,out,journal)}
 raw,err:=os.ReadFile(proof);if err!=nil||!strings.HasPrefix(string(raw),"0::/"+slice+"/"){t.Fatalf("no protected hierarchy proof: %q %v",raw,err)}
 if _,err:=verifyHostBPFSubtreePolicy(cg);err!=nil{t.Fatal(err)}
 if _,err:=verifyHostPerfPolicy(cg);err!=nil{t.Fatal(err)}
 if _,err:=verifyHostUserNSPolicy(cg);err!=nil{t.Fatal(err)}
 if _,err:=verifyHostSetnsPolicy(cg);err!=nil{t.Fatal(err)}
 if composite{
  // Independent root probes born directly inside the protected hierarchy,
  // with matching outside controls. Prior test cases prove namespace
  // switching/creation effects; here verify all simultaneous live links,
  // and independently exercise map/perf and device/sysctl effects.
  for _,kind:=range []string{"bpf","perf"}{
   name,fixture:="TestHostBPFMapCreateProbe","gavel-bpf-map-fixture"
   if kind=="perf"{name,fixture="TestHostPerfOpenProbe","gavel-perf-fixture"}
   // A systemd slice can have enabled subtree controllers and is not
   // necessarily a valid task leaf. Exercise the independently born child.
   for _,c:=range []string{direct}{
    f,err:=os.Open(c);if err!=nil{t.Fatal(err)}
    p:=exec.Command(exe,"-test.run=^"+name+"$","-test.v","--",fixture,c,"deny")
    p.Env=[]string{"PATH=/usr/bin:/bin","LANG=C"}
    p.SysProcAttr=&syscall.SysProcAttr{UseCgroupFD:true,CgroupFD:int(f.Fd())}
    out,err:=p.CombinedOutput();f.Close()
    if err!=nil||!strings.Contains(string(out),"PASS: "+name)||!strings.Contains(string(out),fmt.Sprintf("capeff=%x result=deny",readEffectiveCapabilityMask())){t.Fatalf("composite independent %s: %v %s",kind,err,out)}
    t.Log(string(out))
   }
   // Use a sibling of the dedicated slice, never an assumed unprotected child.
   outside,err:=os.MkdirTemp("/sys/fs/cgroup","gavel-composite-outside-");if err!=nil{t.Fatal(err)}
   f,err:=os.Open(outside);if err!=nil{os.Remove(outside);t.Fatal(err)}
   p:=exec.Command(exe,"-test.run=^"+name+"$","-test.v","--",fixture,outside,"allow")
   p.Env=[]string{"PATH=/usr/bin:/bin","LANG=C"}
   p.SysProcAttr=&syscall.SysProcAttr{UseCgroupFD:true,CgroupFD:int(f.Fd())}
   out,err:=p.CombinedOutput();f.Close();cleanup:=os.Remove(outside)
   if err!=nil||cleanup!=nil||!strings.Contains(string(out),"PASS: "+name)||!strings.Contains(string(out),fmt.Sprintf("capeff=%x result=allow",readEffectiveCapabilityMask())){t.Fatalf("composite outside %s: %v %v %s",kind,err,cleanup,out)}
   t.Log(string(out))
  }
  t.Log("KERNEL PROOF: composite actual guarded child and systemd service placement, live six-component protection, independent map/perf denies and sibling positive controls")
 }
 t.Log("KERNEL PROOF: actual service admitted with both verified setns hooks; existing seccomp remains independent")
 t.Log("KERNEL PROOF: actual systemd service admitted with verified user namespace subtree; independent service restrictions remain active")
 t.Log("KERNEL PROOF: actual systemd admission refused missing perf policy and ran inside verified perf subtree; existing seccomp remains independent")
 t.Log("KERNEL PROOF: actual systemd service launched inside verified BPF subtree; missing and insufficient scope refused; LSM policy remained installed (service syscall denial also enforced by existing seccomp)")
 t.Log("KERNEL PROOF: independent systemd admission refused missing policies; BPF/perf/unshare/setns blocked by seccomp, device/sysctl denied, device/sysctl aliases denied, no inherited caller file/device descriptors, workload born in protected slice")
}

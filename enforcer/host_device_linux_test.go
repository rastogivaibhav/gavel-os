//go:build linux

package main

import (
 "encoding/binary"
 "encoding/json"
 "bytes"
 "github.com/cilium/ebpf/link"
 "errors"
 "fmt"
 "os"
 "os/exec"
 "path/filepath"
 "syscall"
 "strings"
 "github.com/cilium/ebpf"
 "testing"
 "time"

 "github.com/cilium/ebpf/rlimit"
 "golang.org/x/sys/unix"
)

func TestHostDeviceRuleValidation(t *testing.T){
 for _,args:=range [][]string{{},{"all","1","5"},{"char","-1","5"},{"char","4096","5"},{"char","1","1048576"}}{if _,err:=parseHostDeviceRule(args);err==nil{t.Fatalf("invalid rule accepted: %v",args)}}
 r,err:=parseHostDeviceRule([]string{"char","1","5"});if err!=nil{t.Fatal(err)}
 raw:=make([]byte,40)
 binary.NativeEndian.PutUint64(raw,42<<32|42)
 binary.NativeEndian.PutUint64(raw[8:],123)
 binary.NativeEndian.PutUint64(raw[16:],1000000000)
 binary.NativeEndian.PutUint32(raw[24:],2|2<<16)
 binary.NativeEndian.PutUint32(raw[28:],1)
 binary.NativeEndian.PutUint32(raw[32:],5)
 if _,err:=decodeHostDeviceViolation(raw,r);err!=nil{t.Fatal(err)}
 binary.NativeEndian.PutUint32(raw[32:],3)
 if _,err:=decodeHostDeviceViolation(raw,r);err==nil{t.Fatal("foreign device record accepted")}
}

func TestHostDeviceProbe(t *testing.T){
 args:=os.Args
 if len(args)<3||args[len(args)-2]!="device-fixture"{t.Skip("synthetic fixture")}
 mode:=args[len(args)-1]
 if os.Geteuid()!=421375{t.Fatal("unexpected fixture UID")}
 time.Sleep(200*time.Millisecond)
 for _,flag:=range []int{unix.O_RDONLY,unix.O_WRONLY}{
  fd,err:=unix.Open("/dev/null",flag|unix.O_CLOEXEC,0);if err!=nil{t.Fatalf("permitted device: %v",err)};unix.Close(fd)
  fd,err=unix.Open("/dev/zero",flag|unix.O_CLOEXEC,0)
  if mode=="deny"{
   if err==nil{unix.Close(fd);t.Fatal("protected device opened")}
   if !errors.Is(err,syscall.EPERM){t.Fatalf("expected device hook denial: %v",err)}
  }else{
   if err!=nil{t.Fatalf("outside-scope positive control: %v",err)};unix.Close(fd)
  }
 }
 if mode=="deny"{time.Sleep(2*time.Second)}
}

// A real guarded payload, not a mocked policy decision. The same executable,
// arguments, UID and guarded configuration run before and after the parent
// device hook is installed. Only harmless Linux pseudo-devices are accessed.
func TestHostGuardedDevicePrecedenceProbe(t *testing.T){
 args:=os.Args
 if len(args)<3||args[len(args)-2]!="guarded-device-precedence-fixture"{t.Skip("synthetic guarded device fixture")}
 if os.Getuid()!=421375||os.Geteuid()!=421375||os.Getgid()!=421375||os.Getegid()!=421375{t.Fatal("unexpected guarded fixture identity")}
 status,err:=os.ReadFile("/proc/self/status");if err!=nil{t.Fatal(err)}
 for _,field:=range []string{"NoNewPrivs:\t1","CapBnd:\t0000000000000000","CapEff:\t0000000000000000","Seccomp:\t2"}{
  if !strings.Contains(string(status),field){t.Fatalf("missing guarded kernel state: %s",field)}
 }
 placement,err:=os.ReadFile("/proc/self/cgroup");if err!=nil{t.Fatal(err)}
 // Positive control within both phases: write one byte to /dev/null.
 fd,err:=unix.Open("/dev/null",unix.O_WRONLY|unix.O_CLOEXEC,0);if err!=nil{t.Fatalf("allowed device open: %v",err)}
 n,err:=unix.Write(fd,[]byte{1});closeErr:=unix.Close(fd)
 if err!=nil||closeErr!=nil||n!=1{t.Fatalf("allowed device effect: n=%d err=%v close=%v",n,err,closeErr)}
 result:="denied"
 fd,err=unix.Open("/dev/zero",unix.O_RDONLY|unix.O_CLOEXEC,0)
 if err==nil{
  var b [1]byte;b[0]=255
  n,err:=unix.Read(fd,b[:]);closeErr:=unix.Close(fd)
  if err!=nil||closeErr!=nil||n!=1||b[0]!=0{t.Fatalf("protected device positive effect: n=%d byte=%d err=%v close=%v",n,b[0],err,closeErr)}
  result="allowed"
 }else if !errors.Is(err,syscall.EPERM){t.Fatalf("expected exact parent-device denial errno EPERM, got %v",err)}
 proof:=fmt.Sprintf("%s\nzero=%s\nnull=allowed\n",strings.TrimSpace(string(placement)),result)
 if err:=os.WriteFile(args[len(args)-1],[]byte(proof),0600);err!=nil{t.Fatal(err)}
}

// Use the existing scoped device-policy fixture; never install a rule at the
// root cgroup. The legacy guarded network/syscall/credential profile permits
// the pseudo-device read in the positive phase. This proves actual OS
// composition, not an explicit OPA device authorization or universal coverage.
func prepareGuardedDevicePrecedenceFixture(t *testing.T,cg,exe string)func(string){
 t.Helper()
 rel,err:=filepath.Rel("/sys/fs/cgroup",cg)
 if err!=nil||rel=="."||strings.HasPrefix(rel,".."){t.Fatalf("invalid fixture parent: %q %v",rel,err)}
 dir,err:=os.MkdirTemp("/mnt","gavel-guarded-device-precedence-");if err!=nil{t.Fatal(err)}
 t.Cleanup(func(){if err:=os.RemoveAll(dir);err!=nil{t.Errorf("guarded device fixture cleanup: %v",err)}})
 if err:=os.Chown(dir,421375,421375);err!=nil{t.Fatal(err)}
 proof:=filepath.Join(dir,"proof")
 // Both phases use identical local guarded policy and identical argv.
 for key,value:=range map[string]string{
  "GAVEL_CGROUP_PATH":cg,"GAVEL_MACHINE_KEY":"","GAVEL_POLICY_AUTHORITY":"",
  "GAVEL_MONITORED_PIDS":"","GAVEL_BLOCKED_IPS":"127.0.0.2","GAVEL_BLOCKED_IPV6":"",
  "GAVEL_PROXY_IPV4":"","GAVEL_PROXY_PORT":"","GAVEL_AGENT_UID":"421375","GAVEL_AGENT_GID":"421375",
 }{t.Setenv(key,value)}
 // Explicitly select the existing non-strict guarded profile for this
 // bounded device test, without changing production defaults or controls.
 for _,key:=range []string{guardedHostProfileEnv,guardedFilesystemEnv,guardedFilesystemProfileEnv,guardedNetProfileEnv,guardedTCPAllowEnv,aggregateParentEnv,guardedCPUBudgetEnv,guardedMemoryBudgetEnv,guardedPidsBudgetEnv,guardedStorageRootEnv,guardedStorageBytesEnv,guardedStorageInodesEnv,guardedExpectedDigestEnv,guardedHostBaselineEnv}{
  t.Setenv(key,"");if err:=os.Unsetenv(key);err!=nil{t.Fatal(err)}
 }
 argv:=[]string{exe,"-test.run=^TestHostGuardedDevicePrecedenceProbe$","-test.v","--","guarded-device-precedence-fixture",proof}
 return func(want string){
  t.Helper()
  if _,err:=os.Lstat(proof);!os.IsNotExist(err){t.Fatalf("unexpected stale proof: %v",err)}
  launchErr:=runGuardedAgent(argv)
  if strings.HasPrefix(want,"refuse:"){
   reason:=strings.TrimPrefix(want,"refuse:")
   if launchErr==nil||!strings.Contains(launchErr.Error(),reason){t.Fatalf("expected admission refusal %s: %v",reason,launchErr)}
   if _,err:=os.Lstat(proof);!os.IsNotExist(err){t.Fatalf("refused admission produced payload proof: %v",err)}
   t.Logf("KERNEL PROOF: mandatory baseline refused before payload: %s",reason)
   return
  }
  if launchErr!=nil{t.Fatalf("actual guarded launcher (%s): %v",want,launchErr)}
  raw,err:=os.ReadFile(proof);if err!=nil{t.Fatal(err)}
  lines:=strings.Split(strings.TrimSpace(string(raw)),"\n")
  prefix:="0::/"+rel+"/"
  if len(lines)!=3||!strings.HasPrefix(lines[0],prefix)||!guardedCgroupName.MatchString(strings.TrimPrefix(lines[0],prefix))||lines[1]!="zero="+want||lines[2]!="null=allowed"{
   t.Fatalf("incorrect guarded placement or observed device effects: %q",raw)
  }
  child:=filepath.Join(cg,strings.TrimPrefix(lines[0],prefix))
  if _,err:=os.Lstat(child);!os.IsNotExist(err){t.Fatalf("guarded child cleanup incomplete: %v",err)}
  if err:=os.Remove(proof);err!=nil{t.Fatal(err)}
  t.Logf("KERNEL PROOF: guarded launcher placement=%s zero=%s null=allowed (actual read/write effects, same guarded configuration)",lines[0],want)
 }
}

func TestKernelHostDevicePolicyDenial(t *testing.T){
 if os.Getenv("GAVEL_RUN_KERNEL_TESTS")!="1"{t.Skip("authorized disposable VM only")}
 if os.Geteuid()!=0{t.Fatal("requires root")}
 if err:=rlimit.RemoveMemlock();err!=nil{t.Fatal(err)}
 hz,err:=hostClockTicks();if err!=nil{t.Fatal(err)}
 parent,ok:=resolveLinuxCgroupPath();if !ok{t.Fatal("no cgroup parent")}
 cg,err:=os.MkdirTemp(parent,"gavel-device-proof-");if err!=nil{t.Fatal(err)}
 defer func(){if err:=os.Remove(cg);err!=nil{t.Error(err)}}()
 nested:=filepath.Join(cg,"independent")
 if err:=os.Mkdir(nested,0755);err!=nil{t.Fatal(err)}
 defer func(){if err:=os.Remove(nested);err!=nil{t.Error(err)}}()
 r:=hostDeviceRule{2,1,5}
 exe,err:=os.Executable();if err!=nil{t.Fatal(err)}
 control:=exec.Command(exe,"-test.run=^TestHostDeviceProbe$","-test.v","--","device-fixture","allow")
 control.SysProcAttr=&syscall.SysProcAttr{Credential:&syscall.Credential{Uid:421375,Gid:421375,Groups:[]uint32{}}}
 if out,err:=control.CombinedOutput();err!=nil{t.Fatalf("positive control: %v %s",err,out)}
 guardedDeviceProof:=prepareGuardedDevicePrecedenceFixture(t,cg,exe)
 guardedDeviceProof("allowed")
 baseline:=hostBaselinePolicy{Parent:cg,Device:r,Sysctl:"kernel/hostname"}
 encodeBaseline:=func(p hostBaselinePolicy)string{raw,err:=json.Marshal(p);if err!=nil{t.Fatal(err)};return string(raw)}
 t.Setenv(guardedHostBaselineEnv,encodeBaseline(baseline))
 guardedDeviceProof("refuse:required sysctl policy")
 if err:=installHostDeviceRule(cg,r);err!=nil{t.Fatal(err)}
 pins,scope,err:=hostDevicePins(cg,r);if err!=nil{t.Fatal(err)}
 var ownedEventsID ebpf.MapID
 defer func(){
  for _,name:=range []string{"link","events","lost"}{
   path:=filepath.Join(pins,name)
   if name=="events"&&ownedEventsID!=0{
    m,err:=ebpf.LoadPinnedMap(path,nil);if err!=nil{t.Errorf("owned events cleanup lookup: %v",err);continue}
    info,err:=m.Info();m.Close();if err!=nil{t.Error(err);continue}
    id,ok:=info.ID();if !ok||id!=ownedEventsID{t.Errorf("refusing cleanup of unowned events pin: %d",id);continue}
   }
   if err:=os.Remove(path);err!=nil{t.Error(err)}
  }
  if err:=os.Remove(pins);err!=nil{t.Error(err)}
 }()
 if err:=installHostDeviceRule(cg,r);err==nil{t.Fatal("overwrote immutable policy")}
 // Installer already returned and closed all its handles. Reopen the
 // persistent kernel source, then launch without guarded registration.
 source,err:=openHostDeviceSource(cg,r);if err!=nil{t.Fatal(err)}
 defer source.close()
 // Compare actual attached kernel metadata against a different exact policy.
 pinned,err:=link.LoadPinnedLink(filepath.Join(pins,"link"),nil);if err!=nil{t.Fatal(err)}
 defer pinned.Close()
 li,err:=pinned.Info();if err!=nil{t.Fatal(err)}
 program,err:=ebpf.NewProgramFromID(li.Program);if err!=nil{t.Fatal(err)}
 defer program.Close()
 pi,err:=program.Info();if err!=nil{t.Fatal(err)}
 if err:=verifyHostDeviceProgramTag(r,pi.Tag);err!=nil{t.Fatal(err)}
 if err:=verifyHostDeviceProgramTag(hostDeviceRule{2,1,3},pi.Tag);err==nil||!strings.Contains(err.Error(),"tag mismatch"){t.Fatalf("wrong exact policy tag not rejected: %v",err)}
 t.Log("KERNEL PROOF: attached device program tag matches exact policy and rejects different device identity")
 // Substitute only the telemetry pin, never the enforcement link. The
 // identical-shape foreign map must be refused; restore the owned pin
 // before running the existing observed-effect controls.
 func(){
  foreign,err:=ebpf.NewMap(&ebpf.MapSpec{Type:ebpf.RingBuf,MaxEntries:1<<16});if err!=nil{t.Fatal(err)}
  defer foreign.Close()
  pin:=filepath.Join(pins,"events")
  mapID:=func(m *ebpf.Map) ebpf.MapID {
   t.Helper()
   info,err:=m.Info();if err!=nil{t.Fatal(err)}
   id,ok:=info.ID();if !ok||id==0{t.Fatal("fixture map ID unavailable")}
   return id
  }
  pinnedID:=func() (ebpf.MapID,error) {
   m,err:=ebpf.LoadPinnedMap(pin,nil);if err!=nil{return 0,err}
   defer m.Close()
   info,err:=m.Info();if err!=nil{return 0,err}
   id,ok:=info.ID();if !ok||id==0{return 0,errors.New("pinned fixture map ID unavailable")}
   return id,nil
  }
  ownedID,foreignID:=mapID(source.events),mapID(foreign)
  ownedEventsID=ownedID
  if ownedID==foreignID{t.Fatal("foreign fixture unexpectedly shares owned map ID")}
  // A map opened from a pin remembers its pinned path in cilium/ebpf.
  // Pinning that same handle to the same path may be a no-op even after
  // unlink. Obtain a fresh, unpinned handle to the live owned map by ID.
  owned,err:=ebpf.NewMapFromID(ownedID);if err!=nil{t.Fatal(err)}
  defer owned.Close()
  if id,err:=pinnedID();err!=nil||id!=ownedID{t.Fatalf("initial owned pin mismatch: %d %v",id,err)}
  if err:=os.Remove(pin);err!=nil{t.Fatal(err)}
  defer func(){
   id,err:=pinnedID()
   switch {
   case err==nil&&id==foreignID:
    if err:=os.Remove(pin);err!=nil{t.Errorf("foreign pin cleanup: %v",err);return}
   case err==nil&&id==ownedID:
    return
   case errors.Is(err,os.ErrNotExist):
    // Foreign pin creation may have failed before installing a pin.
   default:
    t.Errorf("refusing to remove unexpected fixture pin: id=%d err=%v",id,err);return
   }
   if err:=owned.Pin(pin);err!=nil{t.Errorf("restore owned events pin: %v",err);return}
   if id,err:=pinnedID();err!=nil||id!=ownedID{t.Errorf("restored owned pin mismatch: %d %v",id,err);return}
   t.Logf("KERNEL PROOF: restored events pin kernel map ID %d after removing foreign map ID %d",ownedID,foreignID)
  }()
  if err:=foreign.Pin(pin);err!=nil{t.Fatal(err)}
  if id,err:=pinnedID();err!=nil||id!=foreignID{t.Fatalf("foreign pin mismatch: %d %v",id,err)}
  other,err:=openHostDeviceSource(cg,r)
  if other!=nil{other.close()}
  if err==nil||!strings.Contains(err.Error(),"device program map identity mismatch"){t.Fatalf("foreign telemetry map not specifically rejected: %v",err)}
 }()
 if t.Failed(){t.FailNow()}
 restored,err:=openHostDeviceSource(cg,r);if err!=nil{t.Fatalf("matching restored map refused: %v",err)}
 restored.close()
 t.Log("KERNEL PROOF: attached device program rejected foreign identical-shape telemetry map; restored matching map accepted")
 fd,err:=os.Open(nested);if err!=nil{t.Fatal(err)}
 defer fd.Close()
 child:=exec.Command(exe,"-test.run=^TestHostDeviceProbe$","-test.v","--","device-fixture","deny")
 child.SysProcAttr=&syscall.SysProcAttr{UseCgroupFD:true,CgroupFD:int(fd.Fd()),Credential:&syscall.Credential{Uid:421375,Gid:421375,Groups:[]uint32{}}}
 child.Stdout=os.Stdout;child.Stderr=os.Stderr
 if err:=child.Start();err!=nil{t.Fatal(err)}
 defer func(){if child.ProcessState==nil{_ = child.Process.Kill();_ = child.Wait()}}()
 identity,err:=observeHostProcess(uint32(child.Process.Pid));if err!=nil{t.Fatal(err)}
 var access uint32
 source.reader.SetDeadline(time.Now().Add(1500*time.Millisecond))
 for access&6!=6{
  record,err:=source.reader.Read();if err!=nil{t.Fatal(err)}
  d,err:=decodeHostDeviceViolation(record.RawSample,r);if err!=nil{t.Fatal(err)}
  if uint32(d.PIDTGID>>32)!=identity.HostPID{continue}
  e:=source.bind(d,hz)
  if e.Identity==nil||*e.Identity!=identity||e.ScopeCgroupID!=scope||e.Policy!=r.policyID()||d.CgroupID==scope{t.Fatalf("incorrect descendant attribution: %+v",e)}
  access|=d.AccessType>>16
 }
 if err:=child.Wait();err!=nil{t.Fatal(err)}
 if lost,err:=source.lost();err!=nil||lost!=0{t.Fatalf("device telemetry loss: %d %v",lost,err)}
 // Device node creation is a distinct kernel operation. A privileged
 // synthetic control may create harmless character nodes only in /mnt.
 dir,err:=os.MkdirTemp("/mnt","gavel-device-node-");if err!=nil{t.Fatal(err)}
 defer os.RemoveAll(dir)
 allowed:=filepath.Join(dir,"allowed")
 denied:=filepath.Join(dir,"denied")
 if err:=unix.Mknod(denied,unix.S_IFCHR|0600,int(unix.Mkdev(1,5)));err!=nil{t.Fatalf("mknod positive control: %v",err)}
 if err:=os.Remove(denied);err!=nil{t.Fatal(err)}
 probe:=exec.Command("/usr/bin/mknod",allowed,"c","1","3")
 probe.SysProcAttr=&syscall.SysProcAttr{UseCgroupFD:true,CgroupFD:int(fd.Fd())}
 if out,err:=probe.CombinedOutput();err!=nil{t.Fatalf("permitted node creation: %v %s",err,out)}
 probe=exec.Command("/usr/bin/mknod",denied,"c","1","5")
 probe.SysProcAttr=&syscall.SysProcAttr{UseCgroupFD:true,CgroupFD:int(fd.Fd())}
 if out,err:=probe.CombinedOutput();err==nil{t.Fatalf("protected node created: %s",out)}
 if _,err:=os.Lstat(denied);!os.IsNotExist(err){t.Fatal("protected node exists")}
 source.reader.SetDeadline(time.Now().Add(time.Second))
 for{
  record,err:=source.reader.Read();if err!=nil{t.Fatal(err)}
  d,err:=decodeHostDeviceViolation(record.RawSample,r);if err!=nil{t.Fatal(err)}
  if d.AccessType>>16&1!=0{break}
 }
 t.Log("KERNEL PROOF: persistent exact device rule denied unregistered descendant read/write opens and node creation; allowed controls succeeded; hook-specific telemetry correlated to live identity")
 // Verify the existing parent rule again immediately before the guarded
 // launch. The first phase proved that the same workload policy allowed
 // the read; this phase changes only the independent parent device hook.
 verified,err:=openHostDeviceSource(cg,r);if err!=nil{t.Fatal(err)}
 verified.close()
 // Preserve the already-qualified non-opt-in precedence comparison.
 if err:=os.Unsetenv(guardedHostBaselineEnv);err!=nil{t.Fatal(err)}
 guardedDeviceProof("denied")
 // Explicit baseline admission requires both independent policies.
 t.Setenv(guardedHostBaselineEnv,encodeBaseline(baseline))
 guardedDeviceProof("refuse:required sysctl policy")
 if err:=installHostSysctlRule(cg,baseline.Sysctl);err!=nil{t.Fatal(err)}
 sysctlPin,_,err:=hostSysctlPin(cg,baseline.Sysctl);if err!=nil{t.Fatal(err)}
 defer func(){if err:=os.Remove(sysctlPin);err!=nil{t.Error(err)}}()
 wrong:=baseline;wrong.Device=hostDeviceRule{2,1,3}
 t.Setenv(guardedHostBaselineEnv,encodeBaseline(wrong))
 guardedDeviceProof("refuse:required device policy")
 wrong=baseline;wrong.Parent=filepath.Dir(cg)
 t.Setenv(guardedHostBaselineEnv,encodeBaseline(wrong))
 guardedDeviceProof("refuse:host baseline parent mismatch")
 t.Setenv(guardedHostBaselineEnv,encodeBaseline(baseline))
 guardedDeviceProof("denied")
 t.Log("KERNEL PROOF: declared shared baseline rejects missing and mismatched policies before payload; matching device/sysctl policies admit guarded workload")
 t.Log("KERNEL PROOF: verified independent parent device deny overrides the otherwise permitted guarded workload read; allowed device write still succeeds")
}

func TestHostDeviceMapIdentity(t *testing.T){
 for _,tc:=range []struct{name string; ids []ebpf.MapID; events,lost ebpf.MapID; valid bool}{
  {"matching",[]ebpf.MapID{10,20},10,20,true},
  {"reverse order",[]ebpf.MapID{20,10},10,20,true},
  {"foreign events",[]ebpf.MapID{10,20},30,20,false},
  {"foreign lost",[]ebpf.MapID{10,20},10,30,false},
  {"missing",nil,10,20,false},
  {"extra",[]ebpf.MapID{10,20,30},10,20,false},
  {"duplicate",[]ebpf.MapID{10,10},10,10,false},
  {"zero",[]ebpf.MapID{0,20},0,20,false},
 }{t.Run(tc.name,func(t *testing.T){if (matchHostDeviceMapIDs(tc.ids,tc.events,tc.lost)==nil)!=tc.valid{t.Fatal("unexpected map identity verdict")}})}
}

func TestHostDeviceProgramTag(t *testing.T){
 r:=hostDeviceRule{2,1,5}
 ins:=hostDeviceInstructions(r)
 order:=hostDeviceInstructionByteOrder(binary.NativeEndian)
 var encoded bytes.Buffer
 if err:=ins.Marshal(&encoded,order);err!=nil{t.Fatal(err)}
 tag,err:=ins.Tag(order);if err!=nil{t.Fatal(err)}
 for _,tc:=range []struct{name string; rule hostDeviceRule; tag string; valid bool}{
  {"matching",r,tag,true},
  {"wrong kind",hostDeviceRule{1,1,5},tag,false},
  {"wrong major",hostDeviceRule{2,2,5},tag,false},
  {"wrong minor",hostDeviceRule{2,1,3},tag,false},
  {"missing",r,"",false},
  {"zero",r,"0000000000000000",false},
 }{t.Run(tc.name,func(t *testing.T){if (verifyHostDeviceProgramTag(tc.rule,tc.tag)==nil)!=tc.valid{t.Fatal("unexpected program tag verdict")}})}
}

func TestHostDeviceInstructionByteOrder(t *testing.T){
 for _,native:=range []binary.ByteOrder{binary.LittleEndian,binary.BigEndian,binary.NativeEndian}{
  order:=hostDeviceInstructionByteOrder(native)
  if order!=binary.LittleEndian&&order!=binary.BigEndian{t.Fatal("unsupported encoder byte order")}
  if order.Uint16([]byte{1,0})!=native.Uint16([]byte{1,0}){t.Fatal("host byte order mismatch")}
  ins:=hostDeviceInstructions(hostDeviceRule{2,1,5})
  var encoded bytes.Buffer
  if err:=ins.Marshal(&encoded,order);err!=nil{t.Fatal(err)}
  tag,err:=ins.Tag(order);if err!=nil{t.Fatal(err)}
  match,err:=ins.HasTag(tag,order);if err!=nil||!match{t.Fatalf("tag round trip: %t %v",match,err)}
 }
}

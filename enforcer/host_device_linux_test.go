//go:build linux

package main

import (
 "encoding/binary"
 "errors"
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
 if err:=installHostDeviceRule(cg,r);err!=nil{t.Fatal(err)}
 pins,scope,err:=hostDevicePins(cg,r);if err!=nil{t.Fatal(err)}
 defer func(){for _,name:=range []string{"link","events","lost"}{if err:=os.Remove(filepath.Join(pins,name));err!=nil{t.Error(err)}};if err:=os.Remove(pins);err!=nil{t.Error(err)}}()
 if err:=installHostDeviceRule(cg,r);err==nil{t.Fatal("overwrote immutable policy")}
 // Installer already returned and closed all its handles. Reopen the
 // persistent kernel source, then launch without guarded registration.
 source,err:=openHostDeviceSource(cg,r);if err!=nil{t.Fatal(err)}
 defer source.close()
 // Substitute only the telemetry pin, never the enforcement link. The
 // identical-shape foreign map must be refused; restore the owned pin
 // before running the existing observed-effect controls.
 func(){
  foreign,err:=ebpf.NewMap(&ebpf.MapSpec{Type:ebpf.RingBuf,MaxEntries:1<<16});if err!=nil{t.Fatal(err)}
  defer foreign.Close()
  pin:=filepath.Join(pins,"events")
  if err:=os.Remove(pin);err!=nil{t.Fatal(err)}
  defer func(){
   if err:=os.Remove(pin);err!=nil&&!os.IsNotExist(err){t.Errorf("foreign pin cleanup: %v",err)}
   if err:=source.events.Pin(pin);err!=nil{t.Errorf("restore owned events pin: %v",err)}
  }()
  if err:=foreign.Pin(pin);err!=nil{t.Fatal(err)}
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

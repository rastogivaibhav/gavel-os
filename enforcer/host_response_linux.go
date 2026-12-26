//go:build linux

package main

import (
 "fmt"
 "os"
 "path/filepath"
 "strconv"
 "strings"
 "time"

 "golang.org/x/sys/unix"
)

// An explicit trusted-host operator request, not an event-driven action.
// Only an existing Gavel cgroup with all matching pinned hooks qualifies.
// Never act on an arbitrary host PID or an unknown workload.
type hostResponseRequest struct {
 Action string
 Name string
 CgroupID uint64
 Identity HostProcessIdentity
}

func parseHostResponse(args []string)(hostResponseRequest,error){
 var r hostResponseRequest
 if len(args)!=6{return r,fmt.Errorf("usage: host-response quarantine|revoke NAME BOOT_ID CGROUP_ID PID START_TICKS")}
 r.Action,r.Name=args[0],args[1]
 cg,err:=strconv.ParseUint(args[3],10,64);if err!=nil{return r,err}
 pid,err:=strconv.ParseUint(args[4],10,32);if err!=nil{return r,err}
 ticks,err:=strconv.ParseUint(args[5],10,64);if err!=nil{return r,err}
 r.CgroupID=cg
 r.Identity=HostProcessIdentity{args[2],uint32(pid),ticks}
 if err:=r.validate();err!=nil{return r,err}
 return r,nil
}

func(r hostResponseRequest) validate()error{
 if r.Action!="quarantine"&&r.Action!="revoke"{return fmt.Errorf("explicit quarantine or revoke required")}
 if !guardedCgroupName.MatchString(r.Name)||r.CgroupID==0||!r.Identity.valid()||r.Identity.HostPID<=1{return fmt.Errorf("invalid response identity")}
 return nil
}

func verifyResponseTarget(parent string,r hostResponseRequest)(guardedRecoveryReceipt,error){
 if err:=r.validate();err!=nil{return guardedRecoveryReceipt{},err}
 id,n,err:=inspectGuardedRecoveryTarget(parent,r.Name)
 if err!=nil{return id,err}
 if n!=len(guardedNetworkPinSuffixes)||id.Inode!=r.CgroupID{return id,fmt.Errorf("response requires exact cgroup identity and all matching kernel pins")}
 fd,boot,err:=openHostProc();if err!=nil{return id,err}
 defer unix.Close(fd)
 if boot!=r.Identity.BootID{return id,fmt.Errorf("response boot mismatch")}
 o,err:=observeHostProcessAt(fd,boot,r.Identity.HostPID)
 if err!=nil||o.Identity!=r.Identity||o.EffectiveUID==0{return id,fmt.Errorf("response workload identity changed or is not unprivileged")}
 cg,err:=observedDenialCgroup(o.Cgroup)
 if err!=nil||cg!=r.CgroupID{return id,fmt.Errorf("response workload no longer in exact cgroup")}
 self,err:=observeHostProcessAt(fd,boot,uint32(os.Getpid()));if err!=nil{return id,err}
 if self.Cgroup==o.Cgroup||strings.HasPrefix(self.Cgroup,o.Cgroup+"/"){return id,fmt.Errorf("response cannot target own cgroup")}
 return id,nil
}

func responseControl(fd int,name,value string)error{
 control,err:=unix.Openat(fd,name,unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC,0);if err!=nil{return err}
 defer unix.Close(control)
 var st unix.Stat_t
 if err:=unix.Fstat(control,&st);err!=nil{return err}
 if st.Mode&unix.S_IFMT!=unix.S_IFREG||st.Uid!=0||st.Mode&0022!=0{return fmt.Errorf("untrusted cgroup response control")}
 n,err:=unix.Write(control,[]byte(value));if err!=nil{return err}
 if n!=len(value){return fmt.Errorf("incomplete response control write")}
 return nil
}

func responseState(fd int,key,value string)(bool,error){
 raw,err:=readHostProcAt(fd,"cgroup.events");if err!=nil{return false,err}
 for _,line:=range strings.Split(raw,"\n"){f:=strings.Fields(line);if len(f)==2&&f[0]==key{return f[1]==value,nil}}
 return false,fmt.Errorf("missing cgroup response state %s",key)
}

func waitResponseState(fd int,key,value string)error{
 deadline:=time.Now().Add(5*time.Second)
 for{
  ok,err:=responseState(fd,key,value);if err!=nil{return err}
  if ok{return nil}
  if !time.Now().Before(deadline){return fmt.Errorf("response state %s=%s not confirmed",key,value)}
  time.Sleep(20*time.Millisecond)
 }
}

// Scope is the exact, pinned dedicated cgroup. The observer cannot invoke
// this path automatically. Freeze leaves all policy links installed. Revoke
// requires a separate explicit request and an already frozen cgroup.
// Trusted root must not concurrently replace, migrate or repopulate targets.
func executeHostResponse(parent string,r hostResponseRequest)error{
 if os.Geteuid()!=0{return fmt.Errorf("response requires privileged host operator")}
 id,err:=verifyResponseTarget(parent,r);if err!=nil{return err}
 fd,err:=unix.Open(filepath.Join(parent,r.Name),unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC,0);if err!=nil{return err}
 defer unix.Close(fd)
 var st unix.Stat_t
 if err:=unix.Fstat(fd,&st);err!=nil{return err}
 if st.Ino!=id.Inode||uint64(st.Dev)!=id.Device{return fmt.Errorf("response cgroup replaced")}
 current,err:=verifyResponseTarget(parent,r);if err!=nil||current!=id{return fmt.Errorf("response target changed: %v",err)}
 if r.Action=="quarantine"{
  if err:=responseControl(fd,"cgroup.freeze","1");err!=nil{return err}
  return waitResponseState(fd,"frozen","1")
 }
 frozen,err:=responseState(fd,"frozen","1");if err!=nil{return err}
 if !frozen{return fmt.Errorf("revoke requires confirmed quarantine first")}
 if err:=responseControl(fd,"cgroup.kill","1");err!=nil{return err}
 // No policy unpin, cgroup deletion or new admission here. The existing
 // supervisor/recovery lifecycle remains responsible for cleanup.
 return waitResponseState(fd,"populated","0")
}

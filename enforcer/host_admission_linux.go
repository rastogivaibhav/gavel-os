//go:build linux

package main

import (
 "fmt"
 "os"
 "os/exec"
 "path/filepath"
 "regexp"
 "strconv"
 "strings"

 "golang.org/x/sys/unix"
)

// A separate systemd-managed admission path. This does not make arbitrary
// host execs mandatory: trusted host provisioning must route the workloads
// covered by this contract through the designated service manager.
// Distinct errno for the explicit syscall filter: ordinary kernel DAC and
// perf_event_paranoid can already produce EACCES without this policy.
const hostAdmissionFilterErrno=unix.EUCLEAN

var hostAdmissionSlice=regexp.MustCompile(`^gavel[a-zA-Z0-9]{1,64}\.slice$`)

type hostAdmissionRequest struct{
 Slice string
 UID,GID uint32
 Device hostDeviceRule
 Sysctl string
 Argv []string
}

func(r hostAdmissionRequest) validate()error{
 if !hostAdmissionSlice.MatchString(r.Slice)||r.UID==0||r.GID==0||r.UID>=4294967295||r.GID>=4294967295{return fmt.Errorf("invalid dedicated slice or workload credentials")}
 if err:=r.Device.validate();err!=nil{return err}
 if err:=validateHostSysctl(r.Sysctl);err!=nil{return err}
 if len(r.Argv)==0||!filepath.IsAbs(r.Argv[0])||filepath.Clean(r.Argv[0])!=r.Argv[0]{return fmt.Errorf("absolute canonical executable required")}
 return nil
}

func parseHostAdmission(args []string)(hostAdmissionRequest,error){
 var r hostAdmissionRequest
 if len(args)<9||args[7]!="--"{return r,fmt.Errorf("usage: host-admit SLICE UID GID char|block MAJOR MINOR SYSCTL -- EXECUTABLE [ARGS...]")}
 uid,err:=strconv.ParseUint(args[1],10,32);if err!=nil{return r,err}
 gid,err:=strconv.ParseUint(args[2],10,32);if err!=nil{return r,err}
 rule,err:=parseHostDeviceRule(args[3:6]);if err!=nil{return r,err}
 r=hostAdmissionRequest{Slice:args[0],UID:uint32(uid),GID:uint32(gid),Device:rule,Sysctl:args[6],Argv:append([]string(nil),args[8:]...)}
 return r,r.validate()
}

func trustedAdmissionExecutable(path string)error{
 if err:=validateTrustedDirectoryChain(filepath.Dir(path));err!=nil{return err}
 var st unix.Stat_t
 if err:=unix.Lstat(path,&st);err!=nil{return err}
 if st.Mode&unix.S_IFMT!=unix.S_IFREG||st.Uid!=0||st.Mode&0022!=0||st.Mode&0111==0{return fmt.Errorf("untrusted admission executable: %s",path)}
 return nil
}

func admissionSlicePath(slice string)(string,error){
 if !hostAdmissionSlice.MatchString(slice){return "",fmt.Errorf("invalid admission slice")}
 out,err:=exec.Command("/usr/bin/systemctl","show","--property=ControlGroup","--value",slice).Output()
 if err!=nil{return "",err}
 if strings.TrimSpace(string(out))!="/"+slice{return "",fmt.Errorf("slice not active at expected cgroup")}
 cg:=filepath.Join("/sys/fs/cgroup",slice)
 if _,err:=hostDeviceScope(cg);err!=nil{return "",err}
 return cg,nil
}

// systemd installs these before exec. No shell, no inherited caller file
// descriptors, no service-manager delegation. A trusted host operator is
// required to keep the slice and pinned policy stable through admission.
func hostAdmissionCommand(r hostAdmissionRequest)(*exec.Cmd,error){
 if os.Geteuid()!=0{return nil,fmt.Errorf("host admission requires privileged operator")}
 if err:=requireHostBPFMapAdmission();err!=nil{return nil,fmt.Errorf("BPF map policy prerequisite: %w",err)}
 if err:=requireHostLSMCapability();err!=nil{return nil,fmt.Errorf("BPF LSM prerequisite: %w",err)}
 if err:=r.validate();err!=nil{return nil,err}
 if err:=trustedAdmissionExecutable(r.Argv[0]);err!=nil{return nil,err}
 cg,err:=admissionSlicePath(r.Slice);if err!=nil{return nil,err}
 baseline:=hostBaselinePolicy{Parent:cg,Device:r.Device,Sysctl:r.Sysctl}
 mandatory,err:=captureHostComposite(cg,&baseline);if err!=nil{return nil,fmt.Errorf("mandatory host protection: %w",err)}
 subtree,err:=hostBPFSubtreeAdmission(cg);if err!=nil{return nil,fmt.Errorf("BPF subtree prerequisite: %w",err)}
 perf,err:=hostPerfAdmission(cg);if err!=nil{return nil,fmt.Errorf("perf policy prerequisite: %w",err)}
 userns,err:=hostUserNSAdmission(cg);if err!=nil{return nil,fmt.Errorf("user namespace policy prerequisite: %w",err)}
 setns,err:=hostSetnsAdmission(cg);if err!=nil{return nil,fmt.Errorf("setns policy prerequisite: %w",err)}
 if err:=baseline.verify(cg);err!=nil{return nil,err}
 if mandatory!=nil{
  if err:=mandatory.verify(cg,nil,subtree,perf,userns,setns);err!=nil{return nil,fmt.Errorf("mandatory host protection: %w",err)}
 }
 args:=[]string{"--quiet","--wait","--collect","--expand-environment=no","--service-type=exec","--slice="+r.Slice,
  "--property=User="+strconv.FormatUint(uint64(r.UID),10),
  "--property=Group="+strconv.FormatUint(uint64(r.GID),10),
  "--property=SupplementaryGroups=",
  "--property=NoNewPrivileges=yes",
  "--property=CapabilityBoundingSet=",
  "--property=AmbientCapabilities=",
  "--property=Delegate=no",
  "--property=RestrictNamespaces=yes",
  "--property=SystemCallFilter=~bpf perf_event_open unshare setns",
  "--property=SystemCallErrorNumber=EUCLEAN",
  "--property=FileDescriptorStoreMax=0",
  "--property=StandardInput=null",
  "--property=StandardOutput=journal",
  "--property=StandardError=journal",
  "--property=WorkingDirectory=/",
  "--"}
 args=append(args,r.Argv...)
 if subtree!=nil{
  // Trusted systemd creates the service cgroup under this exact slice;
  // revalidate the selected slice and immutable pin before returning.
  current,err:=admissionSlicePath(r.Slice);if err!=nil{return nil,err}
  if err:=subtree.verifyPlacement(current,nil);err!=nil{return nil,fmt.Errorf("BPF subtree prerequisite: %w",err)}
 }
 if perf!=nil{
  current,err:=admissionSlicePath(r.Slice);if err!=nil{return nil,err}
  if err:=perf.verifyPlacementWith(current,nil,verifyHostPerfPolicy);err!=nil{return nil,fmt.Errorf("perf policy prerequisite: %w",err)}
 }
 if userns!=nil{
  current,err:=admissionSlicePath(r.Slice);if err!=nil{return nil,err}
  if err:=userns.verifyPlacementWith(current,nil,verifyHostUserNSPolicy);err!=nil{return nil,fmt.Errorf("user namespace policy prerequisite: %w",err)}
 }
 if setns!=nil{
  current,err:=admissionSlicePath(r.Slice);if err!=nil{return nil,err}
  if err:=setns.verifyPlacement(current,nil);err!=nil{return nil,fmt.Errorf("setns policy prerequisite: %w",err)}
 }
 if mandatory!=nil{
  current,err:=admissionSlicePath(r.Slice);if err!=nil{return nil,err}
  if err:=mandatory.verify(current,nil,subtree,perf,userns,setns);err!=nil{return nil,fmt.Errorf("mandatory host protection: %w",err)}
 }
 return exec.Command("/usr/bin/systemd-run",args...),nil
}

func runHostAdmission(r hostAdmissionRequest)error{
 cmd,err:=hostAdmissionCommand(r);if err!=nil{return err}
 // No ambient resources are intentionally supplied to the systemd-run
 // client. The service itself is created independently by systemd.
 // Fail closed if the kernel cannot seal ambient descriptors.
 if err:=sealAmbientDescriptors();err!=nil{return fmt.Errorf("service descriptor isolation: %w",err)}
 cmd.Stdin=nil
 cmd.Stdout=os.Stdout;cmd.Stderr=os.Stderr
 return cmd.Run()
}

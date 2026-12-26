//go:build linux

package main

import (
 "crypto/sha256"
 "fmt"
 "os"
 "path/filepath"
 "regexp"
 "strings"

 "github.com/cilium/ebpf"
 "github.com/cilium/ebpf/asm"
 "github.com/cilium/ebpf/link"
 "golang.org/x/sys/unix"
)

const hostSysctlPinRoot="/sys/fs/bpf/gavel-host-sysctl"

var sysctlComponent=regexp.MustCompile(`^[A-Za-z0-9_]+$`)

// Exact canonical proc sysctl name. No globs, path traversal or aliases.
func validateHostSysctl(name string)error{
 if len(name)<3||len(name)>127||!strings.Contains(name,"/"){return fmt.Errorf("expected canonical relative sysctl name")}
 for _,part:=range strings.Split(name,"/"){if !sysctlComponent.MatchString(part){return fmt.Errorf("invalid sysctl component")}}
 return nil
}

func hostSysctlPolicyID(name string)string{return "gavel-sysctl-v1:"+name}

// cgroup/sysctl hook sees kernel-resolved names, not user path strings.
// Match the full name. A helper failure or truncated name denies rather
// than allowing an unclassifiable access. No global sysctl values change.
func hostSysctlInstructions(name string)asm.Instructions{
 ins:=asm.Instructions{
  asm.Mov.Reg(asm.R2,asm.RFP),
  asm.Add.Imm(asm.R2,-128),
  asm.Mov.Imm(asm.R3,128),
  asm.Mov.Imm(asm.R4,0),
 }
 // Initialize the entire helper output buffer for verifier-safe reads.
 for offset:=-128;offset<0;offset+=8{ins=append(ins,asm.StoreMem(asm.RFP,int16(offset),asm.R4,asm.DWord))}
 ins=append(ins,
  asm.FnSysctlGetName.Call(),
  asm.JSLT.Imm(asm.R0,0,"deny"),
  asm.JNE.Imm(asm.R0,int32(len(name)),"allow"),
 )
 for i,b:=range []byte(name){
  ins=append(ins,asm.LoadMem(asm.R2,asm.RFP,int16(-128+i),asm.Byte),asm.JNE.Imm(asm.R2,int32(b),"allow"))
 }
 return append(ins,
  asm.Mov.Imm(asm.R0,0).WithSymbol("deny"),asm.Return(),
  asm.Mov.Imm(asm.R0,1).WithSymbol("allow"),asm.Return(),
 )
}

func hostSysctlPin(cg,name string)(string,uint64,error){
 if err:=validateHostSysctl(name);err!=nil{return "",0,err}
 id,err:=hostDeviceScope(cg);if err!=nil{return "",0,err}
 if err:=validateTrustedDirectoryChain("/sys/fs/bpf");err!=nil{return "",0,err}
 var fs unix.Statfs_t
 if err:=unix.Statfs("/sys/fs/bpf",&fs);err!=nil||uint64(fs.Type)!=uint64(unix.BPF_FS_MAGIC){return "",0,fmt.Errorf("bpffs required")}
 if err:=os.Mkdir(hostSysctlPinRoot,0700);err!=nil&&!os.IsExist(err){return "",0,err}
 if err:=validateTrustedDirectoryChain(hostSysctlPinRoot);err!=nil{return "",0,err}
 info,err:=os.Lstat(hostSysctlPinRoot);if err!=nil||info.Mode().Perm()!=0700{return "",0,fmt.Errorf("invalid sysctl pin root")}
 sum:=sha256.Sum256([]byte(name))
 return filepath.Join(hostSysctlPinRoot,fmt.Sprintf("%d_%x",id,sum)),id,nil
}

func verifyHostSysctlLink(l link.Link,id uint64)error{
 info,err:=l.Info();if err!=nil{return err}
 cg:=info.Cgroup()
 if cg==nil||cg.CgroupId!=id||ebpf.AttachType(cg.AttachType)!=ebpf.AttachCGroupSysctl{return fmt.Errorf("wrong sysctl link scope")}
 return nil
}

// Root-only explicit installation into an empty non-root cgroup. The pinned
// link survives installer exit. Trusted operator serializes admission.
func installHostSysctlRule(cg,name string)error{
 pin,id,err:=hostSysctlPin(cg,name);if err!=nil{return err}
 fd,err:=unix.Open(cg,unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC,0);if err!=nil{return err}
 defer unix.Close(fd)
 var st unix.Stat_t
 if err:=unix.Fstat(fd,&st);err!=nil||st.Ino!=id{return fmt.Errorf("sysctl scope changed")}
 empty,err:=responseState(fd,"populated","0");if err!=nil||!empty{return fmt.Errorf("sysctl baseline must precede admission")}
 if _,err:=os.Lstat(pin);!os.IsNotExist(err){return fmt.Errorf("refusing existing or inaccessible sysctl pin")}
 p,err:=ebpf.NewProgram(&ebpf.ProgramSpec{Name:"sysctl_deny",Type:ebpf.CGroupSysctl,AttachType:ebpf.AttachCGroupSysctl,License:"GPL",Instructions:hostSysctlInstructions(name)})
 if err!=nil{return err}
 defer p.Close()
 current,err:=hostDeviceScope(cg);if err!=nil||current!=id{return fmt.Errorf("sysctl scope changed before attachment")}
 l,err:=link.AttachCgroup(link.CgroupOptions{Path:cg,Attach:ebpf.AttachCGroupSysctl,Program:p});if err!=nil{return err}
 defer l.Close()
 if err:=verifyHostSysctlLink(l,id);err!=nil{return err}
 return l.Pin(pin)
}

// Revalidate link and program tag against the exact immutable instruction
// stream; no policy is inferred from a pin filename alone.
func verifyHostSysctlRule(cg,name string)error{
 pin,id,err:=hostSysctlPin(cg,name);if err!=nil{return err}
 l,err:=link.LoadPinnedLink(pin,nil);if err!=nil{return err}
 defer l.Close()
 if err:=verifyHostSysctlLink(l,id);err!=nil{return err}
 info,err:=l.Info();if err!=nil{return err}
 p,err:=ebpf.NewProgramFromID(info.Program);if err!=nil{return err}
 defer p.Close()
 pi,err:=p.Info();if err!=nil{return err}
 // Compare against a freshly kernel-loaded, unattached reference program.
 // Kernel tag generation may differ from userspace instruction serialization.
 // Failure to load or inspect the reference is a verification failure.
 expected,err:=ebpf.NewProgram(&ebpf.ProgramSpec{Name:"sysctl_deny",Type:ebpf.CGroupSysctl,AttachType:ebpf.AttachCGroupSysctl,License:"GPL",Instructions:hostSysctlInstructions(name)})
 if err!=nil{return fmt.Errorf("load sysctl reference: %w",err)}
 defer expected.Close()
 ei,err:=expected.Info();if err!=nil{return err}
 if pi.Tag==""||ei.Tag==""||pi.Tag!=ei.Tag||pi.Type!=ebpf.CGroupSysctl||ei.Type!=ebpf.CGroupSysctl{return fmt.Errorf("sysctl program identity mismatch: actual=%q expected=%q",pi.Tag,ei.Tag)}
 return nil
}

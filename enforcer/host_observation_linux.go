//go:build linux

package main

import (
 "fmt"
 "io"
 "path/filepath"
 "golang.org/x/sys/unix"
 "os"
 "strconv"
 "strings"
)

// Parse the kernel identity and current parent PID together. Parent PID alone
// is not lineage: the parent must be resolved to a stable process instance.
func parseHostStat(raw string,pid uint32)(uint64,uint32,error){
 prefix:=strconv.FormatUint(uint64(pid),10)+" ("
 end:=strings.LastIndex(raw,") ")
 if pid==0||!strings.HasPrefix(raw,prefix)||end<len(prefix){return 0,0,fmt.Errorf("invalid process stat identity")}
 fields:=strings.Fields(raw[end+2:])
 if len(fields)<20{return 0,0,fmt.Errorf("truncated process stat")}
 ticks,err:=strconv.ParseUint(fields[19],10,64)
 if err!=nil||ticks==0{return 0,0,fmt.Errorf("invalid process start time")}
 ppid,err:=strconv.ParseUint(fields[1],10,32)
 if err!=nil||uint32(ppid)==pid{return 0,0,fmt.Errorf("invalid process parent")}
 return ticks,uint32(ppid),nil
}

func parseHostStartTicks(raw string,pid uint32)(uint64,error){
 ticks,_,err:=parseHostStat(raw,pid)
 return ticks,err
}

type hostProcessObservation struct{
 Identity HostProcessIdentity
 ParentPID uint32
 Cgroup string
 EffectiveUID uint32
}

func readHostProcAt(fd int,name string)(string,error){
 n,err:=unix.Openat(fd,name,unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC,0);if err!=nil{return "",err}
 f:=os.NewFile(uintptr(n),name);defer f.Close()
 raw,err:=io.ReadAll(io.LimitReader(f,1<<20+1))
 if err!=nil{return "",err}
 if len(raw)>1<<20{return "",fmt.Errorf("proc record exceeds observation bound")}
 return string(raw),nil
}

// Bind all reads to an open proc directory, then recheck stat. This narrows
// PID reuse races and detects reparenting; it does not authorize access.
func observeHostProcessAt(procFD int,boot string,pid uint32)(hostProcessObservation,error){
 var out hostProcessObservation
 if pid==0||boot==""{return out,fmt.Errorf("invalid host observation request")}
 fd,err:=unix.Openat(procFD,strconv.FormatUint(uint64(pid),10),unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC,0);if err!=nil{return out,err}
 defer unix.Close(fd)
 raw,err:=readHostProcAt(fd,"stat");if err!=nil{return out,err}
 ticks,ppid,err:=parseHostStat(raw,pid);if err!=nil{return out,err}
 status,err:=readHostProcAt(fd,"status");if err!=nil{return out,err}
 uidFound:=false
 for _,line:=range strings.Split(status,"\n"){
  if !strings.HasPrefix(line,"Uid:"){continue}
  fields:=strings.Fields(line)
  if len(fields)!=5{return out,fmt.Errorf("invalid observed UID")}
  uid,e:=strconv.ParseUint(fields[2],10,32);if e!=nil{return out,e}
  out.EffectiveUID=uint32(uid);uidFound=true
 }
 if !uidFound{return out,fmt.Errorf("missing observed UID")}
 cg,err:=readHostProcAt(fd,"cgroup");if err!=nil{return out,err}
 for _,line:=range strings.Split(cg,"\n"){if strings.HasPrefix(line,"0::"){if out.Cgroup!=""{return out,fmt.Errorf("ambiguous cgroup")};out.Cgroup=strings.TrimPrefix(line,"0::")}}
 if !filepath.IsAbs(out.Cgroup)||filepath.Clean(out.Cgroup)!=out.Cgroup{return out,fmt.Errorf("missing canonical unified cgroup")}
 raw,err=readHostProcAt(fd,"stat");if err!=nil{return out,err}
 again,parent,err:=parseHostStat(raw,pid);if err!=nil{return out,err}
 if ticks!=again||ppid!=parent{return out,fmt.Errorf("process identity or parent changed during observation")}
 out.Identity=HostProcessIdentity{boot,pid,ticks};out.ParentPID=ppid
 return out,nil
}

func openHostProc()(int,string,error){
 fd,err:=unix.Open("/proc",unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC,0);if err!=nil{return -1,"",err}
 var fs unix.Statfs_t
 if err:=unix.Fstatfs(fd,&fs);err!=nil||fs.Type!=unix.PROC_SUPER_MAGIC{unix.Close(fd);return -1,"",fmt.Errorf("trusted procfs required")}
 boot,err:=readHostProcAt(fd,"sys/kernel/random/boot_id")
 if err!=nil||strings.TrimSpace(boot)==""{unix.Close(fd);return -1,"",fmt.Errorf("host boot identity unavailable: %v",err)}
 return fd,strings.TrimSpace(boot),nil
}

// Caller must run in the trusted host PID and mount namespaces. Inventory
// is best effort; access enforcement remains independent of observation.
func observeHostProcess(pid uint32)(HostProcessIdentity,error){
 fd,boot,err:=openHostProc();if err!=nil{return HostProcessIdentity{},err}
 defer unix.Close(fd)
 o,err:=observeHostProcessAt(fd,boot,pid);return o.Identity,err
}

// classifyObservedHostProcess is for inventory only. Never use this
// userspace observation as a race-free kernel access grant.
func (s hostIdentitySnapshot) classifyObservedHostProcess(pid uint32) HostSubjectClass {
 id,err:=observeHostProcess(pid)
 if err!=nil{return HostUnknown}
 return s.classify(id)
}

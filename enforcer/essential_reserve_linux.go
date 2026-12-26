//go:build linux

package main

import (
 "fmt"
 "os"
 "path/filepath"
 "strconv"
 "strings"
)

// The reserve is scoped to an operator-owned envelope with exactly two
// children: the guarded aggregate and the essential-service cgroup.
// Quota headroom is not a CPU scheduling guarantee, nor a whole-host SLA.
func(p *aggregateParentPolicy) hasReserve()bool{
 return p.EssentialPath!=""||p.ReserveCPU!=0||p.ReserveMemory!=0||p.ReservePids!=0
}

func(p *aggregateParentPolicy) validateReserve()error{
 if !p.hasReserve(){return nil}
 s:=p.EssentialPath
 if !filepath.IsAbs(s)||filepath.Clean(s)!=s||s==p.Path||filepath.Dir(s)!=filepath.Dir(p.Path)||strings.ContainsAny(s,"\x00\r\n"){
  return fmt.Errorf("essential reserve requires a distinct canonical sibling cgroup")
 }
 // Subtraction avoids integer overflow even for directly constructed policies.
 if p.CPUMillicores>100000||p.MemoryBytes>1<<40||p.PidsMax>32768||
  p.ReserveCPU<10||p.ReserveCPU>100000-p.CPUMillicores||
  p.ReserveMemory<32<<20||p.ReserveMemory>(1<<40)-p.MemoryBytes||
  p.ReserveMemory%uint64(os.Getpagesize())!=0||
  p.ReservePids<1||p.ReservePids>32768-p.PidsMax{
  return fmt.Errorf("invalid essential resource reserve")
 }
 return nil
}

func(p *aggregateParentPolicy) reserveLimits()([]guardedLimit,[]guardedLimit){
 envelope:=[]guardedLimit{
  {"cpu.max",fmt.Sprintf("%d %d",(p.CPUMillicores+p.ReserveCPU)*guardedCPUPeriod/1000,guardedCPUPeriod)},
  {"memory.max",strconv.FormatUint(p.MemoryBytes+p.ReserveMemory,10)},
  {"memory.min",strconv.FormatUint(p.ReserveMemory,10)},
  {"memory.swap.max","0"},
  {"memory.oom.group","0"},
  {"pids.max",strconv.FormatUint(p.PidsMax+p.ReservePids,10)},
 }
 essential:=[]guardedLimit{
  {"cpu.max",fmt.Sprintf("%d %d",p.ReserveCPU*guardedCPUPeriod/1000,guardedCPUPeriod)},
  {"memory.max",strconv.FormatUint(p.ReserveMemory,10)},
  {"memory.min",strconv.FormatUint(p.ReserveMemory,10)},
  {"memory.swap.max","0"},
  {"memory.oom.group","0"},
  {"pids.max",strconv.FormatUint(p.ReservePids,10)},
 }
 return envelope,essential
}

func(p *aggregateParentPolicy) verifyReserve()error{
 if !p.hasReserve(){return nil}
 if err:=p.validateReserve();err!=nil{return err}
 envelope:=filepath.Dir(p.Path)
 if err:=validateGuardedCgroup(envelope);err!=nil{return err}
 if err:=validateGuardedCgroup(p.EssentialPath);err!=nil{return err}
 read:=func(cg,name string)(string,error){
  path,e:=guardedLimitFile(cg,name);if e!=nil{return "",e}
  raw,e:=os.ReadFile(path);if e!=nil{return "",e}
  return strings.Join(strings.Fields(string(raw))," "),nil
 }
 check:=func(cg string,limits []guardedLimit)error{
  if _,e:=os.Lstat(filepath.Join(cg,"cpu.max.burst"));e==nil{limits=append(limits,guardedLimit{"cpu.max.burst","0"})}else if !os.IsNotExist(e){return e}
  for _,l:=range limits{
   v,e:=read(cg,l.name)
   if e!=nil||v!=l.value{return fmt.Errorf("essential reserve readback %s/%s: expected %q got %q (%v)",cg,l.name,l.value,v,e)}
  }
  v,e:=read(cg,"cgroup.type");if e!=nil||v!="domain"{return fmt.Errorf("essential reserve requires domain cgroups")}
  return nil
 }
 outer,service:=p.reserveLimits()
 if err:=check(envelope,outer);err!=nil{return err}
 if err:=check(p.EssentialPath,service);err!=nil{return err}
 if v,e:=read(p.Path,"memory.min");e!=nil||v!="0"{return fmt.Errorf("aggregate must not claim essential memory.min")}
 if v,e:=read(envelope,"cgroup.procs");e!=nil||v!=""{return fmt.Errorf("essential reserve envelope must have no direct processes")}
 entries,e:=os.ReadDir(envelope);if e!=nil{return e}
 children:=0
 for _,entry:=range entries{
  if !entry.IsDir(){continue}
  children++
  if entry.Name()!=filepath.Base(p.Path)&&entry.Name()!=filepath.Base(p.EssentialPath){return fmt.Errorf("unexpected sibling consumes reserved envelope capacity")}
 }
 if children!=2{return fmt.Errorf("essential reserve requires exactly two child cgroups")}
 // Ancestor quotas, cpuset placement, physical capacity and unrelated host
 // consumers are operator prerequisites outside this scoped envelope.
 return nil
}

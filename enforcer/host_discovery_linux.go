//go:build linux

package main

import (
 "fmt"
 "io"
 "os"
 "sort"
 "strconv"

)

type hostDiscoveredWorkload struct{
 Observation hostProcessObservation
 Parent HostProcessIdentity
 Class HostSubjectClass
}

type hostDiscoverySnapshot struct{
 BootID string
 Workloads []hostDiscoveredWorkload
 Unresolved uint64
 Truncated bool
}

// Snapshot enumeration is bounded and exposes incompleteness. Unknown does
// not imply malicious. Classification never inherits from a parent or UID.
func discoverHostWorkloads(enrollment hostIdentitySnapshot,limit int)(hostDiscoverySnapshot,error){
 var result hostDiscoverySnapshot
 if limit<1||limit>1<<20{return result,fmt.Errorf("invalid discovery bound")}
 fd,boot,err:=openHostProc();if err!=nil{return result,err}
 proc:=os.NewFile(uintptr(fd),"host-proc");defer proc.Close()
 result.BootID=boot
 observations:=make(map[uint32]hostProcessObservation)
 seen:=0
 for{
  names,e:=proc.Readdirnames(256)
  for _,name:=range names{
   n,err:=strconv.ParseUint(name,10,32)
   if err!=nil||n==0||strconv.FormatUint(n,10)!=name{continue}
   if seen==limit{result.Truncated=true;break}
   seen++
   o,err:=observeHostProcessAt(fd,boot,uint32(n))
   if err!=nil{result.Unresolved++;continue}
   observations[uint32(n)]=o
  }
  if result.Truncated{break}
  if e!=nil{
   if e!=io.EOF{return result,e}
   break
  }
 }
 for _,o:=range observations{
  w:=hostDiscoveredWorkload{Observation:o,Class:enrollment.classify(o.Identity)}
  if p,ok:=observations[o.ParentPID];ok&&p.Identity.StartTicks<=o.Identity.StartTicks{
   // Re-read both instances before linking current parentage. A proc
   // snapshot cannot establish historic ancestry across reparenting.
   child,e:=observeHostProcessAt(fd,boot,o.Identity.HostPID)
   parent,pe:=observeHostProcessAt(fd,boot,p.Identity.HostPID)
   if e==nil&&pe==nil&&child.Identity==o.Identity&&child.ParentPID==p.Identity.HostPID&&parent.Identity==p.Identity{w.Parent=p.Identity}
  }
  result.Workloads=append(result.Workloads,w)
 }
 sort.Slice(result.Workloads,func(i,j int)bool{return result.Workloads[i].Observation.Identity.HostPID<result.Workloads[j].Observation.Identity.HostPID})
 // The caller may not turn incomplete discovery into an access grant.
 return result,nil
}

func hostDiscoveryPID(snapshot hostDiscoverySnapshot,pid uint32)(hostDiscoveredWorkload,bool){
 i:=sort.Search(len(snapshot.Workloads),func(i int)bool{return snapshot.Workloads[i].Observation.Identity.HostPID>=pid})
 if i<len(snapshot.Workloads)&&snapshot.Workloads[i].Observation.Identity.HostPID==pid{return snapshot.Workloads[i],true}
 return hostDiscoveredWorkload{},false
}


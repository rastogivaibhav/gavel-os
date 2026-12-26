//go:build linux

package main

import (
 "context"
 "encoding/json"
 "flag"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "sort"
 "strings"
 "time"

 "golang.org/x/sys/unix"
)

// Observation is independent of enforcement. These events are evidence of
// observed state or policy drift, never a claim of malicious intent or an
// automatic authorization to signal, migrate or terminate a workload.
type hostMonitorEvent struct {
 Sequence uint64 `json:"sequence"`
 Kind string `json:"kind"`
 Identity *HostProcessIdentity `json:"identity,omitempty"`
 Parent *HostProcessIdentity `json:"parent,omitempty"`
 Class HostSubjectClass `json:"class"`
 Cgroup string `json:"cgroup,omitempty"`
 EffectiveUID uint32 `json:"effective_uid"`
 Resource string `json:"resource,omitempty"`
 Reason string `json:"reason,omitempty"`
 Unresolved uint64 `json:"unresolved,omitempty"`
 Truncated bool `json:"truncated,omitempty"`
}

type hostMonitorState struct {
 boot string
 known map[HostProcessIdentity]hostDiscoveredWorkload
 degraded bool
 sequence uint64
 resourceState map[string]string
}

func(s *hostMonitorState) event(e hostMonitorEvent)hostMonitorEvent{
 s.sequence++;e.Sequence=s.sequence;return e
}

func(s *hostMonitorState) reconcile(snapshot hostDiscoverySnapshot,scanErr error)[]hostMonitorEvent{
 var out []hostMonitorEvent
 emit:=func(e hostMonitorEvent){out=append(out,s.event(e))}
 incomplete:=scanErr!=nil||snapshot.Truncated||snapshot.Unresolved>0
 // A failed scan cannot imply process exit or a new boot.
 if scanErr==nil&&snapshot.BootID==""{incomplete=true;scanErr=fmt.Errorf("missing boot identity")}
 if scanErr!=nil{
  if !s.degraded{emit(hostMonitorEvent{Kind:"observation_degraded",Reason:"scan_failed"})}
  s.degraded=true;return out
 }
 if s.boot!=""&&s.boot!=snapshot.BootID{
  emit(hostMonitorEvent{Kind:"observation_reset",Reason:"boot_changed"})
  s.known=nil
 }
 s.boot=snapshot.BootID
 if incomplete&&!s.degraded{emit(hostMonitorEvent{Kind:"observation_degraded",Reason:"incomplete_snapshot",Unresolved:snapshot.Unresolved,Truncated:snapshot.Truncated})}
 if !incomplete&&s.degraded{emit(hostMonitorEvent{Kind:"observation_restored"})}
 s.degraded=incomplete
 if s.known==nil{s.known=make(map[HostProcessIdentity]hostDiscoveredWorkload)}
 current:=make(map[HostProcessIdentity]hostDiscoveredWorkload)
 for _,w:=range snapshot.Workloads{
  id:=w.Observation.Identity
  if id.valid()&&id.BootID==snapshot.BootID{current[id]=w}
 }
 ordered:=func(m map[HostProcessIdentity]hostDiscoveredWorkload)[]HostProcessIdentity{
  ids:=make([]HostProcessIdentity,0,len(m))
  for id:=range m{ids=append(ids,id)}
  sort.Slice(ids,func(i,j int)bool{if ids[i].HostPID!=ids[j].HostPID{return ids[i].HostPID<ids[j].HostPID};return ids[i].StartTicks<ids[j].StartTicks})
  return ids
 }
 // A complete scan can report disappearance, not proof of process death.
 // Incomplete scans retain prior entries instead of inventing exits.
 for _,id:=range ordered(s.known){
  if _,ok:=current[id];!ok&&!incomplete{
   identity:=id
   emit(hostMonitorEvent{Kind:"workload_not_observed",Identity:&identity,Reason:"absent_from_complete_scan"})
   delete(s.known,id)
  }
 }
 for _,id:=range ordered(current){
  w:=current[id];prior,exists:=s.known[id]
  kind:=""
  if !exists{kind="workload_observed"}else if prior!=w{kind="workload_changed"}
  if kind!=""{
   identity:=id
   e:=hostMonitorEvent{Kind:kind,Identity:&identity,Class:w.Class,Cgroup:w.Observation.Cgroup,EffectiveUID:w.Observation.EffectiveUID}
   if w.Parent.valid(){parent:=w.Parent;e.Parent=&parent}
   emit(e)
  }
  s.known[id]=w
 }
 // A long run of incomplete scans must not grow memory indefinitely.
 // Evict stale inventory with an explicit loss-of-coverage marker.
 if len(s.known)>1<<20{
  s.known=current
  emit(hostMonitorEvent{Kind:"observation_reset",Reason:"inventory_bound_exceeded"})
 }
 return out
}

type hostProtectedWatch struct{
 path string
 fd int
 device uint64
 inode uint64
}

func openHostProtectedWatch(path string)(hostProtectedWatch,error){
 w:=hostProtectedWatch{path:path,fd:-1}
 if !filepath.IsAbs(path)||filepath.Clean(path)!=path||path=="/"{return w,fmt.Errorf("protected watch requires canonical absolute file path")}
 if err:=validateTrustedDirectoryChain(filepath.Dir(path));err!=nil{return w,err}
 fd,err:=unix.Open(path,unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC,0);if err!=nil{return w,err}
 w.fd=fd
 if err:=verifyProtectedHostFile(fd);err!=nil{unix.Close(fd);w.fd=-1;return w,err}
 var st unix.Stat_t
 if err:=unix.Fstat(fd,&st);err!=nil{unix.Close(fd);w.fd=-1;return w,err}
 w.device=uint64(st.Dev);w.inode=st.Ino
 return w,nil
}

func(w hostProtectedWatch) check()string{
 if err:=validateTrustedDirectoryChain(filepath.Dir(w.path));err!=nil{return "protected_parent_untrusted"}
 // Compare the pinned inode and the current path. No remediation or
 // content reads: this detector only identifies violation of the contract.
 fd,err:=unix.Open(w.path,unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC,0);if err!=nil{return "protected_path_unavailable"}
 defer unix.Close(fd)
 var st unix.Stat_t
 if err:=unix.Fstat(fd,&st);err!=nil{return "protected_path_unavailable"}
 if uint64(st.Dev)!=w.device||st.Ino!=w.inode{return "protected_identity_changed"}
 if err:=verifyProtectedHostFile(w.fd);err!=nil{return "protected_metadata_drift"}
 if err:=verifyProtectedHostFile(fd);err!=nil{return "protected_metadata_drift"}
 return ""
}

func(s *hostMonitorState) resources(watches []hostProtectedWatch)[]hostMonitorEvent{
 if s.resourceState==nil{s.resourceState=make(map[string]string)}
 var out []hostMonitorEvent
 for _,w:=range watches{
  reason:=w.check()
  prior:=s.resourceState[w.path]
  if reason==prior{continue}
  kind:="policy_violation"
  if reason==""{kind="policy_restored"}
  out=append(out,s.event(hostMonitorEvent{Kind:kind,Resource:w.path,Reason:reason}))
  s.resourceState[w.path]=reason
 }
 return out
}

type hostMonitorScan func()(hostDiscoverySnapshot,error)

// Serial synchronous delivery provides explicit backpressure. A sink error
// ends monitoring with a nonzero result; it cannot silently lose events.
func runHostObservation(ctx context.Context,interval time.Duration,scan hostMonitorScan,watches []hostProtectedWatch,sink func(hostMonitorEvent)error)error{
 if interval<100*time.Millisecond||interval>time.Minute||scan==nil||sink==nil{return fmt.Errorf("invalid monitor configuration")}
 state:=hostMonitorState{}
 ticker:=time.NewTicker(interval);defer ticker.Stop()
 for{
  if ctx.Err()!=nil{return nil}
  snapshot,err:=scan()
  events:=state.reconcile(snapshot,err)
  events=append(events,state.resources(watches)...)
  for _,event:=range events{if err:=sink(event);err!=nil{return fmt.Errorf("host observation sink: %w",err)}}
  select{case <-ctx.Done():return nil;case <-ticker.C:}
 }
}

// Explicit standalone inventory command, not a protected enforcement mode.
func hostObserveCommand(ctx context.Context,args []string,output io.Writer)error{
 if os.Geteuid()!=0{return fmt.Errorf("host observation requires trusted host operator")}
 fs:=flag.NewFlagSet("host-observe",flag.ContinueOnError)
 fs.SetOutput(io.Discard)
 interval:=fs.Duration("interval",time.Second,"poll interval")
 limit:=fs.Int("limit",32768,"maximum processes scanned per pass")
 if err:=fs.Parse(args);err!=nil{return err}
 if *limit<1||*limit>1<<20||len(fs.Args())>128{return fmt.Errorf("invalid discovery or protected resource bound")}
 var watches []hostProtectedWatch
 defer func(){for _,w:=range watches{unix.Close(w.fd)}}()
 seen:=map[string]bool{}
 paths:=append([]string(nil),fs.Args()...);sort.Strings(paths)
 for _,path:=range paths{
  if strings.TrimSpace(path)!=path||seen[path]{return fmt.Errorf("invalid or duplicate protected watch")}
  seen[path]=true
  w,err:=openHostProtectedWatch(path);if err!=nil{return fmt.Errorf("protected watch %q: %w",path,err)}
  watches=append(watches,w)
 }
 encoder:=json.NewEncoder(output)
 return runHostObservation(ctx,*interval,func()(hostDiscoverySnapshot,error){
  // No trusted enrollment source configured in this standalone command.
  return discoverHostWorkloads(hostIdentitySnapshot{},*limit)
 },watches,func(e hostMonitorEvent)error{return encoder.Encode(e)})
}

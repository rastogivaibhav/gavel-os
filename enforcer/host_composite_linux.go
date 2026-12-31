//go:build linux

package main

import(
 "fmt"
 "os"
)

// Required means ALL components at the same exact dedicated parent.
// Operator-controlled placement only: the host must route covered
// workloads through guarded or systemd admission and serialize policy
// lifetime. Unset retains separate opt-in contracts. Any other value,
// including empty, is an error, never an opt-out.
const hostCompositeScopeEnv="GAVEL_AGENT_HOST_PROTECTION"
const hostCompositeRequired="required"

type hostCompositeContract struct{
 baseline hostBaselinePolicy
 scope hostBPFSubtreeIdentity
}

var hostCompositeComponents=[4]string{hostBPFSubtreeScopeEnv,hostPerfScopeEnv,hostUserNSScopeEnv,hostSetnsScopeEnv}

// Resolve exactly once at admission and compare against the same
// captured contract before execution. No optional component fallback.
func captureHostComposite(parent string,expected *hostBaselinePolicy)(*hostCompositeContract,error){
 raw,set:=os.LookupEnv(hostCompositeScopeEnv)
 if !set{return nil,nil}
 if raw!=hostCompositeRequired{return nil,fmt.Errorf("invalid mandatory host protection mode")}
 if _,set:=os.LookupEnv(hostBPFMapScopeEnv);set{return nil,fmt.Errorf("conflicting exact-leaf contract in mandatory host protection")}
 baseline,err:=guardedHostBaselineFromEnv()
 if err!=nil{return nil,err}
 if baseline==nil{return nil,fmt.Errorf("mandatory host protection requires device/sysctl baseline")}
 if parent!=baseline.Parent{return nil,fmt.Errorf("mandatory host protection parent mismatch")}
 if expected!=nil&&*expected!=*baseline{return nil,fmt.Errorf("mandatory host protection baseline differs from service request")}
 for _,name:=range hostCompositeComponents{
  value,present:=os.LookupEnv(name)
  if !present||value!=parent{return nil,fmt.Errorf("mandatory host protection requires %s at exact parent",name)}
 }
 scope,err:=hostBPFSubtreeScope(parent);if err!=nil{return nil,err}
 return &hostCompositeContract{*baseline,scope},nil
}

func guardedHostComposite()(*hostCompositeContract,error){
 if _,set:=os.LookupEnv(hostCompositeScopeEnv);!set{return nil,nil}
 parent,ok:=resolveLinuxCgroupPath();if !ok{return nil,fmt.Errorf("mandatory host protection parent unavailable")}
 return captureHostComposite(parent,nil)
}

// Existing individual policy admission states verify the live immutable
// BPF/perf/userns/setns evidence and actual parent/child descriptors.
// Require their presence here, not only the environment strings.
func(s *hostCompositeContract) verify(parent string,child *os.File,subtree,perf,userns *hostBPFSubtreeAdmissionState,setns *hostSetnsAdmissionState)error{
 current,err:=captureHostComposite(parent,&s.baseline)
 if err!=nil{return err}
 if current==nil||*current!=*s{return fmt.Errorf("mandatory host protection contract removed or changed")}
 if subtree==nil||perf==nil||userns==nil||setns==nil{return fmt.Errorf("mandatory host protection component state missing")}
 if err:=s.baseline.verify(parent);err!=nil{return err}
 if err:=subtree.verifyPlacement(parent,child);err!=nil{return fmt.Errorf("mandatory BPF subtree: %w",err)}
 if err:=perf.verifyPlacementWith(parent,child,verifyHostPerfPolicy);err!=nil{return fmt.Errorf("mandatory perf: %w",err)}
 if err:=userns.verifyPlacementWith(parent,child,verifyHostUserNSPolicy);err!=nil{return fmt.Errorf("mandatory user namespace: %w",err)}
 if err:=setns.verifyPlacement(parent,child);err!=nil{return fmt.Errorf("mandatory setns: %w",err)}
 return nil
}

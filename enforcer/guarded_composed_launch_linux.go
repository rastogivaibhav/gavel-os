//go:build linux

package main

import (
 "context"
 "fmt"
 "os"
 "runtime"
 "slices"
)

// A strict profile with any remote authority/credential intent cannot
// silently downgrade to local-only or to legacy remote retrieval.
// Non-strict and explicit strict-local launches keep their existing paths.
func selectGuardedComposedClient(profile,authority,origin,key,host string)(*composedPolicyClient,error){
 if profile!=guardedStrictHostProfile{return nil,nil}
 if authority==""&&key==""{return nil,nil}
 return newComposedPolicyClient(authority,origin,key,host)
}

func guardedComposedClientForLaunch()(*composedPolicyClient,error){
 profile,authority,key:=os.Getenv(guardedHostProfileEnv),os.Getenv("GAVEL_POLICY_AUTHORITY"),os.Getenv("GAVEL_MACHINE_KEY")
 if profile!=guardedStrictHostProfile||(authority==""&&key==""){return nil,nil}
 host,err:=os.Hostname()
 if err!=nil||host==""{return nil,fmt.Errorf("composed host identity unavailable")}
 return selectGuardedComposedClient(profile,authority,os.Getenv("GAVEL_ENGINE_URL"),key,host+"-"+runtime.GOARCH)
}

// Resolve strict local allowlist independently of the remote response;
// the legacy profile parser intentionally rejects machine credentials.
func loadGuardedComposedLocal()(LinuxEnforcerConfig,error){
 if os.Getenv(guardedNetProfileEnv)!="tcp-services"{return LinuxEnforcerConfig{},fmt.Errorf("composed mode requires TCP services profile")}
 cfg,err:=loadLinuxEnforcerConfigFromEnv()
 if err!=nil{return LinuxEnforcerConfig{},err}
 if len(cfg.MonitoredPIDs)!=0||len(cfg.BlockedIPv4)!=0||len(cfg.BlockedIPv6)!=0||cfg.Proxy!=(LinuxProxyConfig{}){
  return LinuxEnforcerConfig{},fmt.Errorf("conflicting legacy local policy in composed mode")
 }
 raw,set:=os.LookupEnv(guardedTCPAllowEnv)
 if !set{return LinuxEnforcerConfig{},fmt.Errorf("composed mode requires explicit local TCP allowlist")}
 keys,err:=parseGuardedTCPAllow(raw);if err!=nil{return LinuxEnforcerConfig{},err}
 return LinuxEnforcerConfig{ProtectAll:true,TCPOnly:true,AllowedTCP:keys},nil
}

// The same captured request, local inputs, sealed filter and client are
// reused for initial resolution, pre-spawn and every watchdog refresh.
type guardedComposedResolver struct{
 client *composedPolicyClient
 request RuntimePolicyRequest
 local LinuxEnforcerConfig
 uid,gid uint32
 fs []string
 filter *os.File
 budget guardedResourceBudget
 aggregate *aggregateParentPolicy
 baseline hostBaselinePolicy
}

func newGuardedComposedResolver(client *composedPolicyClient,p LinuxPreflightResult,local LinuxEnforcerConfig,uid,gid uint32,fs []string,filter *os.File,budget *guardedResourceBudget,aggregate *aggregateParentPolicy,baseline *hostBaselinePolicy)(*guardedComposedResolver,error){
 if client==nil||baseline==nil||budget==nil||filter==nil||len(fs)==0||p.RuntimeOS!="linux"||!archSupportsEnforcement(p.RuntimeArch)||p.RuntimeMode!="enforce"||!p.EnforcementCapable||!p.CgroupV2||!p.MemlockReady||!(p.HasCapBPF||p.HasCapSysAdmin)||!linuxEBPFProgramReady(p.EBPFProgramStatus)||p.CgroupPath!=baseline.Parent{
  return nil,fmt.Errorf("composed resolver requires capable strict local host contract")
 }
 canonical,err:=composeGuardedTCPDenials(local,LinuxEnforcerConfig{});if err!=nil{return nil,err}
 canonicalAggregate,err:=canonicalGuardedAggregate(aggregate);if err!=nil{return nil,err}
 if canonicalAggregate!=nil{canonicalAggregate.IOLimits=slices.Clone(canonicalAggregate.IOLimits)}
 return &guardedComposedResolver{
  client:client,request:RuntimePolicyRequest{HostID:client.hostID,RuntimeOS:p.RuntimeOS,RuntimeArch:p.RuntimeArch,RuntimeMode:p.RuntimeMode,EnforcementCapable:p.EnforcementCapable,AgentID:"linux-runtime",Component:"linux-runtime"},
  local:canonical,uid:uid,gid:gid,fs:slices.Clone(fs),filter:filter,budget:*budget,aggregate:canonicalAggregate,baseline:*baseline,
 },nil
}

func(r *guardedComposedResolver) resolve(ctx context.Context)(LinuxEnforcerConfig,string,error){
 response,err:=r.client.fetch(ctx,r.request)
 if err!=nil{return LinuxEnforcerConfig{},"",err}
 cfg,digest,err:=buildGuardedComposedPolicy(r.local,r.uid,r.gid,r.fs,r.filter,&r.budget,r.aggregate,&r.baseline,r.request.HostID,response)
 if err!=nil{
  // The remote body is untrusted and may echo credentials in invalid
  // policy fields. Do not expose its contents through launcher errors.
  return LinuxEnforcerConfig{},"",fmt.Errorf("composed policy contract invalid")
 }
 return cfg,digest,nil
}

func(r *guardedComposedResolver) check(ctx context.Context,expected string)error{
 _,actual,err:=r.resolve(ctx)
 if err!=nil{return err}
 if err:=verifyGuardedApprovedDigest(expected,actual);err!=nil{return fmt.Errorf("effective composed policy changed; new guarded launch required")}
 return nil
}

//go:build linux

package main

import(
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "slices"
 "testing"
)

func TestGuardedComposedPolicyBinding(t *testing.T){
 keys,err:=parseGuardedTCPAllow(`["192.0.2.1:443","192.0.2.2:443","[2001:db8::1]:443"]`);if err!=nil{t.Fatal(err)}
 local:=LinuxEnforcerConfig{ProtectAll:true,TCPOnly:true,AllowedTCP:keys}
 fs:=[]string{"--landlock-access","fs:"+landlockHandledFS,"--landlock-rule","path-beneath:execute,read-file:/usr/bin/true"}
 f,err:=guardedSeccompFile(true);if err!=nil{t.Fatal(err)};defer f.Close()
 budget:=guardedResourceBudget{CPUMillicores:500,MemoryBytes:128<<20,PidsMax:64,StorageRoot:"/mnt/gavel-storage",StorageBytes:16<<20,StorageInodes:1024}
 baseline:=hostBaselinePolicy{Parent:"/sys/fs/cgroup/gavel-test",Device:hostDeviceRule{2,1,5},Sysctl:"kernel/hostname"}
 remote:=RuntimePolicyResponse{HostID:"host-a",AuthStatus:"authenticated",ControlPlaneStatus:"online",ReasonCode:"POLICY_SYNC_READY",PolicyVersion:"version-1",BlockedIPv4:[]string{"192.0.2.1","192.0.2.99"},BlockedIPv6:[]string{"2001:db8::1"}}
 build:=func(c LinuxEnforcerConfig,b *guardedResourceBudget,p *hostBaselinePolicy,host string,r RuntimePolicyResponse)(LinuxEnforcerConfig,string,error){
  return buildGuardedComposedPolicy(c,42,43,fs,f,b,nil,p,host,r)
 }
 // The builder must not depend on an ambient launch profile.
 t.Setenv(guardedHostProfileEnv,"")
 effective,digest,err:=build(local,&budget,&baseline,"host-a",remote)
 if err!=nil||len(effective.AllowedTCP)!=1||effective.AllowedTCP[0]!=keys[1]{t.Fatalf("effective config: %+v %v",effective,err)}
 t.Setenv(guardedHostProfileEnv,guardedStrictHostProfile)
 v6:=func(c LinuxEnforcerConfig)string{
  t.Helper()
  d,err:=guardedPolicyDigestWithHostBaseline(c,42,43,"local_env",fs,f,&budget,nil,&baseline);if err!=nil{t.Fatal(err)}
  return d
 }
 localV6,effectiveV6:=v6(local),v6(effective)
 raw,err:=json.Marshal(guardedComposedSnapshot{
  Schema:guardedComposedPolicySchema,Authority:"strict-local+remote-denials",HostID:"host-a",PolicyVersion:"version-1",
  LocalDigest:localV6,EffectiveDigest:effectiveV6,RemoteIPv4:[]string{"c0000201","c0000263"},RemoteIPv6:[]string{"20010db8000000000000000000000001"},
 });if err!=nil{t.Fatal(err)}
 sum:=sha256.Sum256(raw)
 if digest!="sha256:"+hex.EncodeToString(sum[:])||digest==localV6||digest==effectiveV6{t.Fatal("composed digest not exact v6 wrapper")}
 repeated:=remote;repeated.BlockedIPv4=[]string{"192.0.2.99","::ffff:192.0.2.1","192.0.2.99"};repeated.BlockedIPv6=[]string{"2001:0db8:0:0:0:0:0:1","2001:db8::1"}
 permuted:=local;permuted.AllowedTCP=append(slices.Clone(keys),keys[0]);slices.Reverse(permuted.AllowedTCP)
 out,got,err:=build(permuted,&budget,&baseline,"host-a",repeated)
 if err!=nil||got!=digest||!slices.Equal(out.AllowedTCP,effective.AllowedTCP){t.Fatal("equivalent policy changed digest")}
 for _,tc:=range []struct{name string; change func(*LinuxEnforcerConfig,*guardedResourceBudget,*hostBaselinePolicy,*string,*RuntimePolicyResponse)}{
  {"host",func(c *LinuxEnforcerConfig,b *guardedResourceBudget,p *hostBaselinePolicy,h *string,r *RuntimePolicyResponse){*h="host-b";r.HostID=*h}},
  {"version",func(c *LinuxEnforcerConfig,b *guardedResourceBudget,p *hostBaselinePolicy,h *string,r *RuntimePolicyResponse){r.PolicyVersion="version-2"}},
  {"exact-version",func(c *LinuxEnforcerConfig,b *guardedResourceBudget,p *hostBaselinePolicy,h *string,r *RuntimePolicyResponse){r.PolicyVersion+=" "}},
  {"irrelevant-denial",func(c *LinuxEnforcerConfig,b *guardedResourceBudget,p *hostBaselinePolicy,h *string,r *RuntimePolicyResponse){r.BlockedIPv4=[]string{"192.0.2.1","192.0.2.98"}}},
  {"effective-change",func(c *LinuxEnforcerConfig,b *guardedResourceBudget,p *hostBaselinePolicy,h *string,r *RuntimePolicyResponse){r.BlockedIPv4=[]string{"192.0.2.2"}}},
  {"original-local-even-if-removed",func(c *LinuxEnforcerConfig,b *guardedResourceBudget,p *hostBaselinePolicy,h *string,r *RuntimePolicyResponse){c.AllowedTCP=slices.Clone(keys[1:])}},
  {"resource-contract",func(c *LinuxEnforcerConfig,b *guardedResourceBudget,p *hostBaselinePolicy,h *string,r *RuntimePolicyResponse){b.PidsMax++}},
  {"host-baseline",func(c *LinuxEnforcerConfig,b *guardedResourceBudget,p *hostBaselinePolicy,h *string,r *RuntimePolicyResponse){p.Sysctl="kernel/domainname"}},
 }{t.Run(tc.name,func(t *testing.T){
  c,b,p,h,r:=local,budget,baseline,"host-a",remote
  tc.change(&c,&b,&p,&h,&r)
  _,d,err:=build(c,&b,&p,h,r);if err!=nil||d==digest{t.Fatalf("changed binding: %v",err)}
 })}
 for _,tc:=range []struct{name string; change func(*RuntimePolicyResponse)}{
  {"wrong-host",func(r *RuntimePolicyResponse){r.HostID="host-b"}},
  {"missing-host",func(r *RuntimePolicyResponse){r.HostID=""}},
  {"auth",func(r *RuntimePolicyResponse){r.AuthStatus="anonymous"}},
  {"offline",func(r *RuntimePolicyResponse){r.ControlPlaneStatus="offline"}},
  {"not-ready",func(r *RuntimePolicyResponse){r.ReasonCode=""}},
  {"blank-version",func(r *RuntimePolicyResponse){r.PolicyVersion=" "}},
  {"malformed-address",func(r *RuntimePolicyResponse){r.BlockedIPv4=[]string{"invalid"}}},
  {"mapped-v6",func(r *RuntimePolicyResponse){r.BlockedIPv6=[]string{"::ffff:192.0.2.1"}}},
  {"pid",func(r *RuntimePolicyResponse){r.MonitoredPIDs=[]uint32{1}}},
  {"proxy",func(r *RuntimePolicyResponse){r.ProxyIPv4="192.0.2.1";r.ProxyPort=443}},
  {"targets",func(r *RuntimePolicyResponse){r.BlockedTargets=[]string{"example.invalid"}}},
  {"processes",func(r *RuntimePolicyResponse){r.MonitoredProcesses=[]string{"example"}}},
 }{t.Run(tc.name,func(t *testing.T){
  r:=remote;tc.change(&r)
  out,d,err:=build(local,&budget,&baseline,"host-a",r)
  if err==nil||d!=""||out.ProtectAll||out.TCPOnly{t.Fatal("invalid response accepted")}
 })}
 if _,_,err:=build(local,&budget,nil,"host-a",remote);err==nil{t.Fatal("missing baseline accepted")}
 if _,_,err:=build(local,nil,&baseline,"host-a",remote);err==nil{t.Fatal("missing budget accepted")}
 if _,_,err:=build(local,&budget,&baseline,"",remote);err==nil{t.Fatal("missing expected host accepted")}
 empty:=local;empty.AllowedTCP=nil
 out,_,err=build(empty,&budget,&baseline,"host-a",remote)
 if err!=nil||!out.TCPOnly||!out.ProtectAll||len(out.AllowedTCP)!=0{t.Fatal("deny-all not preserved")}
 if v6(local)!=localV6||v6(effective)!=effectiveV6{t.Fatal("prior v6 digest changed")}
 if _,err:=guardedPolicyDigestWithHostBaseline(local,42,43,"control_plane",fs,f,&budget,nil,&baseline);err==nil{t.Fatal("old remote admission refusal weakened")}
 id:=guardedRecoveryReceipt{1,baseline.Parent,"gavel-agent-123",2,3}
 boot:="12345678-1234-1234-1234-123456789abc"
 record:=guardedLaunchRecord{1,boot,id,guardedComposedPolicySchema,digest}
 recordRaw,err:=json.Marshal(record);if err!=nil{t.Fatal(err)}
 read,err:=decodeGuardedLaunchRecord(recordRaw,boot,id);if err!=nil||read==nil||*read!=record{t.Fatal("v7 launch record readback")}
 j,err:=newGuardedRecoveryJournal(id,read);if err!=nil{t.Fatal(err)}
 journalRaw,err:=json.Marshal(j);if err!=nil{t.Fatal(err)}
 journal,err:=decodeGuardedRecoveryJournal(journalRaw,id.Name);if err!=nil||journal==nil{t.Fatal("v7 journal readback")}
 if err:=verifyGuardedRecoveryBinding(*journal,read,boot,false);err!=nil{t.Fatal(err)}
 bad:=record;bad.Schema=guardedHostBaselinePolicySchema
 if verifyGuardedRecoveryBinding(*journal,&bad,boot,false)==nil{t.Fatal("schema mismatch accepted")}
 bad=record;bad.Digest=localV6
 if verifyGuardedRecoveryBinding(*journal,&bad,boot,false)==nil{t.Fatal("v6 digest accepted for v7")}
}

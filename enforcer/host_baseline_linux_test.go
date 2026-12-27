//go:build linux

package main

import(
 "encoding/json"
 "os"
 "strings"
 "testing"
)

func TestGuardedHostBaselineContract(t *testing.T){
 p:=hostBaselinePolicy{Parent:"/sys/fs/cgroup/gavel-test",Device:hostDeviceRule{2,1,5},Sysctl:"kernel/hostname"}
 raw,err:=json.Marshal(p);if err!=nil{t.Fatal(err)}
 got,err:=parseHostBaseline(string(raw));if err!=nil||got==nil||*got!=p{t.Fatalf("canonical baseline: %v",err)}
 for _,bad:=range []string{"","{}",strings.Replace(string(raw),"\"Minor\":5","\"Minor\":5,\"Minor\":3",1),strings.Replace(string(raw),"\"Minor\":5","\"Other\":5",1),strings.Replace(string(raw),",\"Minor\":5","",1),strings.Replace(string(raw),"kernel/hostname","../hostname",1)}{
  if _,err:=parseHostBaseline(bad);err==nil{t.Fatalf("invalid baseline accepted: %s",bad)}
 }
 f,err:=guardedSeccompFile(false);if err!=nil{t.Fatal(err)};defer f.Close()
 cfg:=LinuxEnforcerConfig{ProtectAll:true,BlockedIPv4:[]uint32{1}}
 digest:=func(b *hostBaselinePolicy,source string)(string,error){return guardedPolicyDigestWithHostBaseline(cfg,42,42,source,nil,f,nil,nil,b)}
 legacy,err:=digest(nil,"local_env");if err!=nil{t.Fatal(err)}
 bound,err:=digest(&p,"local_env");if err!=nil||bound==legacy{t.Fatalf("missing binding: %v",err)}
 for _,changed:=range []hostBaselinePolicy{
  {Parent:p.Parent+"/other",Device:p.Device,Sysctl:p.Sysctl},
  {Parent:p.Parent,Device:hostDeviceRule{2,1,3},Sysctl:p.Sysctl},
  {Parent:p.Parent,Device:p.Device,Sysctl:"kernel/domainname"},
 }{d,err:=digest(&changed,"local_env");if err!=nil||d==bound{t.Fatalf("changed baseline not bound: %v",err)}}
 if _,err:=digest(&p,"control_plane");err==nil{t.Fatal("unsupported remote composition accepted")}
 t.Setenv(guardedExpectedDigestEnv,bound)
 if verifyGuardedPolicyDigest(legacy)==nil{t.Fatal("baseline removal accepted by prior approval")}
 if err:=verifyGuardedPolicyDigest(bound);err!=nil{t.Fatal(err)}
 t.Setenv(guardedHostBaselineEnv,string(raw))
 d,err:=guardedPolicyDigest(cfg,42,42,"local_env",nil,f);if err!=nil||d!=bound{t.Fatalf("environment digest: %v",err)}
 if err:=os.Unsetenv(guardedHostBaselineEnv);err!=nil{t.Fatal(err)}
 d,err=guardedPolicyDigest(cfg,42,42,"local_env",nil,f);if err!=nil||d!=legacy{t.Fatalf("legacy digest: %v",err)}
 id:=guardedRecoveryReceipt{1,p.Parent,"gavel-agent-123",2,3}
 boot:="12345678-1234-1234-1234-123456789abc"
 record:=guardedLaunchRecord{1,boot,id,guardedHostBaselinePolicySchema,bound}
 j,err:=newGuardedRecoveryJournal(id,&record);if err!=nil{t.Fatal(err)}
 if err:=verifyGuardedRecoveryBinding(j,&record,boot,false);err!=nil{t.Fatal(err)}
 for _,v:=range guardedWorkloadEnvironment([]string{guardedHostBaselineEnv+"="+string(raw),"PATH=/bin"}){if strings.HasPrefix(v,guardedHostBaselineEnv+"="){t.Fatal("supervisor baseline leaked")}}
}

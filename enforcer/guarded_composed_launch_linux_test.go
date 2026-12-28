//go:build linux

package main

import(
 "context"
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "os"
 "slices"
 "sync/atomic"
 "testing"
)

func TestGuardedComposedLaunchSelection(t *testing.T){
 for _,tc:=range []struct{name,profile,authority,key,origin string;want,fail bool}{
  {"legacy","","remote-required","key","http://127.0.0.1:1",false,false},
  {"strict-local","strict","","","",false,false},
  {"strict-composed","strict","remote-required","key","http://127.0.0.1:1",true,false},
  {"missing-key","strict","remote-required","","http://127.0.0.1:1",false,true},
  {"missing-authority","strict","","key","http://127.0.0.1:1",false,true},
  {"wrong-authority","strict","typo","key","http://127.0.0.1:1",false,true},
  {"missing-origin","strict","remote-required","key","",false,true},
  {"invalid-origin","strict","remote-required","key","http://example.invalid",false,true},
 }{t.Run(tc.name,func(t *testing.T){
  c,err:=selectGuardedComposedClient(tc.profile,tc.authority,tc.origin,tc.key,"host-a")
  if (err!=nil)!=tc.fail||(c!=nil)!=tc.want{t.Fatalf("mode selection: %v",err)}
 })}
 t.Setenv(guardedHostProfileEnv,"strict");t.Setenv(guardedFilesystemProfileEnv,"isolated");t.Setenv(guardedNetProfileEnv,"tcp-services")
 t.Setenv("GAVEL_MACHINE_KEY","synthetic");t.Setenv("GAVEL_POLICY_AUTHORITY","remote-required")
 for _,name:=range []string{"GAVEL_MONITORED_PIDS","GAVEL_BLOCKED_IPS","GAVEL_BLOCKED_IPV6","GAVEL_PROXY_IPV4","GAVEL_PROXY_PORT"}{t.Setenv(name,"")}
 t.Setenv(guardedTCPAllowEnv,`["192.0.2.1:443","192.0.2.2:443"]`)
 if _,err:=guardedHostProfile();err==nil{t.Fatal("legacy strict profile relaxed")}
 if strict,err:=guardedHostProfileForComposed(true);err!=nil||!strict{t.Fatal("composed strict profile refused")}
 cfg,err:=loadGuardedComposedLocal();if err!=nil||!cfg.TCPOnly||!cfg.ProtectAll||len(cfg.AllowedTCP)!=2{t.Fatalf("strict local config: %v",err)}
 for _,tc:=range []struct{name,value string}{
  {"GAVEL_MONITORED_PIDS","1"},{"GAVEL_BLOCKED_IPS","192.0.2.1"},{"GAVEL_BLOCKED_IPV6","2001:db8::1"},{guardedTCPAllowEnv,"null"},{guardedNetProfileEnv,""},
 }{t.Run(tc.name,func(t *testing.T){t.Setenv(tc.name,tc.value);if _,err:=loadGuardedComposedLocal();err==nil{t.Fatal("invalid strict local contract accepted")}})}
 if err:=os.Unsetenv(guardedTCPAllowEnv);err!=nil{t.Fatal(err)}
 if _,err:=loadGuardedComposedLocal();err==nil{t.Fatal("missing explicit allowlist accepted")}
}

func TestGuardedComposedResolverRefresh(t *testing.T){
 var state,calls atomic.Int32
 server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  calls.Add(1)
  var q RuntimePolicyRequest
  if err:=json.NewDecoder(r.Body).Decode(&q);err!=nil||q.HostID!="host-a"||q.RuntimeOS!="linux"||q.RuntimeArch!="amd64"||q.RuntimeMode!="enforce"||!q.EnforcementCapable||r.Header.Get("X-Gavel-Machine-Key")!="synthetic-key"{t.Error("legacy or incorrect request");w.WriteHeader(400);return}
  response:=composedPolicyTestResponse();response.RuntimeMode="enforce"
  switch state.Load(){
  case 1:response.PolicyVersion="v2"
  case 2:response.BlockedIPv4=[]string{"192.0.2.1","192.0.2.99"}
  case 3:w.WriteHeader(503);return
  case 4:_,_=w.Write([]byte("{"));return
  case 5:response.HostID="host-b"
  }
  _,_=w.Write([]byte(composedPolicyTestJSON(t,response)))
 }));defer server.Close()
 c,err:=newComposedPolicyClient("remote-required",server.URL,"synthetic-key","host-a");if err!=nil{t.Fatal(err)}
 keys,err:=parseGuardedTCPAllow(`["192.0.2.1:443","192.0.2.2:443"]`);if err!=nil{t.Fatal(err)}
 local:=LinuxEnforcerConfig{ProtectAll:true,TCPOnly:true,AllowedTCP:keys}
 filter,err:=guardedSeccompFile(true);if err!=nil{t.Fatal(err)};defer filter.Close()
 b:=guardedResourceBudget{CPUMillicores:500,MemoryBytes:128<<20,PidsMax:64,StorageRoot:"/mnt/gavel-storage",StorageBytes:16<<20,StorageInodes:1024}
 h:=hostBaselinePolicy{Parent:"/sys/fs/cgroup/gavel-test",Device:hostDeviceRule{2,1,5},Sysctl:"kernel/hostname"}
 p:=LinuxPreflightResult{RuntimeOS:"linux",RuntimeArch:"amd64",RuntimeMode:"enforce",EnforcementCapable:true,CgroupV2:true,HasCapBPF:true,MemlockReady:true,EBPFProgramStatus:"runtime-generated",CgroupPath:h.Parent}
 fs:=[]string{"--landlock-access","fs:read-file"}
 if _,err:=newGuardedComposedResolver(c,p,local,42,43,fs,filter,&b,nil,nil);err==nil{t.Fatal("missing baseline accepted")}
 incapable:=p;incapable.EnforcementCapable=false
 if _,err:=newGuardedComposedResolver(c,incapable,local,42,43,fs,filter,&b,nil,&h);err==nil{t.Fatal("incapable preflight accepted")}
 if calls.Load()!=0{t.Fatal("invalid local prerequisites performed network fetch")}
 resolver,err:=newGuardedComposedResolver(c,p,local,42,43,fs,filter,&b,nil,&h);if err!=nil{t.Fatal(err)}
 cfg,digest,err:=resolver.resolve(context.Background())
 if err!=nil||!slices.Equal(cfg.AllowedTCP,keys[1:]){t.Fatalf("composed effective config: %v",err)}
 // Mutation of caller-owned resolved values or supervisor env must not
 // change the captured contract or endpoint used for refresh.
 keys[1][0]^=1;b.PidsMax++;h.Sysctl="kernel/domainname";fs[1]="changed"
 t.Setenv("GAVEL_MACHINE_KEY","changed");t.Setenv("GAVEL_ENGINE_URL","http://127.0.0.1:1")
 if err:=resolver.check(context.Background(),digest);err!=nil{t.Fatalf("unchanged captured contract refused: %v",err)}
 for i:=int32(1);i<=5;i++{state.Store(i);if err:=resolver.check(context.Background(),digest);err==nil{t.Fatalf("changed or unavailable policy %d accepted",i)}}
 state.Store(0)
 if err:=resolver.check(context.Background(),digest);err!=nil{t.Fatal(err)}
 if calls.Load()!=8{t.Fatalf("expected exactly eight composed fetches, got %d",calls.Load())}
}

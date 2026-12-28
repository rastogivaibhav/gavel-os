//go:build linux

package main

import (
 "context"
 "crypto/x509"
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "strings"
 "sync/atomic"
 "testing"
 "time"
)

func composedPolicyTestRequest()RuntimePolicyRequest{
 return RuntimePolicyRequest{HostID:"host-a",RuntimeOS:"linux",RuntimeArch:"amd64",RuntimeMode:"enforcement",EnforcementCapable:true,AgentID:"linux-runtime",Component:"linux-runtime"}
}

func composedPolicyTestResponse()RuntimePolicyResponse{
 q:=composedPolicyTestRequest()
 return RuntimePolicyResponse{HostID:q.HostID,RuntimeOS:q.RuntimeOS,RuntimeArch:q.RuntimeArch,RuntimeMode:q.RuntimeMode,EnforcementCapable:q.EnforcementCapable,
 AuthStatus:"authenticated",ControlPlaneStatus:"online",PolicyVersion:"v1",ReasonCode:"POLICY_SYNC_READY",
 MonitoredPIDs:[]uint32{},BlockedIPv4:[]string{"192.0.2.1"},BlockedIPv6:[]string{},BlockedTargets:[]string{},MonitoredProcesses:[]string{}}
}

func composedPolicyTestJSON(t *testing.T,p RuntimePolicyResponse)string{
 t.Helper()
 raw,err:=json.Marshal(p);if err!=nil{t.Fatal(err)}
 // Exact production representation of unset proxy fields.
 return strings.Replace(string(raw),`"proxy_ipv4":"","proxy_port":0`,`"proxy_ipv4":null,"proxy_port":null`,1)
}

func TestComposedPolicyTransport(t *testing.T){
 const key="synthetic-machine-key"
 q:=composedPolicyTestRequest()
 raw:=composedPolicyTestJSON(t,composedPolicyTestResponse())
 var calls atomic.Int32
 handler:=http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  calls.Add(1)
  if r.Method!="POST"||r.URL.Path!="/external/runtime/policy"||r.Header.Get("X-Gavel-Machine-Key")!=key||r.Header.Get("X-Gavel-Host-Id")!=q.HostID{
   t.Error("incorrect request route or identity");w.WriteHeader(400);return
  }
  var got RuntimePolicyRequest
  if err:=json.NewDecoder(r.Body).Decode(&got);err!=nil||got!=q{t.Error("incorrect request payload");w.WriteHeader(400);return}
  w.Header().Set("Content-Type","application/json")
  _,_=w.Write([]byte(raw))
 })
 server:=httptest.NewServer(handler);defer server.Close()
 tlsServer:=httptest.NewTLSServer(handler);defer tlsServer.Close()
 var proxyCalls atomic.Int32
 proxy:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){proxyCalls.Add(1);w.WriteHeader(502)}));defer proxy.Close()
 t.Setenv("HTTP_PROXY",proxy.URL);t.Setenv("HTTPS_PROXY",proxy.URL);t.Setenv("NO_PROXY","")
 t.Setenv("GAVEL_POLICY_AUTHORITY","remote-required");t.Setenv("GAVEL_MACHINE_KEY",key);t.Setenv("GAVEL_ENGINE_URL",server.URL)
 c,err:=composedPolicyClientFromEnv(q.HostID);if err!=nil{t.Fatal(err)}
 t.Setenv("GAVEL_MACHINE_KEY","changed");t.Setenv("GAVEL_ENGINE_URL",proxy.URL);t.Setenv("GAVEL_POLICY_AUTHORITY","local")
 if got,err:=c.fetch(context.Background(),q);err!=nil||got.HostID!=q.HostID||len(got.BlockedIPv4)!=1{t.Fatalf("captured client failed: %v",err)}
 c,err=newComposedPolicyClient("remote-required",tlsServer.URL,key,q.HostID);if err!=nil{t.Fatal(err)}
 if _,err:=c.fetch(context.Background(),q);err==nil{t.Fatal("untrusted TLS certificate accepted")}
 // Trust only the synthetic test certificate; production uses the standard
 // system roots and does not expose a custom transport configuration API.
 pool:=x509.NewCertPool();pool.AddCert(tlsServer.Certificate())
 c,err=newComposedPolicyClient("remote-required",tlsServer.URL,key,q.HostID);if err!=nil{t.Fatal(err)}
 transport:=c.client.Transport.(*http.Transport)
 if transport.Proxy!=nil||transport.TLSClientConfig.InsecureSkipVerify{t.Fatal("unsafe composed transport defaults")}
 transport.TLSClientConfig.RootCAs=pool
 if _,err:=c.fetch(context.Background(),q);err!=nil{t.Fatalf("verified TLS failed: %v",err)}
 if calls.Load()!=2||proxyCalls.Load()!=0{t.Fatalf("unexpected request routing: calls=%d proxy=%d",calls.Load(),proxyCalls.Load())}
 wrong:=q;wrong.HostID="host-b"
 if _,err:=c.fetch(context.Background(),wrong);err==nil||calls.Load()!=2{t.Fatal("wrong request host sent")}
 var redirected atomic.Int32
 target:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){redirected.Add(1);w.Write([]byte(raw))}));defer target.Close()
 for _,status:=range []int{301,302,303,307,308}{
  redirect:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){http.Redirect(w,r,target.URL,status)}))
  c,err:=newComposedPolicyClient("remote-required",redirect.URL,key,q.HostID);if err!=nil{redirect.Close();t.Fatal(err)}
  _,err=c.fetch(context.Background(),q);redirect.Close()
  if err==nil||redirected.Load()!=0{t.Fatalf("redirect followed: %d",status)}
 }
}

func TestComposedPolicyResponseRefusal(t *testing.T){
 q:=composedPolicyTestRequest()
 raw:=composedPolicyTestJSON(t,composedPolicyTestResponse())
 for _,tc:=range []struct{name,body string;status int}{
  {"wrong-host",strings.Replace(raw,`"host-a"`,`"host-b"`,1),200},
  {"offline",strings.Replace(raw,`"online"`,`"offline"`,1),200},
  {"not-ready",strings.Replace(raw,`"POLICY_SYNC_READY"`,`"NO_RUNTIME_POLICY"`,1),200},
  {"anonymous",strings.Replace(raw,`"authenticated"`,`"anonymous"`,1),200},
  {"blank-version",strings.Replace(raw,`"v1"`,`" "`,1),200},
  {"runtime-mismatch",strings.Replace(raw,`"amd64"`,`"arm64"`,1),200},
  {"malformed","{",200},
  {"duplicate",strings.Replace(raw,"{",`{"host_id":"host-b",`,1),200},
  {"escaped-duplicate",strings.Replace(raw,"{",`{"host_\u0069d":"host-b",`,1),200},
  {"case-alias",strings.Replace(raw,`"host_id"`,`"Host_ID"`,1),200},
  {"unknown",strings.Replace(raw,"{",`{"unexpected":true,`,1),200},
  {"missing-field",strings.Replace(raw,`"blocked_ipv6":[],`,"",1),200},
  {"null-list",strings.Replace(raw,`"blocked_ipv6":[]`,`"blocked_ipv6":null`,1),200},
  {"null-element",strings.Replace(raw,`["192.0.2.1"]`,`[null]`,1),200},
  {"null-scalar",strings.Replace(raw,`"enforcement_capable":true`,`"enforcement_capable":null`,1),200},
  {"partial-null-proxy",strings.Replace(raw,`"proxy_port":null`,`"proxy_port":0`,1),200},
  {"trailing",raw+" {}",200},
  {"oversized",raw+strings.Repeat(" ",composedPolicyMaxResponse),200},
  {"http-error",raw,403},
  {"no-content","",204},
 }{t.Run(tc.name,func(t *testing.T){
  server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
   w.WriteHeader(tc.status)
   if tc.name=="oversized"{if f,ok:=w.(http.Flusher);ok{f.Flush()}}
   _,_=w.Write([]byte(tc.body))
  }));defer server.Close()
  c,err:=newComposedPolicyClient("remote-required",server.URL,"synthetic-key",q.HostID);if err!=nil{t.Fatal(err)}
  got,err:=c.fetch(context.Background(),q)
  if err==nil||got.HostID!=""||strings.Contains(err.Error(),"synthetic-key"){t.Fatal("invalid response accepted or secret exposed")}
 })}
 slow:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){select{case <-r.Context().Done():case <-time.After(time.Second):}}));defer slow.Close()
 c,err:=newComposedPolicyClient("remote-required",slow.URL,"synthetic-key",q.HostID);if err!=nil{t.Fatal(err)}
 ctx,cancel:=context.WithTimeout(context.Background(),50*time.Millisecond);defer cancel()
 if _,err:=c.fetch(ctx,q);err==nil{t.Fatal("cancelled request accepted")}
}

func TestComposedPolicyEndpointRestrictions(t *testing.T){
 for _,raw:=range []string{"","http://localhost:8000","http://192.0.2.1","http://example.invalid","ftp://127.0.0.1","https://user:password@example.invalid","https://example.invalid?token=secret","https://example.invalid#secret","https://example.invalid/a/../b","https://example.invalid/%2f","https://example.invalid:0","https://example.invalid:65536","http://[fe80::1%25eth0]","http://127.0.0.1:"}{
  if _,err:=newComposedPolicyClient("remote-required",raw,"synthetic-key","host-a");err==nil{t.Fatal("invalid endpoint accepted")}
 }
 for _,raw:=range []string{"http://127.0.0.1:8000","http://[::1]:8000","https://example.invalid","https://example.invalid/base/"}{
  c,err:=newComposedPolicyClient("remote-required",raw,"synthetic-key","host-a")
  if err!=nil||!strings.HasSuffix(c.endpoint,"/external/runtime/policy"){t.Fatalf("valid endpoint rejected: %v",err)}
 }
 for _,v:=range [][3]string{{"local","key","host-a"},{"","key","host-a"},{"remote-required","","host-a"},{"remote-required","  ","host-a"},{"remote-required","key\r\n","host-a"},{"remote-required","key",""},{"remote-required","key"," host-a"}}{
  if _,err:=newComposedPolicyClient(v[0],"https://example.invalid",v[1],v[2]);err==nil{t.Fatal("invalid authority, key or host accepted")}
 }
}

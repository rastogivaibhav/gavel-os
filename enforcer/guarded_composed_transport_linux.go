//go:build linux

package main

import (
 "bytes"
 "context"
 "crypto/tls"
 "encoding/json"
 "fmt"
 "io"
 "net"
 "net/http"
 "net/netip"
 "net/url"
 "os"
 "path"
 "strconv"
 "strings"
 "time"
 "unicode/utf8"
)

const composedPolicyMaxResponse = 256 << 10
const composedPolicyTimeout = 5 * time.Second

// Capture the trusted supervisor configuration once. This client is not
// used by the legacy fetch path or by any production admission yet.
type composedPolicyClient struct {
 endpoint string
 machineKey string
 hostID string
 client *http.Client
}

func validComposedHeader(value string)bool{
 if value==""||strings.TrimSpace(value)!=value{return false}
 for _,r:=range value{if r<33||r>126{return false}}
 return true
}

func validateComposedPolicyMetadata(expectedHost string,response RuntimePolicyResponse)error{
 if !validComposedHeader(expectedHost)||response.HostID!=expectedHost||
  response.AuthStatus!="authenticated"||response.ControlPlaneStatus!="online"||
  response.ReasonCode!="POLICY_SYNC_READY"||strings.TrimSpace(response.PolicyVersion)==""{
  return fmt.Errorf("remote policy metadata not authorized for expected host")
 }
 return nil
}

// Require an explicit origin. Literal loopback HTTP is permitted only
// under the existing trusted local supervisor assumption; DNS aliases
// cannot qualify. No URL userinfo, query, fragment or encoded path.
func composedPolicyEndpoint(raw string)(string,error){
 invalid:=fmt.Errorf("invalid composed policy endpoint")
 if raw==""||strings.TrimSpace(raw)!=raw||strings.ContainsAny(raw,"?#\\"){return "",invalid}
 u,err:=url.Parse(raw)
 if err!=nil||u.User!=nil||u.Opaque!=""||u.Hostname()==""||u.RawPath!=""||u.RawQuery!=""||u.Fragment!=""{return "",invalid}
 if strings.Contains(u.Hostname(),"%")||strings.HasSuffix(u.Host,":"){return "",invalid}
 if p:=u.Port();p!=""{n,err:=strconv.ParseUint(p,10,16);if err!=nil||n==0{return "",invalid}}
 switch u.Scheme{
 case "https":
 case "http":
  ip,err:=netip.ParseAddr(u.Hostname())
  if err!=nil||!ip.Unmap().IsLoopback(){return "",fmt.Errorf("composed policy requires HTTPS except literal loopback")}
 default:return "",invalid
 }
 prefix:=strings.TrimRight(u.Path,"/")
 if prefix!=""&&(path.Clean(prefix)!=prefix||!strings.HasPrefix(prefix,"/")){return "",invalid}
 u.Path=prefix+"/external/runtime/policy"
 return u.String(),nil
}

func newComposedPolicyClient(authority,rawURL,key,hostID string)(*composedPolicyClient,error){
 if authority!="remote-required"||!validComposedHeader(key)||!validComposedHeader(hostID){
  return nil,fmt.Errorf("composed policy requires explicit remote authority, machine key and host identity")
 }
 endpoint,err:=composedPolicyEndpoint(rawURL);if err!=nil{return nil,err}
 // Dedicated transport: no ambient proxy, no TLS verification override,
 // no shared connection pool. Client timeout also covers body reads.
 transport:=&http.Transport{
  Proxy:nil,
  DialContext:(&net.Dialer{Timeout:composedPolicyTimeout}).DialContext,
  TLSClientConfig:&tls.Config{MinVersion:tls.VersionTLS12},
  TLSHandshakeTimeout:composedPolicyTimeout,
  ResponseHeaderTimeout:composedPolicyTimeout,
  MaxResponseHeaderBytes:64<<10,
  DisableCompression:true,
  DisableKeepAlives:true,
 }
 client:=&http.Client{Transport:transport,Timeout:composedPolicyTimeout,
  CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 return &composedPolicyClient{endpoint:endpoint,machineKey:key,hostID:hostID,client:client},nil
}

func composedPolicyClientFromEnv(expectedHost string)(*composedPolicyClient,error){
 return newComposedPolicyClient(os.Getenv("GAVEL_POLICY_AUTHORITY"),os.Getenv("GAVEL_ENGINE_URL"),os.Getenv("GAVEL_MACHINE_KEY"),expectedHost)
}

// Require exact known field names, with no duplicates or trailing values.
// All fields are emitted by MachinePolicyResponse. The server represents
// absent proxy fields as null; other nulls (including array elements) are
// rejected so decoding cannot silently substitute empty strings or zeroes.
func decodeComposedPolicyResponse(raw []byte)(RuntimePolicyResponse,error){
 var out RuntimePolicyResponse
 invalid:=fmt.Errorf("invalid or ambiguous composed policy response")
 if len(raw)==0||len(raw)>composedPolicyMaxResponse||!utf8.Valid(raw){return out,invalid}
 dec:=json.NewDecoder(bytes.NewReader(raw))
 first,err:=dec.Token();if err!=nil||first!=json.Delim('{'){return out,invalid}
 fields:=map[string]bool{
  "host_id":false,"runtime_os":false,"runtime_arch":false,"runtime_mode":false,
  "enforcement_capable":false,"auth_status":false,"control_plane_status":false,
  "policy_version":false,"reason_code":false,"monitored_pids":true,
  "blocked_ipv4":true,"blocked_ipv6":true,"blocked_targets":true,"monitored_processes":true,
  "proxy_ipv4":false,"proxy_port":false,
 }
 seen:=map[string]bool{}
 proxyNull:=map[string]bool{}
 for dec.More(){
  token,err:=dec.Token();if err!=nil{return out,invalid}
  key,ok:=token.(string);if !ok{return out,invalid}
  array,known:=fields[key];if !known||seen[key]{return out,invalid}
  seen[key]=true
  var value json.RawMessage
  if err:=dec.Decode(&value);err!=nil{return out,invalid}
  if bytes.Equal(bytes.TrimSpace(value),[]byte("null")){
   if key!="proxy_ipv4"&&key!="proxy_port"{return out,invalid}
   proxyNull[key]=true
  }else if array{
   var entries []json.RawMessage
   if err:=json.Unmarshal(value,&entries);err!=nil||entries==nil{return out,invalid}
   for _,entry:=range entries{if bytes.Equal(bytes.TrimSpace(entry),[]byte("null")){return out,invalid}}
  }
 }
 last,err:=dec.Token();if err!=nil||last!=json.Delim('}')||len(seen)!=len(fields){return out,invalid}
 if _,err:=dec.Token();err!=io.EOF{return out,invalid}
 if proxyNull["proxy_ipv4"]!=proxyNull["proxy_port"]{return out,invalid}
 if err:=json.Unmarshal(raw,&out);err!=nil{return RuntimePolicyResponse{},invalid}
 return out,nil
}

func(c *composedPolicyClient) fetch(ctx context.Context,request RuntimePolicyRequest)(RuntimePolicyResponse,error){
 var zero RuntimePolicyResponse
 if c==nil||c.client==nil||ctx==nil||request.HostID!=c.hostID{return zero,fmt.Errorf("composed policy request host mismatch")}
 data,err:=json.Marshal(request);if err!=nil{return zero,fmt.Errorf("cannot encode composed policy request")}
 ctx,cancel:=context.WithTimeout(ctx,composedPolicyTimeout);defer cancel()
 req,err:=http.NewRequestWithContext(ctx,http.MethodPost,c.endpoint,bytes.NewReader(data))
 if err!=nil{return zero,fmt.Errorf("cannot prepare composed policy request")}
 req.Header.Set("Content-Type","application/json")
 req.Header.Set("Accept","application/json")
 req.Header.Set("X-Gavel-Machine-Key",c.machineKey)
 req.Header.Set("X-Gavel-Host-Id",c.hostID)
 resp,err:=c.client.Do(req)
 // Never expose underlying URL, headers, body or transport error text.
 if err!=nil{return zero,fmt.Errorf("composed policy transport failed")}
 defer resp.Body.Close()
 if resp.StatusCode!=http.StatusOK{return zero,fmt.Errorf("composed policy response not successful")}
 if resp.ContentLength>composedPolicyMaxResponse{return zero,fmt.Errorf("composed policy response too large")}
 raw,err:=io.ReadAll(io.LimitReader(resp.Body,composedPolicyMaxResponse+1))
 if err!=nil||ctx.Err()!=nil||len(raw)>composedPolicyMaxResponse{return zero,fmt.Errorf("composed policy response read failed or exceeded limit")}
 policy,err:=decodeComposedPolicyResponse(raw);if err!=nil{return zero,err}
 if err:=validateComposedPolicyMetadata(c.hostID,policy);err!=nil{return zero,err}
 if policy.RuntimeOS!=request.RuntimeOS||policy.RuntimeArch!=request.RuntimeArch||
  policy.RuntimeMode!=request.RuntimeMode||policy.EnforcementCapable!=request.EnforcementCapable{
  return zero,fmt.Errorf("composed policy runtime metadata mismatch")
 }
 return policy,nil
}

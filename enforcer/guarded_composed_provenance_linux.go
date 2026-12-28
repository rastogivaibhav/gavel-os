//go:build linux

package main

import (
 "crypto/sha256"
 "encoding/binary"
 "encoding/hex"
 "encoding/json"
 "fmt"
 "os"
 "slices"
 "strings"
)

const guardedComposedPolicySchema = "gavel-guarded-policy-v7-composed"

// Both v6 snapshots retain the original strict local contract. Only the
// effective snapshot substitutes the narrowed network configuration.
// All remote address denials are bound, even those outside the local allowlist.
type guardedComposedSnapshot struct {
 Schema string
 Authority string
 HostID string
 PolicyVersion string
 LocalDigest string
 EffectiveDigest string
 RemoteIPv4 []string
 RemoteIPv6 []string
}

// buildGuardedComposedPolicy is an offline binding primitive. The caller
// supplies already resolved strict filesystem/filter/resource/baseline
// contracts and a fetched response. Response metadata is checked, but is
// not cryptographic authentication, kernel verification or admission.
// Neither credentials nor any network operation are used here.
func buildGuardedComposedPolicy(local LinuxEnforcerConfig, uid,gid uint32, fsArgs []string, filter *os.File, budget *guardedResourceBudget, aggregate *aggregateParentPolicy, baseline *hostBaselinePolicy, expectedHost string, response RuntimePolicyResponse)(LinuxEnforcerConfig,string,error){
 fail:=func(err error)(LinuxEnforcerConfig,string,error){return LinuxEnforcerConfig{},"",err}
 if baseline==nil||budget==nil||len(fsArgs)==0||uid==0||gid==0||uid==^uint32(0)||gid==^uint32(0){
  return fail(fmt.Errorf("composed policy requires resolved strict local contract and host baseline"))
 }
 if strings.TrimSpace(expectedHost)==""||expectedHost!=strings.TrimSpace(expectedHost)||
  response.HostID!=expectedHost||response.AuthStatus!="authenticated"||
  response.ControlPlaneStatus!="online"||response.ReasonCode!="POLICY_SYNC_READY"||
  strings.TrimSpace(response.PolicyVersion)==""{
  return fail(fmt.Errorf("remote policy metadata not authorized for expected host"))
 }
 // The existing network parser does not represent these two fields.
 // Refuse rather than silently discard unsupported remote requirements.
 if len(response.BlockedTargets)!=0||len(response.MonitoredProcesses)!=0||response.ProxyIPv4!=""||response.ProxyPort!=0{
  return fail(fmt.Errorf("unsupported remote policy fields"))
 }
 remote,err:=linuxEnforcerConfigFromRuntimePolicy(response);if err!=nil{return fail(err)}
 effective,err:=composeGuardedTCPDenials(local,remote);if err!=nil{return fail(err)}
 localDigest,err:=guardedPolicyDigestForSchema(guardedStrictPolicySchema,local,uid,gid,"local_env",fsArgs,filter,budget,aggregate,baseline)
 if err!=nil{return fail(err)}
 effectiveDigest,err:=guardedPolicyDigestForSchema(guardedStrictPolicySchema,effective,uid,gid,"local_env",fsArgs,filter,budget,aggregate,baseline)
 if err!=nil{return fail(err)}
 ipv4:=make([]string,0,len(remote.BlockedIPv4))
 for _,ip:=range remote.BlockedIPv4{
  var raw [4]byte
  binary.NativeEndian.PutUint32(raw[:],ip)
  ipv4=append(ipv4,hex.EncodeToString(raw[:]))
 }
 slices.Sort(ipv4);ipv4=slices.Compact(ipv4)
 ipv6:=make([]string,0,len(remote.BlockedIPv6))
 for _,ip:=range remote.BlockedIPv6{ipv6=append(ipv6,hex.EncodeToString(ip[:]))}
 slices.Sort(ipv6);ipv6=slices.Compact(ipv6)
 snapshot:=guardedComposedSnapshot{
  Schema:guardedComposedPolicySchema,Authority:"strict-local+remote-denials",
  HostID:expectedHost,PolicyVersion:response.PolicyVersion,
  LocalDigest:localDigest,EffectiveDigest:effectiveDigest,RemoteIPv4:ipv4,RemoteIPv6:ipv6,
 }
 raw,err:=json.Marshal(snapshot);if err!=nil{return fail(err)}
 sum:=sha256.Sum256(raw)
 return effective,"sha256:"+hex.EncodeToString(sum[:]),nil
}

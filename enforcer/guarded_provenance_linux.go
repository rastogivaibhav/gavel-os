//go:build linux

package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strings"
)

const guardedPolicySchema = "gavel-guarded-policy-v1"
const guardedExpectedDigestEnv = "GAVEL_AGENT_EXPECTED_POLICY_DIGEST"
const guardedAggregatePolicySchema = "gavel-guarded-policy-v5-strict-aggregate"
const guardedHostBaselinePolicySchema = "gavel-guarded-policy-v6-host-baseline"

// This is a versioned digest of the effective launch configuration, not
// attestation of the kernel, executable, mounted filesystem or trusted host.
// No agent arguments, machine key or raw policy are emitted by the launcher.
type guardedPolicySnapshot struct {
	Schema string
	Arch string
	Source string
	UID uint32
	GID uint32
	ProtectAll bool
	TCPOnly bool
	BlockedIPv4 []uint32
	BlockedIPv6 []string
	AllowedTCP []string
	Proxy LinuxProxyConfig
	LandlockArgs []string
	SeccompSHA256 string
	Environment []string `json:",omitempty"`
	WorkingDirectory string `json:",omitempty"`
	ResourceBudget *guardedResourceBudget `json:",omitempty"`
	AggregateParent *aggregateParentPolicy `json:",omitempty"`
	BaseSchema string `json:",omitempty"`
	HostBaseline *hostBaselinePolicy `json:",omitempty"`
}

func guardedPolicyDigest(config LinuxEnforcerConfig, uid,gid uint32, source string, fsArgs []string, filter *os.File)(string,error){
	budget, err := guardedResourceBudgetFromEnv(guardedLaunchSchema() == guardedStrictPolicySchema)
	if err != nil { return "",err }
	return guardedPolicyDigestWithBudget(config,uid,gid,source,fsArgs,filter,budget)
}

func guardedPolicyDigestWithBudget(config LinuxEnforcerConfig, uid,gid uint32, source string, fsArgs []string, filter *os.File, budget *guardedResourceBudget)(string,error){
	aggregate,err:=aggregateParentFromEnv(guardedLaunchSchema()==guardedStrictPolicySchema)
	if err!=nil{return "",err}
	return guardedPolicyDigestWithContracts(config,uid,gid,source,fsArgs,filter,budget,aggregate)
}

// Retain the exact v1/v4 JSON representation when no aggregate is configured.
// The v5 digest describes the parsed contract, not an attestation of the host.
// Normalize I/O device and field ordering using the same parser as readback.
func canonicalGuardedAggregate(p *aggregateParentPolicy)(*aggregateParentPolicy,error){
	if p==nil{return nil,nil}
	canonical:=*p
	if err:=p.validateReserve();err!=nil{return nil,err}
	if err:=p.validateStorageIO();err!=nil{return nil,err}
	if len(p.IOLimits)>0{
		tuples,err:=parseAggregateIO(strings.Join(p.IOLimits,"\n"));if err!=nil{return nil,err}
		devices:=make([]string,0,len(tuples))
		for dev:=range tuples{devices=append(devices,dev)}
		slices.Sort(devices)
		canonical.IOLimits=make([]string,0,len(devices))
		for _,dev:=range devices{
			v:=tuples[dev]
			canonical.IOLimits=append(canonical.IOLimits,fmt.Sprintf("%s rbps=%d wbps=%d riops=%d wiops=%d",dev,v[0],v[1],v[2],v[3]))
		}
	}
	return &canonical,nil
}

func guardedPolicySchemaForAggregate(p *aggregateParentPolicy)string{
	if p!=nil{return guardedAggregatePolicySchema}
	return guardedLaunchSchema()
}

func guardedPolicyDigestWithContracts(config LinuxEnforcerConfig, uid,gid uint32, source string, fsArgs []string, filter *os.File, budget *guardedResourceBudget, aggregate *aggregateParentPolicy)(string,error){
 baseline,err:=guardedHostBaselineFromEnv();if err!=nil{return "",err}
 return guardedPolicyDigestWithHostBaseline(config,uid,gid,source,fsArgs,filter,budget,aggregate,baseline)
}

func guardedPolicySchemaForBaseline(aggregate *aggregateParentPolicy,baseline *hostBaselinePolicy)string{
 if baseline!=nil{return guardedHostBaselinePolicySchema}
 return guardedPolicySchemaForAggregate(aggregate)
}

func guardedPolicyDigestWithHostBaseline(config LinuxEnforcerConfig, uid,gid uint32, source string, fsArgs []string, filter *os.File, budget *guardedResourceBudget, aggregate *aggregateParentPolicy, baseline *hostBaselinePolicy)(string,error){
 return guardedPolicyDigestForSchema(guardedLaunchSchema(),config,uid,gid,source,fsArgs,filter,budget,aggregate,baseline)
}

// Explicit base schema permits the offline composed-policy builder to reuse
// the exact v6 snapshot without consulting or changing supervisor environment.
// Existing callers retain their original schema selection and digest bytes.
func guardedPolicyDigestForSchema(baseSchema string, config LinuxEnforcerConfig, uid,gid uint32, source string, fsArgs []string, filter *os.File, budget *guardedResourceBudget, aggregate *aggregateParentPolicy, baseline *hostBaselinePolicy)(string,error){
 if baseSchema!=guardedPolicySchema&&baseSchema!=guardedStrictPolicySchema{return "",fmt.Errorf("invalid base policy schema")}
	if filter==nil || !config.ProtectAll || len(config.MonitoredPIDs)!=0 {
		return "",fmt.Errorf("expected resolved guarded configuration and sealed filter")
	}
	if source!="local_env" && source!="control_plane" {return "",fmt.Errorf("invalid policy source")}
	info,err:=filter.Stat();if err!=nil{return "",err}
	if info.Size()<=0||info.Size()>4096*8{return "",fmt.Errorf("invalid filter length")}
	// The file is the exact sealed object later passed to setpriv. SectionReader
	// uses ReadAt, so digesting it cannot advance the launcher read offset.
	hash:=sha256.New()
	if _,err:=io.Copy(hash,io.NewSectionReader(filter,0,info.Size()));err!=nil{return "",err}
	ip4:=append([]uint32{},config.BlockedIPv4...)
	slices.Sort(ip4)
	ip4=slices.Compact(ip4)
	ip6:=make([]string,0,len(config.BlockedIPv6))
	for _,key:=range config.BlockedIPv6{ip6=append(ip6,hex.EncodeToString(key[:]))}
	slices.Sort(ip6)
	ip6=slices.Compact(ip6)
	tcp:=make([]string,0,len(config.AllowedTCP))
	for _,key:=range config.AllowedTCP{tcp=append(tcp,hex.EncodeToString(key[:]))}
	slices.Sort(tcp)
	tcp=slices.Compact(tcp)
	snapshot:=guardedPolicySnapshot{
		Schema:baseSchema,Arch:runtime.GOARCH,Source:source,UID:uid,GID:gid,
		ProtectAll:config.ProtectAll,TCPOnly:config.TCPOnly,BlockedIPv4:ip4,BlockedIPv6:ip6,AllowedTCP:tcp,
		Proxy:config.Proxy,LandlockArgs:append([]string{},fsArgs...),SeccompSHA256:hex.EncodeToString(hash.Sum(nil)),
	}
	if snapshot.Schema == guardedStrictPolicySchema {
		snapshot.Environment = strictGuardedEnvironment()
		snapshot.WorkingDirectory = "/"
		if budget == nil { return "",fmt.Errorf("strict digest requires resource budget") }
		snapshot.ResourceBudget = budget
		if aggregate!=nil{
			if err:=aggregate.validateChild(aggregate.Path,budget);err!=nil{return "",err}
			canonical,err:=canonicalGuardedAggregate(aggregate);if err!=nil{return "",err}
			snapshot.Schema=guardedAggregatePolicySchema
			snapshot.AggregateParent=canonical
		}
	} else if budget != nil || aggregate != nil {
		return "",fmt.Errorf("resource budget and aggregate contract require strict profile")
	}
 if baseline!=nil{
  // SC06 will compose remote authority; do not silently extend it here.
  if source!="local_env"{return "",fmt.Errorf("host baseline currently requires local policy authority")}
  if err:=baseline.validate();err!=nil{return "",err}
  if aggregate!=nil&&aggregate.Path!=baseline.Parent{return "",fmt.Errorf("host baseline and aggregate parent mismatch")}
  snapshot.BaseSchema=snapshot.Schema
  snapshot.Schema=guardedHostBaselinePolicySchema
  snapshot.HostBaseline=baseline
 }
 raw,err:=json.Marshal(snapshot);if err!=nil{return "",err}
	sum:=sha256.Sum256(raw)
	return "sha256:"+hex.EncodeToString(sum[:]),nil
}

func verifyGuardedPolicyDigest(actual string)error{
	expected,set:=os.LookupEnv(guardedExpectedDigestEnv)
	if !set{return nil}
	return verifyGuardedApprovedDigest(expected, actual)
}

func verifyGuardedApprovedDigest(expected, actual string) error {
	if len(expected)!=71||!strings.HasPrefix(expected,"sha256:")||expected!=strings.ToLower(expected){
		return fmt.Errorf("expected policy digest must be sha256: followed by 64 lowercase hex digits")
	}
	if _,err:=hex.DecodeString(expected[7:]);err!=nil{return fmt.Errorf("malformed expected policy digest")}
	if subtle.ConstantTimeCompare([]byte(expected),[]byte(actual))!=1{
		return fmt.Errorf("expected policy digest mismatch (resolved %s)",actual)
	}
	return nil
}

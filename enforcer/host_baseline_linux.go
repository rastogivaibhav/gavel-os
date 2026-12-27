//go:build linux

package main

import (
 "bytes"
 "encoding/json"
 "fmt"
 "os"
 "path/filepath"
 "strings"
)

// Explicit opt-in local operator contract. Both policies are mandatory
// when configured. No implication of host-wide mandatory coverage.
const guardedHostBaselineEnv = "GAVEL_AGENT_HOST_BASELINE"

type hostBaselinePolicy struct {
 Parent string `json:"parent"`
 Device hostDeviceRule `json:"device"`
 Sysctl string `json:"sysctl"`
}

func (p hostBaselinePolicy) validate()error{
 if !filepath.IsAbs(p.Parent)||filepath.Clean(p.Parent)!=p.Parent||p.Parent=="/"||strings.ContainsAny(p.Parent,"\x00\r\n"){
  return fmt.Errorf("invalid host baseline parent")
 }
 if err:=p.Device.validate();err!=nil{return err}
 return validateHostSysctl(p.Sysctl)
}

// Exact compact JSON is the supported operator representation. Round-trip
// comparison rejects missing, duplicated, aliased and unknown fields.
func parseHostBaseline(raw string)(*hostBaselinePolicy,error){
 if len(raw)==0||len(raw)>4096{return nil,fmt.Errorf("invalid host baseline length")}
 var p hostBaselinePolicy
 if err:=json.Unmarshal([]byte(raw),&p);err!=nil{return nil,err}
 canonical,err:=json.Marshal(p)
 if err!=nil||!bytes.Equal(canonical,[]byte(raw)){return nil,fmt.Errorf("noncanonical or incomplete host baseline")}
 if err:=p.validate();err!=nil{return nil,err}
 return &p,nil
}

func guardedHostBaselineFromEnv()(*hostBaselinePolicy,error){
 raw,set:=os.LookupEnv(guardedHostBaselineEnv)
 if !set{return nil,nil}
 return parseHostBaseline(raw)
}

// Shared admission verifier. Reuse exact sysctl program and device
// scope/program/map checks; never infer protection from a pin name.
// Trusted operator must keep the verified parent and policies stable.
func (p hostBaselinePolicy) verify(parent string)error{
 if err:=p.validate();err!=nil{return err}
 if parent!=p.Parent{return fmt.Errorf("host baseline parent mismatch")}
 if err:=verifyHostSysctlRule(parent,p.Sysctl);err!=nil{return fmt.Errorf("required sysctl policy absent or invalid: %w",err)}
 source,err:=openHostDeviceSource(parent,p.Device);if err!=nil{return fmt.Errorf("required device policy absent or invalid: %w",err)}
 source.close()
 return nil
}

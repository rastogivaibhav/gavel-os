//go:build linux

package main

import (
 "fmt"
 "os"
 "strconv"
 "strings"
)

// parseHostStartTicks parses field 22 of proc stat, including comm values
// containing spaces and closing parentheses.
func parseHostStartTicks(raw string, pid uint32) (uint64,error) {
 prefix := strconv.FormatUint(uint64(pid),10)+" ("
 end := strings.LastIndex(raw,") ")
 if pid == 0 || !strings.HasPrefix(raw,prefix) || end < len(prefix) {
  return 0,fmt.Errorf("invalid process stat identity")
 }
 fields := strings.Fields(raw[end+2:])
 if len(fields)<20 { return 0,fmt.Errorf("truncated process stat") }
 ticks,err:=strconv.ParseUint(fields[19],10,64)
 if err!=nil || ticks==0 { return 0,fmt.Errorf("invalid process start time") }
 return ticks,nil
}

// observeHostProcess reads kernel procfs. Caller must be in the trusted host
// PID and mount namespaces. This is observational, not atomic authorization.
func observeHostProcess(pid uint32) (HostProcessIdentity,error) {
 if pid==0 { return HostProcessIdentity{},fmt.Errorf("invalid PID") }
 boot,err:=os.ReadFile("/proc/sys/kernel/random/boot_id")
 if err!=nil{return HostProcessIdentity{},err}
 raw,err:=os.ReadFile(fmt.Sprintf("/proc/%d/stat",pid))
 if err!=nil{return HostProcessIdentity{},err}
 ticks,err:=parseHostStartTicks(string(raw),pid)
 if err!=nil{return HostProcessIdentity{},err}
 id:=HostProcessIdentity{strings.TrimSpace(string(boot)),pid,ticks}
 if !id.valid(){return HostProcessIdentity{},fmt.Errorf("invalid observed identity")}
 return id,nil
}

// classifyObservedHostProcess is for inventory only. Never use this
// userspace observation as a race-free kernel access grant.
func (s hostIdentitySnapshot) classifyObservedHostProcess(pid uint32) HostSubjectClass {
 id,err:=observeHostProcess(pid)
 if err!=nil{return HostUnknown}
 return s.classify(id)
}

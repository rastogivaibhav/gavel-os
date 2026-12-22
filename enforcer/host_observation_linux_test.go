//go:build linux

package main

import (
 "os"
 "strings"
 "testing"
)

func TestHostObservedIdentity(t *testing.T) {
 pid:=uint32(os.Getpid())
 id,err:=observeHostProcess(pid)
 if err!=nil{t.Fatal(err)}
 s:=newHostIdentitySnapshot(id.BootID,map[HostProcessIdentity]HostSubjectClass{id:HostRegistered})
 if s.classifyObservedHostProcess(pid)!=HostRegistered{t.Fatal("live identity not resolved")}
 if s.classifyObservedHostProcess(0)!=HostUnknown{t.Fatal("invalid PID authorized")}
 stale:=id
 stale.StartTicks++
 s=newHostIdentitySnapshot(id.BootID,map[HostProcessIdentity]HostSubjectClass{stale:HostRegistered})
 if s.classifyObservedHostProcess(pid)!=HostUnknown{t.Fatal("stale identity authorized")}
}

func TestHostStatParsing(t *testing.T) {
 raw:="42 (name ) with spaces) S "+strings.Repeat("0 ",18)+"123 0"
 if ticks,err:=parseHostStartTicks(raw,42);err!=nil||ticks!=123{t.Fatalf("ticks=%d err=%v",ticks,err)}
 for _,bad:=range []string{"", "42 (x) S",strings.Replace(raw,"123","0",1),"43"+raw[2:]}{
  if _,err:=parseHostStartTicks(bad,42);err==nil{t.Fatalf("accepted malformed stat %q",bad)}
 }
}

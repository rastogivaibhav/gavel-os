package main

import "testing"

func TestHostIdentitySnapshot(t *testing.T) {
 id := HostProcessIdentity{"boot-a",42,100}
 service := HostProcessIdentity{"boot-a",43,101}
 restricted := HostProcessIdentity{"boot-a",44,102}
 records := map[HostProcessIdentity]HostSubjectClass{id:HostRegistered,service:HostTrustedService,restricted:HostRestricted}
 s := newHostIdentitySnapshot("boot-a",records)
 records[id] = HostRestricted
 rule := HostResourceRule{Registered:true,TrustedService:true}
 for _, tc := range []struct{id HostProcessIdentity; want bool}{
  {id,true},{service,true},{restricted,false},
  {HostProcessIdentity{"boot-a",42,200},false},
  {HostProcessIdentity{"boot-b",42,100},false},
  {HostProcessIdentity{"boot-a",99,100},false},
  {HostProcessIdentity{},false},
 } {
  if got := s.allows(tc.id,rule,true); got != tc.want { t.Fatalf("identity %+v: got %t want %t",tc.id,got,tc.want) }
 }
 if s.allows(id,HostResourceRule{},true) || s.allows(id,rule,false) { t.Fatal("registered identity bypassed policy") }
}

func TestHostIdentitySnapshotAmbiguousPID(t *testing.T) {
 old := HostProcessIdentity{"boot-a",42,100}
 current := HostProcessIdentity{"boot-a",42,200}
 benign := HostProcessIdentity{"boot-a",43,300}
 rule := HostResourceRule{Registered:true,TrustedService:true}
 for i := 0; i < 32; i++ {
  s := newHostIdentitySnapshot("boot-a",map[HostProcessIdentity]HostSubjectClass{
   old:HostTrustedService,current:HostRegistered,benign:HostTrustedService,
  })
  if s.allows(old,rule,true) || s.allows(current,rule,true) {
   t.Fatal("ambiguous PID granted authority")
  }
  if !s.allows(benign,rule,false) { t.Fatal("unrelated trusted service denied") }
 }
}

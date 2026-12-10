package main

import "testing"

func TestHostResourcePolicyPrecedence(t *testing.T) {
 for _, registered := range []bool{false,true} {
  for _, trusted := range []bool{false,true} {
   for _, individual := range []bool{false,true} {
    rule := HostResourceRule{Registered:registered, TrustedService:trusted}
    for _, tc := range []struct{class HostSubjectClass; want bool}{
     {HostUnknown,false}, {HostRestricted,false}, {HostSubjectClass(255),false},
     {HostRegistered,registered && individual}, {HostTrustedService,trusted},
    } {
     if got := hostResourceAllowed(rule,tc.class,individual); got != tc.want {
      t.Fatalf("rule=%+v class=%d individual=%t got=%t want=%t",rule,tc.class,individual,got,tc.want)
     }
    }
   }
  }
 }
}

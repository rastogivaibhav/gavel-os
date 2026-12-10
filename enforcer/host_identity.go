package main

// HostProcessIdentity identifies a process instance within a host boot.
// Values must originate from trusted host observation, not agent requests.
// StartTicks alone is not sufficient across boots or PID namespaces.
type HostProcessIdentity struct {
 BootID string
 HostPID uint32
 StartTicks uint64
}

func (id HostProcessIdentity) valid() bool {
 return id.BootID != "" && id.HostPID != 0 && id.StartTicks != 0
}

// hostIdentitySnapshot is an immutable copy of trusted enrollment records.
// It is a decision-plane primitive, not a kernel identity attestation.
type hostIdentitySnapshot struct {
 bootID string
 subjects map[HostProcessIdentity]HostSubjectClass
}

func newHostIdentitySnapshot(bootID string, records map[HostProcessIdentity]HostSubjectClass) hostIdentitySnapshot {
 s := hostIdentitySnapshot{bootID:bootID, subjects:make(map[HostProcessIdentity]HostSubjectClass)}
 for id, class := range records {
  if id.valid() && id.BootID == bootID {
   switch class {
   case HostRegistered, HostTrustedService, HostRestricted:
    s.subjects[id] = class
   }
  }
 }
 return s
}

func (s hostIdentitySnapshot) classify(id HostProcessIdentity) HostSubjectClass {
 if !id.valid() || id.BootID != s.bootID { return HostUnknown }
 return s.subjects[id]
}

func (s hostIdentitySnapshot) allows(id HostProcessIdentity, rule HostResourceRule, individualAllowed bool) bool {
 return hostResourceAllowed(rule,s.classify(id),individualAllowed)
}

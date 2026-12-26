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
 // A snapshot cannot establish which instance is live when the same host
 // PID appears with different start times. Deny every conflicting record
 // rather than selecting one by map iteration order.
 seen := make(map[uint32]HostProcessIdentity)
 ambiguous := make(map[uint32]bool)
 for id := range records {
  if !id.valid() || id.BootID != bootID { continue }
  if prior, ok := seen[id.HostPID]; ok && prior != id {
   ambiguous[id.HostPID] = true
  }
  seen[id.HostPID] = id
 }
 for id, class := range records {
  if id.valid() && id.BootID == bootID && !ambiguous[id.HostPID] {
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

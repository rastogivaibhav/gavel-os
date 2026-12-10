package main

// HostSubjectClass is assigned by a trusted host classifier, never by payloads.
type HostSubjectClass uint8

const (
 HostUnknown HostSubjectClass = iota
 HostRegistered
 HostTrustedService
 HostRestricted
)

// HostResourceRule describes one explicitly protected resource operation.
// Missing rules deny; the caller must resolve resource identity at enforcement.
type HostResourceRule struct {
 Registered bool
 TrustedService bool
}

// hostResourceAllowed evaluates a protected operation. Unknown and restricted
// subjects never gain authority through an individual agent policy.
func hostResourceAllowed(rule HostResourceRule, class HostSubjectClass, individualAllowed bool) bool {
 switch class {
 case HostRegistered:
  return rule.Registered && individualAllowed
 case HostTrustedService:
  return rule.TrustedService
 default:
  return false
 }
}

//go:build linux

package main

import (
	"fmt"
	"os"
)

const guardedHostProfileEnv = "GAVEL_AGENT_HOST_PROFILE"
const guardedStrictHostProfile = "strict"
const guardedStrictPolicySchema = "gavel-guarded-policy-v4-strict"

// Strict admission is a composition of existing OS controls, not a new
// isolation engine. The old profile validator retains its local-only contract.
func guardedHostProfile() (bool, error) {
 return guardedHostProfileForComposed(false)
}

// Only the guarded launcher may select the composed branch after capturing
// and validating explicit remote authority. No other caller is relaxed.
func guardedHostProfileForComposed(composed bool) (bool, error) {
	profile, set := os.LookupEnv(guardedHostProfileEnv)
	if !set {
        if composed {return false,fmt.Errorf("composed admission requires strict host profile")}
		return false, nil
	}
	if profile != guardedStrictHostProfile {
		return false, fmt.Errorf("unknown host profile %q", profile)
	}
	if os.Getenv(guardedFilesystemProfileEnv) != "isolated" {
		return false, fmt.Errorf("strict host profile requires isolated filesystem profile")
	}
	if os.Getenv(guardedNetProfileEnv) != "tcp-services" {
		return false, fmt.Errorf("strict host profile requires tcp-services network profile")
	}
	if !composed && (os.Getenv("GAVEL_MACHINE_KEY") != "" || os.Getenv("GAVEL_POLICY_AUTHORITY") == "remote-required") {
		return false, fmt.Errorf("strict host profile currently requires local policy authority")
	}
	return true, nil
}

// Do not copy any supervisor-supplied value, including PATH, HOME, PWD,
// credentials with unknown names or language runtime injection variables.
func strictGuardedEnvironment() []string {
	return []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
}

func guardedLaunchSchema() string {
	if os.Getenv(guardedHostProfileEnv) == guardedStrictHostProfile {
		return guardedStrictPolicySchema
	}
	return guardedPolicySchema
}

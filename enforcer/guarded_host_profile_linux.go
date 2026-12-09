//go:build linux

package main

import (
	"fmt"
	"os"
)

const guardedHostProfileEnv = "GAVEL_AGENT_HOST_PROFILE"
const guardedStrictHostProfile = "strict"
const guardedStrictPolicySchema = "gavel-guarded-policy-v2-strict"

// Strict admission is a composition of existing OS controls, not a new
// isolation engine. Remote TCP allowlists are not supported yet.
func guardedHostProfile() (bool, error) {
	profile, set := os.LookupEnv(guardedHostProfileEnv)
	if !set {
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
	if os.Getenv("GAVEL_MACHINE_KEY") != "" || os.Getenv("GAVEL_POLICY_AUTHORITY") == "remote-required" {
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

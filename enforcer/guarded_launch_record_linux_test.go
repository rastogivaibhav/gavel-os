//go:build linux

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGuardedLaunchRecord(t *testing.T) {
	id := guardedRecoveryReceipt{1, "/sys/fs/cgroup", "gavel-agent-123", 2, 3}
	boot := "12345678-1234-1234-1234-123456789abc"
	record := guardedLaunchRecord{1, boot, id, guardedAggregatePolicySchema, "sha256:"+strings.Repeat("a", 64)}
	raw, err := json.Marshal(record)
	if err != nil { t.Fatal(err) }
	got, err := decodeGuardedLaunchRecord(raw, boot, id)
	if err != nil || got == nil || *got != record { t.Fatalf("matching record: %v", err) }
	for _, schema := range []string{guardedPolicySchema, guardedStrictPolicySchema, guardedAggregatePolicySchema} {
		r := record
		r.Schema = schema
		if err := validateGuardedLaunchRecord(r, boot, id); err != nil { t.Fatal(err) }
	}
	for _, tc := range []struct {
		name string
		change func(*guardedLaunchRecord)
	}{
		{"version", func(r *guardedLaunchRecord) { r.Version++ }},
		{"stale-boot", func(r *guardedLaunchRecord) { r.BootID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa" }},
		{"wrong-parent", func(r *guardedLaunchRecord) { r.Identity.Parent += "/other" }},
		{"wrong-name", func(r *guardedLaunchRecord) { r.Identity.Name = "gavel-agent-456" }},
		{"wrong-device", func(r *guardedLaunchRecord) { r.Identity.Device++ }},
		{"wrong-inode", func(r *guardedLaunchRecord) { r.Identity.Inode++ }},
		{"unknown-schema", func(r *guardedLaunchRecord) { r.Schema = "unknown" }},
		{"missing-digest", func(r *guardedLaunchRecord) { r.Digest = "" }},
		{"malformed-digest", func(r *guardedLaunchRecord) { r.Digest = "sha256:"+strings.Repeat("g", 64) }},
		{"uppercase-digest", func(r *guardedLaunchRecord) { r.Digest = "sha256:"+strings.Repeat("A", 64) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := record
			tc.change(&bad)
			data, err := json.Marshal(bad)
			if err != nil { t.Fatal(err) }
			if _, err := decodeGuardedLaunchRecord(data, boot, id); err == nil { t.Fatal("invalid record accepted") }
		})
	}
	for _, data := range [][]byte{nil, []byte("{"), []byte(strings.Repeat("x", guardedLaunchRecordMax+1)),
		[]byte(strings.Replace(string(raw), "{", "{\"Version\":1,", 1)),
		[]byte(strings.Replace(string(raw), "{", "{\"Unexpected\":1,", 1))} {
		if _, err := decodeGuardedLaunchRecord(data, boot, id); err == nil { t.Fatal("ambiguous or malformed record accepted") }
	}
	root := t.TempDir()
	published, err := publishGuardedLaunchRecordAt(root, record)
	if err != nil || !published { t.Fatalf("publication: %v", err) }
	path := filepath.Join(root, id.Name+guardedLaunchRecordSuffix)
	data, err := os.ReadFile(path)
	if err != nil || string(data) != string(raw) { t.Fatalf("published content: %v", err) }
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 { t.Fatalf("record mode: %v", err) }
	other := record
	other.Digest = "sha256:"+strings.Repeat("b", 64)
	if published, err := publishGuardedLaunchRecordAt(root, other); err == nil || published { t.Fatal("existing record overwritten") }
	data, err = os.ReadFile(path)
	if err != nil || string(data) != string(raw) { t.Fatal("original record changed") }
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 1 { t.Fatalf("residual publication temp file: %v %v", entries, err) }
}

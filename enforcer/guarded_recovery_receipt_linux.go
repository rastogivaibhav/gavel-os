//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const guardedRecoveryReceiptSuffix = ".recovery.json"

// A boot-local trusted receipt is written only AFTER a verified target has
// been killed and observed empty, BEFORE the first pin is removed. It is
// not a security attestation, nor authorization to kill a repopulated group.
type guardedRecoveryReceipt struct {
	Version int
	Parent string
	Name string
	Device uint64
	Inode uint64
}

// Keep the original identity type (and its canonical v1 launch-record
// representation) unchanged. Version 2 journals bind a validated launch
// record; Finalizing is written only after pins and cgroup are absent.
type guardedRecoveryJournal struct {
	guardedRecoveryReceipt
	BootID string `json:",omitempty"`
	Schema string `json:",omitempty"`
	Digest string `json:",omitempty"`
	Finalizing bool `json:",omitempty"`
}

func (j guardedRecoveryJournal) identity() guardedRecoveryReceipt {
	id:=j.guardedRecoveryReceipt
	id.Version=1
	return id
}

func validateGuardedRecoveryJournal(j guardedRecoveryJournal,name string)error{
	id:=j.identity()
	if id.Name!=name||!guardedCgroupName.MatchString(name)||id.Inode==0||!filepath.IsAbs(id.Parent)||filepath.Clean(id.Parent)!=id.Parent{
		return fmt.Errorf("invalid recovery receipt identity")
	}
	switch j.Version{
	case 1:
		if j.BootID!=""||j.Schema!=""||j.Digest!=""||j.Finalizing{return fmt.Errorf("legacy receipt contains binding fields")}
	case 2:
		record:=guardedLaunchRecord{1,j.BootID,id,j.Schema,j.Digest}
		if err:=validateGuardedLaunchRecord(record,j.BootID,id);err!=nil{return err}
	default:return fmt.Errorf("unknown recovery receipt version")
	}
	return nil
}

func decodeGuardedRecoveryJournal(data []byte,name string)(*guardedRecoveryJournal,error){
	var j guardedRecoveryJournal
	if len(data)==0||len(data)>4096{return nil,fmt.Errorf("invalid recovery receipt length")}
	if err:=json.Unmarshal(data,&j);err!=nil{return nil,err}
	canonical,err:=json.Marshal(j)
	if err!=nil||!bytes.Equal(data,canonical){return nil,fmt.Errorf("noncanonical recovery receipt")}
	if err:=validateGuardedRecoveryJournal(j,name);err!=nil{return nil,err}
	return &j,nil
}

func newGuardedRecoveryJournal(id guardedRecoveryReceipt,record *guardedLaunchRecord)(guardedRecoveryJournal,error){
	j:=guardedRecoveryJournal{guardedRecoveryReceipt:id}
	if record!=nil{
		if err:=validateGuardedLaunchRecord(*record,record.BootID,id);err!=nil{return j,err}
		j.Version=2
		j.BootID,j.Schema,j.Digest=record.BootID,record.Schema,record.Digest
	}
	return j,validateGuardedRecoveryJournal(j,id.Name)
}

// Never use a journal or launch record to attribute a live workload.
// Missing bound evidence is only expected after the durable finalizing
// transition, which is legal solely when both pins and cgroup are gone.
func verifyGuardedRecoveryBinding(j guardedRecoveryJournal,record *guardedLaunchRecord,bootID string,artifactsGone bool)error{
	if err:=validateGuardedRecoveryJournal(j,j.Name);err!=nil{return err}
	if j.Version==1{return nil}
	if j.BootID!=bootID{return fmt.Errorf("recovery receipt boot mismatch")}
	if j.Finalizing&&!artifactsGone{return fmt.Errorf("finalizing receipt has residual cgroup or pins")}
	if record==nil{
		if j.Finalizing&&artifactsGone{return nil}
		return fmt.Errorf("bound launch provenance missing")
	}
	if err:=validateGuardedLaunchRecord(*record,bootID,j.identity());err!=nil{return err}
	if record.Schema!=j.Schema||record.Digest!=j.Digest{return fmt.Errorf("bound launch provenance mismatch")}
	return nil
}

func readGuardedRecoveryBinding(j guardedRecoveryJournal,artifactsGone bool)(*guardedLaunchRecord,error){
	if j.Version==1{return nil,nil}
	boot,err:=currentGuardedBootIdentity(j.Parent);if err!=nil{return nil,err}
	record,err:=readGuardedLaunchRecord(j.identity());if err!=nil{return nil,err}
	if err:=verifyGuardedRecoveryBinding(j,record,boot.BootID,artifactsGone);err!=nil{return nil,err}
	return record,nil
}

// This is called only after the caller has removed the cgroup or observed
// it absent and no pins remain. Recheck those facts before changing phase.
func finishGuardedRecoveryJournal(j guardedRecoveryJournal,checkpoint func(string))error{
	base,err:=guardedPinPath(j.Name);if err!=nil{return err}
	for _,path:=range append([]string{filepath.Join(j.Parent,j.Name)},guardedRecoveryPinPaths(base)...){
		if _,err:=os.Lstat(path);!os.IsNotExist(err){return fmt.Errorf("recovery cleanup artifact not absent: %s (%v)",path,err)}
	}
	if j.Version==1{
		log.Printf("guarded_recovery_provenance name=%s state=unbound",j.Name)
		if err:=clearGuardedLaunchRecord(j.identity(),nil);err!=nil{return err}
		return clearGuardedRecoveryReceipt(j.Name)
	}
	record,err:=readGuardedRecoveryBinding(j,true);if err!=nil{return err}
	if !j.Finalizing{
		j.Finalizing=true
		if err:=writeGuardedRecoveryJournal(j);err!=nil{return err}
	}
	if checkpoint!=nil{checkpoint("provenance-finalizing")}
	if record!=nil{
		if err:=clearGuardedLaunchRecord(j.identity(),record);err!=nil{return err}
		log.Printf("guarded_recovery_provenance name=%s state=matched-and-removed",j.Name)
	}else{
		// We are resuming after the already-authorized removal boundary;
		// do not claim a fresh comparison to evidence that no longer exists.
		log.Printf("guarded_recovery_provenance name=%s state=finalizing-record-absent",j.Name)
	}
	if checkpoint!=nil{checkpoint("launch-record-removed")}
	return clearGuardedRecoveryReceipt(j.Name)
}

func guardedRecoveryPinPaths(base string)[]string{
	paths:=make([]string,0,len(guardedNetworkPinSuffixes))
	for _,suffix:=range guardedNetworkPinSuffixes{paths=append(paths,base+suffix)}
	return paths
}

func guardedRecoveryIdentity(parent, name string) (guardedRecoveryReceipt, error) {
	var id guardedRecoveryReceipt
	if _, err := guardedPinPath(name); err != nil { return id, err }
	if err := validateGuardedCgroup(filepath.Join(parent, name)); err != nil { return id, err }
	info, err := os.Stat(filepath.Join(parent, name))
	if err != nil { return id, err }
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Ino == 0 { return id, fmt.Errorf("cannot establish cgroup kernel identity") }
	return guardedRecoveryReceipt{1, parent, name, uint64(st.Dev), st.Ino}, nil
}

func recoveryReceiptPath(name string) string {
	return filepath.Join(guardedLifecycleRoot, name+guardedRecoveryReceiptSuffix)
}

func readGuardedRecoveryReceipt(name string) (*guardedRecoveryJournal, error) {
	if _, err := guardedPinPath(name); err != nil { return nil, err }
	path := recoveryReceiptPath(name)
	info, err := os.Lstat(path)
	if os.IsNotExist(err) { return nil, nil }
	if err != nil { return nil, err }
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || st.Nlink != 1 || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 4096 {
		return nil, fmt.Errorf("invalid recovery receipt inode")
	}
	data, err := os.ReadFile(path)
	if err != nil { return nil, err }
	return decodeGuardedRecoveryJournal(data,name)
}

func syncRecoveryDirectory() error {
	d, err := os.Open(guardedLifecycleRoot)
	if err != nil { return err }
	defer d.Close()
	return d.Sync()
}

// Caller holds the lifecycle lease; the trusted root-only directory is
// validated by lease acquisition. Rename makes publication atomic.
func writeGuardedRecoveryReceipt(id guardedRecoveryReceipt) error {
	return writeGuardedRecoveryJournal(guardedRecoveryJournal{guardedRecoveryReceipt:id})
}

func writeGuardedRecoveryJournal(j guardedRecoveryJournal) error {
	if err:=validateGuardedRecoveryJournal(j,j.Name);err!=nil{return err}
	data, err := json.Marshal(j)
	if err != nil { return err }
	f, err := os.CreateTemp(guardedLifecycleRoot, ".recovery-tmp-")
	if err != nil { return err }
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err := f.Write(data); err != nil { return err }
	if err := f.Sync(); err != nil { return err }
	if err := f.Close(); err != nil { return err }
	if err := os.Rename(f.Name(), recoveryReceiptPath(j.Name)); err != nil { return err }
	return syncRecoveryDirectory()
}

func clearGuardedRecoveryReceipt(name string) error {
	if err := os.Remove(recoveryReceiptPath(name)); err != nil && !os.IsNotExist(err) { return err }
	return syncRecoveryDirectory()
}

// Both manual and automatic recovery share this path, holding the same
// lease. At least one matching pin is required for initial attribution;
// no-pin recovery is allowed only with the trusted empty-state receipt.
func recoverGuardedCandidateLocked(parent, name string) (string, error) {
	return recoverGuardedCandidateWithCheckpoint(parent, name, nil)
}

// The internal observer is used only by the isolated test binary; there is
// no command-line or environment option enabling interruption in production.
func recoverGuardedCandidateWithCheckpoint(parent, name string, checkpoint func(string)) (string, error) {
	base, err := guardedPinPath(name)
	if err != nil { return "", err }
	receipt, err := readGuardedRecoveryReceipt(name)
	if err != nil { return "", err }
	if receipt != nil && receipt.Parent != parent { return "", fmt.Errorf("recovery receipt parent mismatch") }
	present := false
	for _, suffix := range guardedNetworkPinSuffixes {
		if _, err := os.Lstat(base+suffix); err == nil { present = true } else if !os.IsNotExist(err) { return "", err }
	}
	cg := filepath.Join(parent, name)
	if !present && receipt == nil {
		if _, err := os.Lstat(cg); os.IsNotExist(err) { return "gone", nil }
		return "", fmt.Errorf("no pins or recovery receipt; cannot attribute cgroup")
	}
	if _, err := os.Lstat(cg); os.IsNotExist(err) && !present && receipt != nil {
		if err := finishGuardedRecoveryJournal(*receipt,checkpoint); err != nil { return "", err }
		return "gone", nil
	}
	id, count, err := inspectGuardedRecoveryTarget(parent, name)
	if err != nil { return "", err }
	if receipt != nil {
		if receipt.identity() != id { return "", fmt.Errorf("recovery receipt cgroup identity mismatch") }
		if _,err:=readGuardedRecoveryBinding(*receipt,false);err!=nil{return "",err}
		// A previously empty cgroup must still be empty. Unexpected
		// repopulation is a trusted-host incident; retain remaining links.
		if err := waitProtectedCgroupEmpty(cg, 0); err != nil {
			return "", fmt.Errorf("interrupted recovery target not empty; retain pins: %w", err)
		}
	} else {
		if count == 0 { return "", fmt.Errorf("no matching kernel pin; cannot attribute target") }
		if count != len(guardedNetworkPinSuffixes) {
			log.Printf("SECURITY CRITICAL: %s has only %d/%d matching pins; prior protection incomplete; terminating verified orphan", name, count, len(guardedNetworkPinSuffixes))
		}
		if err := killProtectedCgroup(cg); err != nil { return "", fmt.Errorf("cannot kill protected cgroup: %w", err) }
		if err := waitProtectedCgroupEmpty(cg, 5*time.Second); err != nil { return "", fmt.Errorf("protected cgroup not empty; retain pins: %w", err) }
		// Attribution and termination came from the actual kernel pins.
		// A missing or malformed launch record is unbound, not authority.
		record,recordErr:=readGuardedLaunchRecord(id)
		if recordErr!=nil{
			log.Printf("SECURITY WARNING: unbound launch provenance for %s: %v",name,recordErr)
			record=nil
		}
		j,err:=newGuardedRecoveryJournal(id,record);if err!=nil{return "",err}
		if err:=writeGuardedRecoveryJournal(j);err!=nil{return "",fmt.Errorf("cannot journal empty target; retain pins: %w",err)}
		receipt=&j
	}
	if checkpoint != nil { checkpoint("receipt") }
	// Recheck emptiness and identity before removing the first/next pin.
	current, _, err := inspectGuardedRecoveryTarget(parent, name)
	if err != nil { return "", err }
	if current != id { return "", fmt.Errorf("recovery target changed") }
	if err := waitProtectedCgroupEmpty(cg, 0); err != nil { return "", err }
	if _,err:=readGuardedRecoveryBinding(*receipt,false);err!=nil{return "",err}
	if err := unpinGuardedEnforcerWithCheckpoint(name, checkpoint); err != nil { return "", err }
	if checkpoint != nil { checkpoint("all-unpinned") }
	if err := os.Remove(cg); err != nil { return "", err }
	if checkpoint != nil { checkpoint("cgroup-removed") }
	if err := finishGuardedRecoveryJournal(*receipt,checkpoint); err != nil { return "", err }
	return "recovered", nil
}

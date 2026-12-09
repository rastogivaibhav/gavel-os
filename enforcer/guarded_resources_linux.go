//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const (
	guardedCPUBudgetEnv = "GAVEL_AGENT_CPU_MILLICORES"
	guardedMemoryBudgetEnv = "GAVEL_AGENT_MEMORY_BYTES"
	guardedPidsBudgetEnv = "GAVEL_AGENT_PIDS_MAX"
	guardedCPUPeriod = uint64(100000)
)

// The trusted operator must size each workload and aggregate budgets for the
// host. These are per-cgroup ceilings, not host-wide capacity reservations.
type guardedResourceBudget struct {
	CPUMillicores uint64
	MemoryBytes uint64
	PidsMax uint64
	StorageRoot string
	StorageBytes uint64
	StorageInodes uint64
}

func guardedResourceBudgetFromEnv(strict bool) (*guardedResourceBudget, error) {
	for _, key := range []string{guardedCPUBudgetEnv, guardedMemoryBudgetEnv, guardedPidsBudgetEnv, guardedStorageRootEnv, guardedStorageBytesEnv, guardedStorageInodesEnv} {
		if _, set := os.LookupEnv(key); set && !strict {
			return nil, fmt.Errorf("%s requires strict host profile", key)
		}
	}
	if !strict {
		return nil, nil
	}
	read := func(key string, min, max uint64) (uint64, error) {
		raw, set := os.LookupEnv(key)
		value, err := strconv.ParseUint(raw, 10, 64)
		if !set || err != nil || strconv.FormatUint(value, 10) != raw || value < min || value > max {
			return 0, fmt.Errorf("%s requires an explicit decimal integer in %d..%d", key, min, max)
		}
		return value, nil
	}
	cpu, err := read(guardedCPUBudgetEnv, 10, 100000)
	if err != nil { return nil, err }
	mem, err := read(guardedMemoryBudgetEnv, 32<<20, 1<<40)
	if err != nil { return nil, err }
	if mem % uint64(os.Getpagesize()) != 0 {
		return nil, fmt.Errorf("%s must be aligned to host page size", guardedMemoryBudgetEnv)
	}
	pids, err := read(guardedPidsBudgetEnv, 1, 32768)
	if err != nil { return nil, err }
	root := os.Getenv(guardedStorageRootEnv)
	if !storagePathValid(root) { return nil,fmt.Errorf("invalid %s",guardedStorageRootEnv) }
	storage,err:=read(guardedStorageBytesEnv,1<<20,mem/2)
	if err!=nil{return nil,err}
	if storage%uint64(os.Getpagesize())!=0{return nil,fmt.Errorf("storage budget must be page aligned")}
	inodes,err:=read(guardedStorageInodesEnv,16,65536)
	if err!=nil{return nil,err}
	return &guardedResourceBudget{CPUMillicores:cpu, MemoryBytes:mem, PidsMax:pids, StorageRoot:root, StorageBytes:storage, StorageInodes:inodes}, nil
}

type guardedLimit struct { name, value string }

func (b guardedResourceBudget) limits() []guardedLimit {
	return []guardedLimit{
		{"cpu.max", fmt.Sprintf("%d %d", b.CPUMillicores*guardedCPUPeriod/1000, guardedCPUPeriod)},
		{"memory.max", strconv.FormatUint(b.MemoryBytes,10)},
		{"memory.swap.max", "0"},
		{"memory.oom.group", "1"},
		{"pids.max", strconv.FormatUint(b.PidsMax,10)},
	}
}

// Control files are inside a newly created trusted cgroup. Never create
// regular files, change the parent hierarchy, or enable controllers globally.
func guardedLimitFile(cg, name string) (string,error) {
	path := filepath.Join(cg,name)
	info, err := os.Lstat(path)
	if err != nil { return "",err }
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return "",fmt.Errorf("untrusted cgroup control %s", name)
	}
	return path,nil
}

func guardedResourceLimits(cg string, b *guardedResourceBudget) ([]guardedLimit,error) {
	if b == nil { return nil,fmt.Errorf("missing resource budget") }
	if err := validateGuardedCgroup(cg); err != nil { return nil,err }
	limits := b.limits()
	// cpu.max.burst is optional on older supported kernels. If exposed,
	// explicitly disable it and verify the effective value.
	if _,err := os.Lstat(filepath.Join(cg,"cpu.max.burst")); err == nil {
		limits = append(limits,guardedLimit{"cpu.max.burst","0"})
	} else if !os.IsNotExist(err) { return nil,err }
	return limits,nil
}

func applyGuardedResourceBudget(cg string,b *guardedResourceBudget) error {
	limits,err := guardedResourceLimits(cg,b)
	if err != nil { return err }
	// Check every required control before changing any of them.
	for _,limit := range limits {
		if _,err := guardedLimitFile(cg,limit.name);err!=nil{return fmt.Errorf("required controller %s: %w",limit.name,err)}
	}
	for _,limit := range limits {
		path,err:=guardedLimitFile(cg,limit.name)
		if err!=nil{return err}
		f,err:=os.OpenFile(path,os.O_WRONLY,0)
		if err!=nil{return fmt.Errorf("open %s: %w",limit.name,err)}
		n,writeErr:=f.WriteString(limit.value)
		closeErr:=f.Close()
		if writeErr!=nil||closeErr!=nil||n!=len(limit.value){return fmt.Errorf("write %s: %d bytes, %v / %v",limit.name,n,writeErr,closeErr)}
	}
	return verifyGuardedResourceBudget(cg,b)
}

func verifyGuardedResourceBudget(cg string,b *guardedResourceBudget) error {
	limits,err:=guardedResourceLimits(cg,b)
	if err!=nil{return err}
	for _,limit:=range limits {
		path,err:=guardedLimitFile(cg,limit.name)
		if err!=nil{return fmt.Errorf("required controller %s: %w",limit.name,err)}
		raw,err:=os.ReadFile(path)
		if err!=nil{return fmt.Errorf("read %s: %w",limit.name,err)}
		if strings.Join(strings.Fields(string(raw))," ")!=limit.value {
			return fmt.Errorf("kernel readback mismatch for %s",limit.name)
		}
	}
	return nil
}

// Kernel accounting is diagnostic evidence, not a guarantee that all host
// resources are charged to this cgroup. Call after empty, before removal.
func guardedResourceCounters(cg string) (string,error) {
	fields := []struct{name,key string}{
		{"cpu.stat","usage_usec"},{"cpu.stat","nr_throttled"},
		{"memory.events","oom_kill"},{"pids.events","max"},
	}
	var out []string
	for _,field:=range fields {
		path,err:=guardedLimitFile(cg,field.name)
		if err!=nil{return "",err}
		raw,err:=os.ReadFile(path)
		if err!=nil{return "",err}
		found:=false
		for _,line:=range strings.Split(string(raw),"\n"){
			parts:=strings.Fields(line)
			if len(parts)==2&&parts[0]==field.key {
				value,err:=strconv.ParseUint(parts[1],10,64)
				if err!=nil{return "",err}
				out=append(out,fmt.Sprintf("%s.%s=%d",field.name,field.key,value))
				found=true;break
			}
		}
		if !found{return "",fmt.Errorf("counter missing: %s.%s",field.name,field.key)}
	}
	return strings.Join(out," "),nil
}

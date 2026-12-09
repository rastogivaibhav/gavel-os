//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	guardedStorageRootEnv = "GAVEL_AGENT_STORAGE_ROOT"
	guardedStorageBytesEnv = "GAVEL_AGENT_STORAGE_BYTES"
	guardedStorageInodesEnv = "GAVEL_AGENT_STORAGE_INODES"
)

func storagePathValid(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path)==path && path!="/" &&
		!strings.ContainsAny(path," \\:\t\r\n\x00") && isolatedFilesystemPathAllowed(path)
}

func hasMountOption(options, key string) bool {
	for _,option:=range strings.Split(options,","){if option==key{return true}}
	return false
}

// Parse the trusted supervisor's mount namespace. Require an exact full-root
// mount, not a directory on another filesystem, and reject nested mounts or
// other visible aliases of its device. Host root and mount layout are trusted.
func validateStorageMountInfo(raw,root string) error {
	var device string
	var all [][]string
	for _,line:=range strings.Split(raw,"\n"){
		if line==""{continue}
		f:=strings.Fields(line)
		if len(f)<10{return fmt.Errorf("malformed mountinfo")}
		all=append(all,f)
		if f[4]!=root{continue}
		if device!=""{return fmt.Errorf("stacked workspace mounts")}
		i:=6
		for i<len(f)&&f[i]!="-"{i++}
		if i+3>=len(f)||f[3]!="/"||f[i+1]!="tmpfs"{return fmt.Errorf("storage requires dedicated tmpfs root")}
		for _,option:=range []string{"rw","nosuid","nodev","noexec"}{
			if !hasMountOption(f[5],option){return fmt.Errorf("storage mount missing %s",option)}
		}
		if !hasMountOption(f[i+3],"noswap"){return fmt.Errorf("storage mount requires noswap")}
		device=f[2]
	}
	if device==""{return fmt.Errorf("storage root is not a mountpoint")}
	for _,f:=range all{
		if f[4]==root{continue}
		if f[2]==device||strings.HasPrefix(f[4],root+"/"){return fmt.Errorf("storage mount has alias or nested mount")}
	}
	return nil
}

func verifyGuardedStorage(b *guardedResourceBudget,uid,gid uint32,fsArgs []string) error {
	if b==nil||!storagePathValid(b.StorageRoot){return fmt.Errorf("invalid storage budget")}
	if err:=validateTrustedDirectoryChain(b.StorageRoot);err!=nil{return fmt.Errorf("storage root: %w",err)}
	work:=filepath.Join(b.StorageRoot,"work")
	info,err:=os.Lstat(work)
	if err!=nil{return err}
	owner,ok:=info.Sys().(*syscall.Stat_t)
	if !ok||!info.IsDir()||info.Mode().Perm()!=0700||owner.Uid!=uid||owner.Gid!=gid{
		return fmt.Errorf("storage work directory must be dedicated UID/GID, mode 0700")
	}
	mounts,err:=os.ReadFile("/proc/self/mountinfo")
	if err!=nil{return err}
	if err:=validateStorageMountInfo(string(mounts),b.StorageRoot);err!=nil{return err}
	var stat unix.Statfs_t
	if err:=unix.Statfs(b.StorageRoot,&stat);err!=nil{return err}
	if stat.Type!=unix.TMPFS_MAGIC||stat.Bsize<=0||stat.Blocks==0||
		b.StorageBytes%uint64(stat.Bsize)!=0||stat.Blocks!=b.StorageBytes/uint64(stat.Bsize)||
		stat.Files==0||stat.Files!=b.StorageInodes{
		return fmt.Errorf("storage kernel capacity or inode readback mismatch")
	}
	// Examine the exact compiled Landlock rule list, not a second parse of
	// user input. Only the dedicated work tree may receive mutation rights.
	writable:=0
	for i:=2;i<len(fsArgs);i+=2{
		if i+1>=len(fsArgs)||fsArgs[i]!="--landlock-rule"{return fmt.Errorf("invalid compiled filesystem policy")}
		parts:=strings.Split(fsArgs[i+1],":")
		if len(parts)!=3||parts[0]!="path-beneath"{return fmt.Errorf("invalid compiled filesystem rule")}
		for _,right:=range strings.Split(parts[1],","){
			switch right{
			case "read-file","read-dir","execute":
			default:
				if parts[2]!=work{return fmt.Errorf("writable policy must be confined to dedicated storage work directory")}
				writable++
			}
		}
	}
	if writable==0{return fmt.Errorf("strict storage requires explicit writable work directory")}
	return nil
}

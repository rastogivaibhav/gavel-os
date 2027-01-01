//go:build linux

package main

import (
 "fmt"
 "os"
 "strings"

 "golang.org/x/sys/unix"
)

// createProtectedHostFile creates a new empty resource in an operator-owned
// directory. It never modifies an existing object. The caller owns the
// returned descriptor and must populate it only after successful readback.
// Trusted ancestors, mount layout and privileged operators are prerequisites.
func createProtectedHostFile(dirFD int, name string) (*os.File,error) {
 if name=="" || name=="." || name==".." || strings.ContainsAny(name,"/\x00") {
  return nil,fmt.Errorf("protected resource requires a single filename")
 }
 if os.Geteuid()!=0 {return nil,fmt.Errorf("protected resource creation requires root")}
 var st unix.Stat_t
 if err:=unix.Fstat(dirFD,&st);err!=nil{return nil,err}
 if st.Mode&unix.S_IFMT!=unix.S_IFDIR || st.Uid!=0 || st.Mode&0022!=0 {
  return nil,fmt.Errorf("protected resource parent must be root-owned and not group/world writable")
 }
 fd,err:=unix.Openat(dirFD,name,unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_RDWR,0600)
 if err!=nil{return nil,err}
 if err=unix.Fchmod(fd,0600);err==nil{err=verifyProtectedHostFile(fd)}
 if err!=nil {
  unix.Close(fd)
  // Leave the empty object in place rather than unlinking a potentially
  // replaced name. Operator intervention is required after failure.
  return nil,err
 }
 return os.NewFile(uintptr(fd),name),nil
}

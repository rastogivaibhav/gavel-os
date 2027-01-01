//go:build linux

// A short-lived synthetic UTS namespace fixture for authorized disposable CI.
// No hostname changes, mounts, mapping writes or privileged operations
// except one local UTS creation and a setns attempt back to its own original.
package main

import (
 "fmt"
 "os"
 "runtime"
 "strings"

 "golang.org/x/sys/unix"
)

func main(){
 if len(os.Args)!=2||os.Args[1]!="gavel-setns-fixture"{os.Exit(2)}
 runtime.LockOSThread()
 // Exit the whole disposable process without reusing a changed thread.
 defer os.Exit(0)
 fail:=func(err error){fmt.Fprintln(os.Stderr,err);os.Exit(1)}
 if os.Geteuid()!=0{fail(fmt.Errorf("fixture requires root"))}
 cg,err:=os.ReadFile("/proc/self/cgroup");if err!=nil{fail(err)}
 status,err:=os.ReadFile("/proc/thread-self/status");if err!=nil{fail(err)}
 cap:=""
 for _,line:=range strings.Split(string(status),"\n"){if strings.HasPrefix(line,"CapEff:"){cap=strings.TrimSpace(strings.TrimPrefix(line,"CapEff:"))}}
 if cap==""{fail(fmt.Errorf("capabilities unavailable"))}
 const path="/proc/thread-self/ns/uts"
 fd,err:=unix.Open(path,unix.O_RDONLY|unix.O_CLOEXEC,0);if err!=nil{fail(err)}
 defer unix.Close(fd)
 var before,created,after unix.Stat_t
 if err:=unix.Fstat(fd,&before);err!=nil{fail(err)}
 if err:=unix.Unshare(unix.CLONE_NEWUTS);err!=nil{fail(err)}
 if err:=unix.Stat(path,&created);err!=nil||created.Ino==before.Ino&&created.Dev==before.Dev{fail(fmt.Errorf("UTS fixture creation: %v",err))}
 err=unix.Setns(fd,unix.CLONE_NEWUTS)
 errno:=unix.Errno(0)
 if err!=nil{v,ok:=err.(unix.Errno);if !ok{fail(err)};errno=v}
 if err:=unix.Stat(path,&after);err!=nil{fail(err)}
 fmt.Printf("SETNS_RESULT abi=%s uid=0 capeff=%s errno=%d before=%d:%d created=%d:%d after=%d:%d placement=%s\n",runtime.GOARCH,cap,errno,before.Dev,before.Ino,created.Dev,created.Ino,after.Dev,after.Ino,strings.TrimSpace(string(cg)))
}

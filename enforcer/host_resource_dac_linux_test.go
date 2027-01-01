//go:build linux

package main

import (
 "os"
 "os/exec"
 "path/filepath"
 "syscall"
 "testing"
)

// Disposable privileged CI only. Ordinary Linux DAC protects a synthetic
// resource before any discovery or enrollment. This is a mechanism control,
// not evidence that GavelOS installs a host-wide policy.
func TestHostResourceDACBaseline(t *testing.T) {
 if os.Geteuid()!=0 || os.Getenv("GAVEL_TEST_HOST_DAC")!="1" {
  t.Skip("requires explicitly authorized disposable privileged test")
 }
 dir,err:=os.MkdirTemp("","gavel-host-dac-")
 if err!=nil{t.Fatal(err)}
 defer os.RemoveAll(dir)
 if err=os.Chmod(dir,0755);err!=nil{t.Fatal(err)}
 path:=filepath.Join(dir,"protected")
 if err=os.WriteFile(path,[]byte("synthetic"),0600);err!=nil{t.Fatal(err)}
 run:=func(uid uint32) ([]byte,error) {
  cmd:=exec.Command("/bin/cat",path)
  cmd.SysProcAttr=&syscall.SysProcAttr{Credential:&syscall.Credential{Uid:uid,Gid:uid,Groups:[]uint32{}}}
  return cmd.CombinedOutput()
 }
 if out,err:=run(0);err!=nil||string(out)!="synthetic"{t.Fatalf("trusted control: %q %v",out,err)}
 if out,err:=run(65534);err==nil{t.Fatalf("unknown workload read protected data: %q",out)}
 // Verify the denied workload cannot modify the protected resource either.
 write:=func() error {
  cmd:=exec.Command("/bin/sh","-c",`printf changed > "$1"`,"sh",path)
  cmd.SysProcAttr=&syscall.SysProcAttr{Credential:&syscall.Credential{Uid:65534,Gid:65534,Groups:[]uint32{}}}
  return cmd.Run()
 }
 if err:=write();err==nil{t.Fatal("unknown workload modified protected resource")}
 if data,err:=os.ReadFile(path);err!=nil||string(data)!="synthetic"{t.Fatalf("protected sentinel changed: %q %v",data,err)}
 if err=os.Chmod(path,0644);err!=nil{t.Fatal(err)}
 if out,err:=run(65534);err!=nil||string(out)!="synthetic"{t.Fatalf("unprotected positive control: %q %v",out,err)}
 if err=os.Chmod(path,0666);err!=nil{t.Fatal(err)}
 if err=write();err!=nil{t.Fatalf("unprotected write control: %v",err)}
 if data,err:=os.ReadFile(path);err!=nil||string(data)!="changed"{t.Fatalf("write control did not change sentinel: %q %v",data,err)}
}

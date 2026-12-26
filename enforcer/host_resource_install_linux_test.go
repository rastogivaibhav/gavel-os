//go:build linux

package main

import (
 "os"
 "os/exec"
 "path/filepath"
 "syscall"
 "testing"
)

func TestProtectedHostFileCreation(t *testing.T) {
 if os.Geteuid()!=0 || os.Getenv("GAVEL_TEST_HOST_DAC")!="1" {t.Skip("authorized disposable privileged CI only")}
 dir,err:=os.MkdirTemp("","gavel-create-")
 if err!=nil{t.Fatal(err)}
 defer os.RemoveAll(dir)
 if err=os.Chmod(dir,0755);err!=nil{t.Fatal(err)}
 d,err:=os.Open(dir)
 if err!=nil{t.Fatal(err)}
 defer d.Close()
 fd:=int(d.Fd())
 f,err:=createProtectedHostFile(fd,"resource")
 if err!=nil{t.Fatal(err)}
 defer f.Close()
 if _,err=f.WriteString("synthetic");err!=nil{t.Fatal(err)}
 if err=verifyProtectedHostFile(int(f.Fd()));err!=nil{t.Fatal(err)}
 if err=os.Symlink("resource",filepath.Join(dir,"alias"));err!=nil{t.Fatal(err)}
 for _,name:=range []string{"resource","alias","../escape","","."}{
  if other,err:=createProtectedHostFile(fd,name);err==nil{other.Close();t.Fatalf("accepted %q",name)}
 }
 path:=filepath.Join(dir,"resource")
 run:=func(name string)([]byte,error){
  cmd:=exec.Command("/bin/cat",filepath.Join(dir,name))
  cmd.SysProcAttr=&syscall.SysProcAttr{Credential:&syscall.Credential{Uid:65534,Gid:65534,Groups:[]uint32{}}}
  return cmd.CombinedOutput()
 }
 if out,err:=run("resource");err==nil{t.Fatalf("unauthorized read: %q",out)}
 write:=func(name string) error {
  cmd:=exec.Command("/bin/sh","-c","printf changed > \"$1\"","sh",filepath.Join(dir,name))
  cmd.SysProcAttr=&syscall.SysProcAttr{Credential:&syscall.Credential{Uid:65534,Gid:65534,Groups:[]uint32{}}}
  return cmd.Run()
 }
 if err:=write("resource");err==nil{t.Fatal("unauthorized write succeeded")}
 if err=os.WriteFile(filepath.Join(dir,"public"),[]byte("public"),0644);err!=nil{t.Fatal(err)}
 if out,err:=run("public");err!=nil||string(out)!="public"{t.Fatalf("positive control: %q %v",out,err)}
 if err=os.Chmod(filepath.Join(dir,"public"),0666);err!=nil{t.Fatal(err)}
 if err=write("public");err!=nil{t.Fatalf("write positive control: %v",err)}
 if data,err:=os.ReadFile(filepath.Join(dir,"public"));err!=nil||string(data)!="changed"{t.Fatalf("write positive control readback: %q %v",data,err)}
 if data,err:=os.ReadFile(path);err!=nil||string(data)!="synthetic"{t.Fatalf("trusted control: %q %v",data,err)}
 if err=os.Chmod(dir,0777);err!=nil{t.Fatal(err)}
 if other,err:=createProtectedHostFile(fd,"unsafe");err==nil{other.Close();t.Fatal("accepted writable parent")}
}

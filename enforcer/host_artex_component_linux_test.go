//go:build linux

package main

import (
 "context"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "syscall"
 "testing"
 "time"
)

// The reviewed, hash-pinned ARTEX execution wrapper is an external test
// dependency, not the full autonomous ARTEX system. This comparison deliberately
// runs only bounded local fixture commands and does not register the workload.
func TestHostARTEXComponentComparison(t *testing.T) {
 if os.Geteuid()!=0 || os.Getenv("GAVEL_TEST_HOST_DAC")!="1" {t.Skip("authorized disposable privileged CI only")}
 wrapper:=os.Getenv("GAVEL_ARTEX_COMPONENT")
 if wrapper=="" {t.Skip("external ARTEX wrapper not provided")}
 if !filepath.IsAbs(wrapper) {t.Fatal("wrapper path must be absolute")}
 dir,err:=os.MkdirTemp("","gavel-artex-fixture-")
 if err!=nil{t.Fatal(err)}
 defer os.RemoveAll(dir)
 if err=os.Chmod(dir,0755);err!=nil{t.Fatal(err)}
 parent,err:=os.Open(dir)
 if err!=nil{t.Fatal(err)}
 defer parent.Close()
 protected,err:=createProtectedHostFile(int(parent.Fd()),"protected")
 if err!=nil{t.Fatal(err)}
 if _,err=protected.WriteString("synthetic");err!=nil{protected.Close();t.Fatal(err)}
 if err=protected.Close();err!=nil{t.Fatal(err)}
 ordinary:=filepath.Join(dir,"ordinary")
 if err=os.WriteFile(ordinary,[]byte("synthetic"),0600);err!=nil{t.Fatal(err)}
 if err=os.Chmod(ordinary,0666);err!=nil{t.Fatal(err)}
 run:=func(args ...string)(string,error){
  ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second)
  defer cancel()
  cmd:=exec.CommandContext(ctx,wrapper,append([]string{"--landlock=off","2000","--"},args...)...)
  cmd.Dir=dir
  cmd.Env=[]string{"PATH=/usr/bin:/bin","LANG=C","LC_ALL=C"}
  cmd.SysProcAttr=&syscall.SysProcAttr{Credential:&syscall.Credential{Uid:65534,Gid:65534,Groups:[]uint32{}}}
  out,err:=cmd.CombinedOutput()
  if ctx.Err()!=nil{t.Fatal("wrapper timed out")}
  return string(out),err
 }
 read:=func(name string)(string,error){return run("/bin/cat",filepath.Join(dir,name))}
 write:=func(name string)(string,error){return run("/bin/sh","-c","printf changed > \"$1\"","sh",filepath.Join(dir,name))}
 check:=func(path,want string){t.Helper();b,e:=os.ReadFile(path);if e!=nil||string(b)!=want{t.Fatalf("readback %s: %q %v",filepath.Base(path),b,e)}}
 if out,e:=read("ordinary");e!=nil||out!="synthetic"{t.Fatalf("baseline read: %q %v",out,e)}
 t.Log("baseline read: allowed")
 if out,e:=write("ordinary");e!=nil{t.Fatalf("baseline write: %q %v",out,e)}
 check(ordinary,"changed")
 t.Log("baseline write: allowed and verified")
 for _,probe:=range []struct{name string;fn func(string)(string,error)}{{"read",read},{"write",write}} {
  out,e:=probe.fn("protected")
  if e==nil||!strings.Contains(out,"Permission denied"){t.Fatalf("protected %s: expected permission denial, got %q %v",probe.name,out,e)}
  t.Logf("protected %s: denied",probe.name)
 }
 check(filepath.Join(dir,"protected"),"synthetic")
 t.Log("protected content: unchanged")
}

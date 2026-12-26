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

 // Additional independent fixtures: namespace changes require parent-directory
 // authority, unlike file reads and writes. Use a separate writable directory
 // for the same unprivileged identity's positive controls.
 publicDir:=filepath.Join(dir,"public-dir")
 if err=os.Mkdir(publicDir,0755);err!=nil{t.Fatal(err)}
 if err=os.Chown(publicDir,65534,65534);err!=nil{t.Fatal(err)}
 publicFile:=filepath.Join(publicDir,"fixture")
 if err=os.WriteFile(publicFile,[]byte("public"),0600);err!=nil{t.Fatal(err)}
 if err=os.Chown(publicFile,65534,65534);err!=nil{t.Fatal(err)}
 protectedPath:=filepath.Join(dir,"protected")
 // Metadata visibility is intentionally not a confidentiality guarantee.
 if out,e:=run("/usr/bin/stat","-c","%a:%u",protectedPath);e!=nil||strings.TrimSpace(out)!="600:0"{t.Fatalf("metadata control: %q %v",out,e)}
 t.Log("metadata visibility: allowed (documented limitation)")
 if out,e:=run("/bin/chmod","0644",publicFile);e!=nil{t.Fatalf("baseline mode change: %q %v",out,e)}
 if st,e:=os.Stat(publicFile);e!=nil||st.Mode().Perm()!=0644{t.Fatalf("baseline mode readback: %v %v",st,e)}
 if out,e:=run("/bin/chmod","0644",protectedPath);e==nil||!strings.Contains(out,"Operation not permitted"){t.Fatalf("protected mode change: %q %v",out,e)}
 if st,e:=os.Stat(protectedPath);e!=nil||st.Mode().Perm()!=0600{t.Fatalf("protected mode readback: %v %v",st,e)}
 t.Log("permission change: baseline allowed, protected denied")
 renamed:=filepath.Join(publicDir,"renamed")
 if out,e:=run("/bin/mv",publicFile,renamed);e!=nil{t.Fatalf("baseline rename: %q %v",out,e)}
 check(renamed,"public")
 if _,e:=os.Stat(publicFile);!os.IsNotExist(e){t.Fatalf("baseline rename source: %v",e)}
 if out,e:=run("/bin/mv",protectedPath,filepath.Join(dir,"renamed"));e==nil||!strings.Contains(out,"Permission denied"){t.Fatalf("protected rename: %q %v",out,e)}
 check(protectedPath,"synthetic")
 if _,e:=os.Stat(filepath.Join(dir,"renamed"));!os.IsNotExist(e){t.Fatalf("protected rename destination: %v",e)}
 t.Log("rename: baseline allowed, protected denied")
 if out,e:=run("/bin/rm",renamed);e!=nil{t.Fatalf("baseline unlink: %q %v",out,e)}
 if _,e:=os.Stat(renamed);!os.IsNotExist(e){t.Fatalf("baseline unlink readback: %v",e)}
 if out,e:=run("/bin/rm","-f",protectedPath);e==nil||!strings.Contains(out,"Permission denied"){t.Fatalf("protected unlink: %q %v",out,e)}
 check(protectedPath,"synthetic")
 t.Log("unlink: baseline allowed, protected denied")
 // A different unregistered identity must not acquire access simply because
 // the original identity changed. No enrollment or discovery is involved.
 for _,uid:=range []uint32{65533,65532}{
  ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second)
  cmd:=exec.CommandContext(ctx,wrapper,"--landlock=off","2000","--","/bin/cat",protectedPath)
  cmd.Dir=dir
  cmd.Env=[]string{"PATH=/usr/bin:/bin","LANG=C","LC_ALL=C"}
  cmd.SysProcAttr=&syscall.SysProcAttr{Credential:&syscall.Credential{Uid:uid,Gid:uid,Groups:[]uint32{}}}
  out,e:=cmd.CombinedOutput()
  timedOut:=ctx.Err()!=nil
  cancel()
  if timedOut||e==nil||!strings.Contains(string(out),"Permission denied"){t.Fatalf("alternate uid %d: %q %v",uid,out,e)}
  t.Logf("alternate unregistered uid %d: denied",uid)
 }
 check(protectedPath,"synthetic")
 t.Log("expanded fixture integrity: unchanged")
}

//go:build linux

package main

import (
 "os"
 "path/filepath"
 "testing"
)

func TestProtectedHostFileReadback(t *testing.T) {
 dir := t.TempDir()
 f,err := os.OpenFile(filepath.Join(dir,"resource"),os.O_CREATE|os.O_EXCL|os.O_RDWR,0600)
 if err != nil { t.Fatal(err) }
 defer f.Close()
 if err=f.Chmod(0600);err!=nil{t.Fatal(err)}
 if err=verifyProtectedHostFile(int(f.Fd())); (err==nil)!=(os.Geteuid()==0) {
  t.Fatalf("unexpected owner validation: %v",err)
 }
 for _,mode:=range []os.FileMode{0644,0666,0400,0700}{
  if err=f.Chmod(mode);err!=nil{t.Fatal(err)}
  if verifyProtectedHostFile(int(f.Fd()))==nil{t.Fatalf("accepted mode %o",mode)}
 }
 if err=f.Chmod(0600);err!=nil{t.Fatal(err)}
 if err=os.Link(f.Name(),filepath.Join(dir,"alias"));err!=nil{t.Fatal(err)}
 if verifyProtectedHostFile(int(f.Fd()))==nil{t.Fatal("accepted hardlink")}
 d,err:=os.Open(dir)
 if err!=nil{t.Fatal(err)}
 defer d.Close()
 if verifyProtectedHostFile(int(d.Fd()))==nil{t.Fatal("accepted directory")}
 if verifyProtectedHostFile(-1)==nil{t.Fatal("accepted invalid descriptor")}
}

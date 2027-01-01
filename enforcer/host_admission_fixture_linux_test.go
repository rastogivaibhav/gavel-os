//go:build linux

package main

import (
 "errors"
 "fmt"
 "os/exec"
 "strings"
 "testing"
)

// getent resolves the same NSS databases used by the service manager.
// Only its documented not-found exit status is treated as absence.
func admissionFixtureLookup(db,key string)(string,error){
 cmd:=exec.Command("/usr/bin/getent",db,key)
 raw,err:=cmd.Output()
 if err!=nil{
  var exit *exec.ExitError
  if errors.As(err,&exit)&&exit.ExitCode()==2&&len(raw)==0{return "",nil}
  return "",fmt.Errorf("getent %s %s: %w",db,key,err)
 }
 record:=strings.TrimSpace(string(raw))
 if record==""||strings.ContainsAny(record,"\r\n"){return "",fmt.Errorf("ambiguous or empty NSS record for %s %s",db,key)}
 return record,nil
}

type admissionFixtureLookupFn func(string,string)(string,error)
type admissionFixtureDeleteFn func(string,string)error

// A name collision, numeric ID collision or inconsistent lookup is not
// ownership. Never delete such an identity, even on the disposable VM.
func admissionFixtureIdentityPresent(db,name,id string,lookup admissionFixtureLookupFn)(bool,error){
 if db!="passwd"&&db!="group"{return false,fmt.Errorf("invalid fixture database")}
 byName,err:=lookup(db,name);if err!=nil{return false,err}
 byID,err:=lookup(db,id);if err!=nil{return false,err}
 if byName==""&&byID==""{return false,nil}
 if byName==""||byName!=byID{return false,fmt.Errorf("fixture %s identity collision or inconsistent lookup",db)}
 fields:=strings.Split(byName,":")
 if len(fields)<4||fields[0]!=name||fields[2]!=id{return false,fmt.Errorf("fixture %s identity mismatch",db)}
 if db=="passwd"&&(len(fields)!=7||fields[3]!=id){return false,fmt.Errorf("fixture primary group mismatch")}
 if db=="group"&&(len(fields)!=4||fields[3]!=""){return false,fmt.Errorf("fixture group has unexpected membership")}
 return true,nil
}

func admissionFixtureDelete(db,name string)error{
 var tool string
 switch db{case "passwd":tool="/usr/sbin/userdel";case "group":tool="/usr/sbin/groupdel";default:return fmt.Errorf("invalid fixture database")}
 out,err:=exec.Command(tool,name).CombinedOutput()
 if err!=nil{return fmt.Errorf("%s: %w: %s",tool,err,out)}
 return nil
}

// Called only for an identity successfully created by the test. userdel may
// remove the fixture's private group as well. Prove absence instead of
// attempting groupdel unconditionally or suppressing arbitrary failures.
// Trusted disposable VM operator must not concurrently modify these records.
func cleanupAdmissionFixtureIdentity(db,name,id string,lookup admissionFixtureLookupFn,remove admissionFixtureDeleteFn)error{
 present,err:=admissionFixtureIdentityPresent(db,name,id,lookup);if err!=nil{return err}
 if present{
  if err:=remove(db,name);err!=nil{return err}
 }
 present,err=admissionFixtureIdentityPresent(db,name,id,lookup)
 if err!=nil{return err}
 if present{return fmt.Errorf("fixture %s identity still present after cleanup",db)}
 return nil
}

func TestHostAdmissionFixtureCleanup(t *testing.T){
 const name="gavel-admission-proof"
 const id="421375"
 const matching="gavel-admission-proof:x:421375:"
 const foreign="other:x:421375:"
 for _,tc:=range []struct{
  name,byName,byID string
  lookupErr,deleteErr,residual,wantErr bool
  wantDeletes int
 }{
  {name:"already removed by userdel"},
  {name:"owned group",byName:matching,byID:matching,wantDeletes:1},
  {name:"numeric collision",byID:foreign,wantErr:true},
  {name:"inconsistent lookup",byName:matching,wantErr:true},
  {name:"foreign record",byName:foreign,byID:foreign,wantErr:true},
  {name:"unexpected group member",byName:matching+"other",byID:matching+"other",wantErr:true},
  {name:"lookup failure",lookupErr:true,wantErr:true},
  {name:"delete failure",byName:matching,byID:matching,deleteErr:true,wantErr:true,wantDeletes:1},
  {name:"residual identity",byName:matching,byID:matching,residual:true,wantErr:true,wantDeletes:1},
 }{
  t.Run(tc.name,func(t *testing.T){
   byName,byID:=tc.byName,tc.byID
   deletes:=0
   lookup:=func(db,key string)(string,error){
    if db!="group"{t.Fatalf("unexpected database %q",db)}
    if tc.lookupErr{return "",fmt.Errorf("NSS unavailable")}
    if key==name{return byName,nil}
    if key==id{return byID,nil}
    t.Fatalf("unexpected lookup %q",key);return "",nil
   }
   remove:=func(db,key string)error{
    if db!="group"||key!=name{t.Fatal("unexpected delete target")}
    deletes++
    if tc.deleteErr{return fmt.Errorf("groupdel failed")}
    if !tc.residual{byName,byID="",""}
    return nil
   }
   err:=cleanupAdmissionFixtureIdentity("group",name,id,lookup,remove)
   if (err!=nil)!=tc.wantErr||deletes!=tc.wantDeletes{t.Fatalf("cleanup err=%v deletes=%d; want err=%t deletes=%d",err,deletes,tc.wantErr,tc.wantDeletes)}
  })
 }
 t.Run("user identity must match primary group",func(t *testing.T){
  lookup:=func(db,key string)(string,error){return "gavel-admission-proof:x:421375:1::/nonexistent:/usr/sbin/nologin",nil}
  remove:=func(db,key string)error{t.Fatal("must not delete mismatched user");return nil}
  if err:=cleanupAdmissionFixtureIdentity("passwd",name,id,lookup,remove);err==nil{t.Fatal("mismatched user accepted")}
 })
}

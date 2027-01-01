//go:build linux

package main

import (
 "encoding/json"
 "strings"
 "testing"
)

func TestGuardedRecoveryJournalBinding(t *testing.T){
 id:=guardedRecoveryReceipt{1,"/sys/fs/cgroup","gavel-agent-123",2,3}
 boot:="12345678-1234-1234-1234-123456789abc"
 record:=guardedLaunchRecord{1,boot,id,guardedAggregatePolicySchema,"sha256:"+strings.Repeat("a",64)}
 j,err:=newGuardedRecoveryJournal(id,&record);if err!=nil{t.Fatal(err)}
 raw,err:=json.Marshal(j);if err!=nil{t.Fatal(err)}
 got,err:=decodeGuardedRecoveryJournal(raw,id.Name);if err!=nil||got==nil||*got!=j{t.Fatalf("journal round trip: %v",err)}
 legacy,err:=newGuardedRecoveryJournal(id,nil);if err!=nil{t.Fatal(err)}
 legacyRaw,_:=json.Marshal(legacy);oldRaw,_:=json.Marshal(id)
 if string(legacyRaw)!=string(oldRaw){t.Fatal("legacy encoding changed")}
 if err:=verifyGuardedRecoveryBinding(legacy,nil,boot,false);err!=nil{t.Fatal(err)}
 if err:=verifyGuardedRecoveryBinding(j,&record,boot,false);err!=nil{t.Fatal(err)}
 altered:=record;altered.Digest="sha256:"+strings.Repeat("b",64)
 malformed:=record;malformed.Digest="bad"
 wrongID:=record;wrongID.Identity.Inode++
 wrongSchema:=record;wrongSchema.Schema=guardedPolicySchema
 finalizing:=j;finalizing.Finalizing=true
 for _,tc:=range []struct{name string;j guardedRecoveryJournal;r *guardedLaunchRecord;boot string;gone bool;wantErr bool}{
  {"missing",j,nil,boot,false,true},
  {"missing-after-cgroup-removal-before-phase",j,nil,boot,true,true},
  {"changed",j,&altered,boot,false,true},
  {"malformed",j,&malformed,boot,false,true},
  {"identity",j,&wrongID,boot,false,true},
  {"schema",j,&wrongSchema,boot,false,true},
  {"stale-boot",j,&record,"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",false,true},
  {"finalizing-residual",finalizing,&record,boot,false,true},
  {"finalizing-match",finalizing,&record,boot,true,false},
  {"finalizing-removed",finalizing,nil,boot,true,false},
  {"finalizing-altered",finalizing,&altered,boot,true,true},
 }{t.Run(tc.name,func(t *testing.T){if err:=verifyGuardedRecoveryBinding(tc.j,tc.r,tc.boot,tc.gone);(err!=nil)!=tc.wantErr{t.Fatalf("unexpected result: %v",err)}})}
 for _,bad:=range []string{"", "{",strings.Replace(string(raw),"{","{\"Version\":2,",1),strings.Replace(string(raw),"{","{\"Unexpected\":1,",1),strings.Replace(string(raw),record.Digest,"bad",1)}{
  if _,err:=decodeGuardedRecoveryJournal([]byte(bad),id.Name);err==nil{t.Fatal("malformed receipt accepted")}
 }
}

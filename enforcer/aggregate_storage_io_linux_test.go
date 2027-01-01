//go:build linux

package main

import (
 "os"
 "path/filepath"
 "strings"
 "testing"
)

func TestAggregateStorageIOContract(t *testing.T){
 base:=`{"path":"/sys/fs/cgroup/aggregate","cpu_millicores":250,"memory_bytes":67108864,"pids_max":32`
 storage:=`,"storage_pool":"/mnt/gavel-pool","storage_pool_bytes":16777216,"storage_pool_inodes":256`
 io:=`,"io_limits":["8:0 rbps=1048576 wbps=1048576 riops=100 wiops=100"]`
 for _,raw:=range []string{base+storage+"}",base+io+"}",base+storage+io+"}"}{
  t.Setenv(aggregateParentEnv,raw)
  if _,err:=aggregateParentFromEnv(true);err!=nil{t.Fatal(err)}
 }
 for _,raw:=range []string{
  base+`,"storage_pool":"/mnt/pool"}`,
  base+`,"storage_pool":"","storage_pool_bytes":0,"storage_pool_inodes":0}`,
  base+`,"io_limits":null}`,
  base+`,"io_limits":[]}`,
  base+strings.Replace(storage,"16777216","16777217",1)+"}",
  base+strings.Replace(io,"riops=100","riops=max",1)+"}",
  base+strings.Replace(io,"wiops=100","riops=100",1)+"}",
 }{t.Setenv(aggregateParentEnv,raw);if _,err:=aggregateParentFromEnv(true);err==nil{t.Fatalf("accepted malformed storage/I/O contract: %s",raw)}}
 want:=[]string{"8:0 rbps=1048576 wbps=1048576 riops=100 wiops=100"}
 if err:=verifyAggregateIOReadback(want,"8:0 wiops=100 rbps=1048576 riops=100 wbps=1048576\n");err!=nil{t.Fatal(err)}
 for _,bad:=range []string{"","8:0 rbps=max wbps=1048576 riops=100 wiops=100","8:0 rbps=1048576 wbps=1048576 riops=100 wiops=101",want[0]+"\n"+want[0],want[0]+"\n8:1 rbps=1 wbps=1 riops=1 wiops=1"}{
  if err:=verifyAggregateIOReadback(want,bad);err==nil{t.Fatalf("accepted drift: %s",bad)}
 }
}

// Uses two existing capped, no-swap tmpfs mounts, never host disk pressure.
func TestKernelAggregateStoragePoolAdmission(t *testing.T){
 if os.Getenv("GAVEL_RUN_KERNEL_TESTS")!="1"{t.Skip("authorized disposable VM only")}
 if os.Geteuid()!=0{t.Fatal("requires root")}
 pool,err:=os.MkdirTemp("/mnt","gavel-storage-pool-");if err!=nil{t.Fatal(err)}
 t.Cleanup(func(){if err:=os.Remove(pool);err!=nil{t.Error(err)}})
 roots:=[]string{filepath.Join(pool,"a"),filepath.Join(pool,"b")}
 for i,root:=range roots{
  if err:=os.Mkdir(root,0755);err!=nil{t.Fatal(err)}
  t.Cleanup(func(){if err:=os.Remove(root);err!=nil{t.Error(err)}})
  mountStorageFixture(t,root,421371+i)
 }
 p:=&aggregateParentPolicy{StoragePool:pool,StoragePoolBytes:16<<20,StoragePoolInodes:256}
 b:=&guardedResourceBudget{StorageRoot:roots[0],StorageBytes:8<<20,StorageInodes:128}
 if err:=p.verifyStorageIO(b);err!=nil{t.Fatal(err)}
 b.StorageRoot=roots[1];if err:=p.verifyStorageIO(b);err!=nil{t.Fatal(err)}
 p.StoragePoolBytes=15<<20
 if err:=p.verifyStorageIO(b);err==nil{t.Fatal("oversubscribed bytes accepted")}
 p.StoragePoolBytes=16<<20;p.StoragePoolInodes=255
 if err:=p.verifyStorageIO(b);err==nil{t.Fatal("oversubscribed inodes accepted")}
 p.StoragePoolInodes=256
 b.StorageRoot=pool;if err:=p.verifyStorageIO(b);err==nil{t.Fatal("nonmember accepted")}
 b.StorageRoot=roots[0];b.StorageBytes=4<<20
 if err:=p.verifyStorageIO(b);err==nil{t.Fatal("child capacity mismatch accepted")}
 b.StorageBytes=8<<20
 extra:=filepath.Join(pool,"extra")
 if err:=os.Mkdir(extra,0755);err!=nil{t.Fatal(err)}
 if err:=p.verifyStorageIO(b);err==nil{t.Error("unbounded member accepted")}
 if err:=os.Remove(extra);err!=nil{t.Fatal(err)}
 if err:=p.verifyStorageIO(b);err!=nil{t.Fatal(err)}
 t.Log("KERNEL PROOF: fixed aggregate tmpfs byte/inode inventory verified, overcommit and unbounded member refused")
}

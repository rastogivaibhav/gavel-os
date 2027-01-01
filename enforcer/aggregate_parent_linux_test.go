//go:build linux

package main

import (
 "os"
 "path/filepath"
 "strings"
 "testing"
)

func TestAggregateAdmissionContract(t *testing.T) {
 t.Setenv(aggregateParentEnv,"")
 if _,err:=aggregateParentFromEnv(true);err==nil{t.Fatal("explicit empty contract accepted")}
 for _,raw:=range []string{
  "{}",
  `{"path":"/","cpu_millicores":250,"memory_bytes":67108864,"pids_max":32}`,
  `{"path":"/sys/fs/cgroup/x","cpu_millicores":250,"memory_bytes":67108865,"pids_max":32}`,
  `{"path":"/sys/fs/cgroup/x","cpu_millicores":250,"memory_bytes":67108864,"pids_max":32,"extra":1}`,
  `{"path":"/sys/fs/cgroup/x","cpu_millicores":250,"memory_bytes":67108864,"pids_max":32} {}`,
 }{
  t.Setenv(aggregateParentEnv,raw)
  if _,err:=aggregateParentFromEnv(true);err==nil{t.Fatalf("invalid aggregate contract accepted: %s",raw)}
 }
 t.Setenv(aggregateParentEnv,`{"path":"/sys/fs/cgroup/x","cpu_millicores":250,"memory_bytes":67108864,"pids_max":32}`)
 if _,err:=aggregateParentFromEnv(false);err==nil{t.Fatal("legacy ignored aggregate contract")}
 p,err:=aggregateParentFromEnv(true);if err!=nil{t.Fatal(err)}
 child:=&guardedResourceBudget{CPUMillicores:250,MemoryBytes:67108864,PidsMax:32}
 if err:=p.validateChild(p.Path,child);err!=nil{t.Fatal(err)}
 if err:=p.validateChild("/sys/fs/cgroup/other",child);err==nil{t.Fatal("wrong parent accepted")}
 for _,bad:=range []*guardedResourceBudget{
  nil,
  {CPUMillicores:251,MemoryBytes:67108864,PidsMax:32},
  {CPUMillicores:250,MemoryBytes:67112960,PidsMax:32},
  {CPUMillicores:250,MemoryBytes:67108864,PidsMax:33},
 }{if err:=p.validateChild(p.Path,bad);err==nil{t.Fatal("invalid child allocation accepted")}}
 if err:=p.verify(t.TempDir(),child);err==nil{t.Fatal("ordinary directory accepted")}
}

func TestKernelAggregateParentAdmission(t *testing.T){
 if os.Getenv("GAVEL_RUN_KERNEL_TESTS")!="1"{t.Skip("authorized disposable VM only")}
 if os.Geteuid()!=0{t.Fatal("requires root")}
 parent,ok:=resolveLinuxCgroupPath();if !ok{t.Fatal("missing cgroup parent")}
 cg,err:=os.MkdirTemp(parent,"gavel-aggregate-");if err!=nil{t.Fatal(err)}
 defer func(){if err:=os.Remove(cg);err!=nil{t.Errorf("cleanup: %v",err)}}()
 p:=&aggregateParentPolicy{Path:cg,CPUMillicores:250,MemoryBytes:128<<20,PidsMax:64}
 child:=&guardedResourceBudget{CPUMillicores:250,MemoryBytes:64<<20,PidsMax:32}
 if err:=p.verify(cg,child);err==nil{t.Fatal("unconfigured aggregate accepted")}
 // Trusted operator provisioning is deliberately separate from admission.
 write:=func(name,value string){t.Helper();if err:=os.WriteFile(filepath.Join(cg,name),[]byte(value),0);err!=nil{t.Fatal(err)}}
 for _,l:=range p.limits(){write(l.name,l.value)}
 if _,err:=os.Stat(filepath.Join(cg,"cpu.max.burst"));err==nil{write("cpu.max.burst","0")}
 if err:=p.verify(cg,child);err==nil{t.Fatal("disabled child controllers accepted")}
 write("cgroup.subtree_control","+cpu +memory +pids")
 if err:=p.verify(cg,child);err!=nil{t.Fatal(err)}
 t.Log("aggregate parent verified: finite CPU, memory and PID limits; no swap, no group-wide OOM kill; enabled child controllers")
 write("pids.max","65")
 if err:=p.verify(cg,child);err==nil||!strings.Contains(err.Error(),"pids.max"){t.Fatalf("changed parent ceiling not rejected: %v",err)}
 write("pids.max","64")
 if err:=p.verify(cg,child);err!=nil{t.Fatal(err)}
 t.Log("kernel readback drift refused; restored configuration admitted")
}

func TestEssentialReserveContract(t *testing.T){
 base:=`{"path":"/sys/fs/cgroup/envelope/aggregate","cpu_millicores":250,"memory_bytes":67108864,"pids_max":32`
 valid:=`,"essential_path":"/sys/fs/cgroup/envelope/essential","reserve_cpu_millicores":500,"reserve_memory_bytes":33554432,"reserve_pids":16}`
 t.Setenv(aggregateParentEnv,base+valid)
 p,err:=aggregateParentFromEnv(true);if err!=nil{t.Fatal(err)}
 outer,service:=p.reserveLimits()
 if outer[0].value!="75000 100000"||outer[1].value!="100663296"||outer[5].value!="48"||service[5].value!="16"{t.Fatal("incorrect reserve budget arithmetic")}
 for _,raw:=range []string{
  base+`,"reserve_pids":16}`,
  base+strings.Replace(valid,`/envelope/essential`,`/other/essential`,1),
  base+strings.Replace(valid,`/envelope/essential`,`/envelope/aggregate`,1),
  base+strings.Replace(valid,`"reserve_pids":16`,`"reserve_pids":32768`,1),
  base+strings.Replace(valid,`"reserve_cpu_millicores":500`,`"reserve_cpu_millicores":100000`,1),
  base+strings.Replace(valid,`"reserve_memory_bytes":33554432`,`"reserve_memory_bytes":33554433`,1),
 }{t.Setenv(aggregateParentEnv,raw);if _,err:=aggregateParentFromEnv(true);err==nil{t.Fatalf("accepted invalid reserve %s",raw)}}
}

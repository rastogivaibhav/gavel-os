//go:build linux

package main

import (
 "encoding/json"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "strconv"
 "strings"

 "golang.org/x/sys/unix"
)

// Opt-in, operator-provisioned aggregate boundary. This verifies rather than
// mutates the parent. Trusted root must keep the hierarchy and ceilings stable.
const aggregateParentEnv="GAVEL_AGGREGATE_PARENT"

type aggregateParentPolicy struct {
 Path string `json:"path"`
 CPUMillicores uint64 `json:"cpu_millicores"`
 MemoryBytes uint64 `json:"memory_bytes"`
 PidsMax uint64 `json:"pids_max"`
 EssentialPath string `json:"essential_path,omitempty"`
 ReserveCPU uint64 `json:"reserve_cpu_millicores,omitempty"`
 ReserveMemory uint64 `json:"reserve_memory_bytes,omitempty"`
 ReservePids uint64 `json:"reserve_pids,omitempty"`
 StoragePool string `json:"storage_pool,omitempty"`
 StoragePoolBytes uint64 `json:"storage_pool_bytes,omitempty"`
 StoragePoolInodes uint64 `json:"storage_pool_inodes,omitempty"`
 IOLimits []string `json:"io_limits,omitempty"`
}

func aggregateParentFromEnv(strict bool)(*aggregateParentPolicy,error){
 raw,set:=os.LookupEnv(aggregateParentEnv)
 if !set{return nil,nil}
 if !strict{return nil,fmt.Errorf("aggregate parent requires strict host profile")}
 // Reject duplicate keys, including case aliases, and unknown fields.
 d:=json.NewDecoder(strings.NewReader(raw))
 tok,err:=d.Token();if err!=nil||tok!=json.Delim('{'){return nil,fmt.Errorf("aggregate parent requires JSON object")}
 fields:=map[string]bool{}
 for d.More(){
  key,err:=d.Token();if err!=nil{return nil,err}
  k,ok:=key.(string);if !ok||fields[k]{return nil,fmt.Errorf("duplicate or invalid aggregate field")}
  switch k{case "path","cpu_millicores","memory_bytes","pids_max","essential_path","reserve_cpu_millicores","reserve_memory_bytes","reserve_pids","storage_pool","storage_pool_bytes","storage_pool_inodes","io_limits":default:return nil,fmt.Errorf("unknown aggregate field %q",k)}
  fields[k]=true
  var v json.RawMessage
  if err:=d.Decode(&v);err!=nil{return nil,err}
 }
 if _,err:=d.Token();err!=nil{return nil,err}
 if _,err:=d.Token();err!=io.EOF{return nil,fmt.Errorf("trailing aggregate configuration")}
 var p aggregateParentPolicy
 for _,k:=range []string{"path","cpu_millicores","memory_bytes","pids_max"}{if !fields[k]{return nil,fmt.Errorf("all aggregate fields required")}}
 group:=func(keys ...string)(bool,error){
  count:=0;for _,k:=range keys{if fields[k]{count++}}
  if count!=0&&count!=len(keys){return false,fmt.Errorf("all fields in optional aggregate contract group required together")}
  return count>0,nil
 }
 reserveSet,err:=group("essential_path","reserve_cpu_millicores","reserve_memory_bytes","reserve_pids");if err!=nil{return nil,err}
 storageSet,err:=group("storage_pool","storage_pool_bytes","storage_pool_inodes");if err!=nil{return nil,err}
 if err:=json.Unmarshal([]byte(raw),&p);err!=nil{return nil,err}
 if !filepath.IsAbs(p.Path)||filepath.Clean(p.Path)!=p.Path||p.Path=="/"||strings.ContainsAny(p.Path,"\x00\r\n"){return nil,fmt.Errorf("invalid aggregate parent path")}
 if p.CPUMillicores<10||p.CPUMillicores>100000||p.MemoryBytes<32<<20||p.MemoryBytes>1<<40||p.MemoryBytes%uint64(os.Getpagesize())!=0||p.PidsMax<1||p.PidsMax>32768{return nil,fmt.Errorf("invalid aggregate resource ceiling")}
 if reserveSet&&!p.hasReserve(){return nil,fmt.Errorf("explicit empty reserve")}
 if storageSet&&!p.hasStoragePool(){return nil,fmt.Errorf("explicit empty storage pool")}
 if fields["io_limits"]&&len(p.IOLimits)==0{return nil,fmt.Errorf("explicit empty I/O contract")}
 if err:=p.validateStorageIO();err!=nil{return nil,err}
 if err:=p.validateReserve();err!=nil{return nil,err}
 return &p,nil
}

func(p *aggregateParentPolicy) validateChild(path string,b *guardedResourceBudget)error{
 if p==nil{return nil}
 if path!=p.Path{return fmt.Errorf("aggregate parent differs from resolved cgroup parent")}
 if b==nil||b.CPUMillicores>p.CPUMillicores||b.MemoryBytes>p.MemoryBytes||b.PidsMax>p.PidsMax{return fmt.Errorf("child allocation exceeds aggregate parent")}
 return nil
}

func(p *aggregateParentPolicy) limits()[]guardedLimit{
 return []guardedLimit{
  {"cpu.max",fmt.Sprintf("%d %d",p.CPUMillicores*guardedCPUPeriod/1000,guardedCPUPeriod)},
  {"memory.max",strconv.FormatUint(p.MemoryBytes,10)},
  {"memory.swap.max","0"},
  {"memory.oom.group","0"},
  {"pids.max",strconv.FormatUint(p.PidsMax,10)},
 }
}

func(p *aggregateParentPolicy) verify(path string,b *guardedResourceBudget)error{
 if p==nil{return nil}
 if err:=p.validateChild(path,b);err!=nil{return err}
 if err:=p.validateReserve();err!=nil{return err}
 if err:=validateGuardedCgroup(path);err!=nil{return err}
 // Never accept the cgroup mount root as the dedicated aggregate.
 var fs unix.Statfs_t
 if err:=unix.Statfs(filepath.Dir(path),&fs);err!=nil{return err}
 if fs.Type!=unix.CGROUP2_SUPER_MAGIC{return fmt.Errorf("aggregate must be a non-root cgroup")}
 read:=func(name string)(string,error){
  control,err:=guardedLimitFile(path,name);if err!=nil{return "",err}
  raw,err:=os.ReadFile(control);if err!=nil{return "",err}
  return strings.Join(strings.Fields(string(raw))," "),nil
 }
 limits:=p.limits()
 if _,err:=os.Lstat(filepath.Join(path,"cpu.max.burst"));err==nil{limits=append(limits,guardedLimit{"cpu.max.burst","0"})}else if !os.IsNotExist(err){return err}
 for _,l:=range limits{
  got,err:=read(l.name)
  if err!=nil{return fmt.Errorf("aggregate %s: %w",l.name,err)}
  if got!=l.value{return fmt.Errorf("aggregate kernel readback mismatch: %s",l.name)}
 }
 typ,err:=read("cgroup.type");if err!=nil||typ!="domain"{return fmt.Errorf("aggregate requires domain cgroup: %v",err)}
 procs,err:=read("cgroup.procs");if err!=nil||procs!=""{return fmt.Errorf("aggregate parent must have no direct processes: %v",err)}
 subtree,err:=read("cgroup.subtree_control");if err!=nil{return err}
 enabled:=map[string]bool{}
 for _,v:=range strings.Fields(subtree){enabled[v]=true}
 for _,v:=range []string{"cpu","memory","pids"}{if !enabled[v]{return fmt.Errorf("aggregate child controller not enabled: %s",v)}}
 if err:=p.verifyReserve();err!=nil{return err}
 return p.verifyStorageIO(b)
}

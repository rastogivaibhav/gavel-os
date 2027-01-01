//go:build linux

package main

import (
 "fmt"
 "os"
 "path/filepath"
 "strconv"
 "strings"

 "golang.org/x/sys/unix"
)

// Storage uses a static inventory of independently capped, trusted tmpfs
// mounts, not a usage snapshot or a dynamically oversubscribed allocator.
// Root must keep the inventory and mounts stable for admitted workloads.
func(p *aggregateParentPolicy) hasStoragePool()bool{
 return p.StoragePool!=""||p.StoragePoolBytes!=0||p.StoragePoolInodes!=0
}

func(p *aggregateParentPolicy) validateStorageIO()error{
 if p.hasStoragePool(){
  if !storagePathValid(p.StoragePool)||p.StoragePoolBytes<1<<20||p.StoragePoolBytes>1<<40||
   p.StoragePoolBytes%uint64(os.Getpagesize())!=0||p.StoragePoolInodes<16||p.StoragePoolInodes>1<<30{
   return fmt.Errorf("invalid aggregate storage pool")
  }
 }
 if len(p.IOLimits)>64{return fmt.Errorf("too many I/O devices")}
 if len(p.IOLimits)>0{if _,err:=parseAggregateIO(strings.Join(p.IOLimits,"\n"));err!=nil{return err}}
 return nil
}

func(p *aggregateParentPolicy) verifyStoragePool(b *guardedResourceBudget)error{
 if !p.hasStoragePool(){return nil}
 if b==nil||!storagePathValid(b.StorageRoot)||filepath.Dir(b.StorageRoot)!=p.StoragePool{return fmt.Errorf("child storage root outside aggregate storage pool")}
 if err:=validateTrustedDirectoryChain(p.StoragePool);err!=nil{return err}
 mounts,err:=os.ReadFile("/proc/self/mountinfo");if err!=nil{return err}
 entries,err:=os.ReadDir(p.StoragePool);if err!=nil{return err}
 if len(entries)==0||len(entries)>1024{return fmt.Errorf("invalid aggregate storage inventory size")}
 var bytes,inodes uint64
 found:=false
 for _,entry:=range entries{
  if !entry.IsDir(){return fmt.Errorf("unexpected storage pool entry %s",entry.Name())}
  root:=filepath.Join(p.StoragePool,entry.Name())
  if !storagePathValid(root){return fmt.Errorf("invalid storage pool member")}
  if err:=validateTrustedDirectoryChain(root);err!=nil{return err}
  if err:=validateStorageMountInfo(string(mounts),root);err!=nil{return err}
  var st unix.Statfs_t
  if err:=unix.Statfs(root,&st);err!=nil{return err}
  if st.Type!=unix.TMPFS_MAGIC||st.Bsize<=0||st.Blocks==0||st.Files==0||
   st.Blocks>(p.StoragePoolBytes-bytes)/uint64(st.Bsize)||st.Files>p.StoragePoolInodes-inodes{
   return fmt.Errorf("aggregate storage pool capacity exceeded")
  }
  capacity:=st.Blocks*uint64(st.Bsize)
  bytes+=capacity;inodes+=st.Files
  if root==b.StorageRoot{
   found=true
   if capacity!=b.StorageBytes||st.Files!=b.StorageInodes{return fmt.Errorf("child storage capacity differs from pool inventory")}
  }
 }
 if !found{return fmt.Errorf("child storage root not in pool inventory")}
 return nil
}

// One exact finite rbps/wbps/riops/wiops tuple per named block device.
// Device coverage and actual block-layer support are operator prerequisites.
// tmpfs is memory-backed and is not governed by io.max.
type aggregateIOTuple [4]uint64
func parseAggregateIO(raw string)(map[string]aggregateIOTuple,error){
 out:=map[string]aggregateIOTuple{}
 keys:=[]string{"rbps","wbps","riops","wiops"}
 for _,line:=range strings.Split(raw,"\n"){
  if strings.TrimSpace(line)==""{continue}
  f:=strings.Fields(line)
  if len(f)!=5{return nil,fmt.Errorf("I/O limit requires device and four finite limits")}
  dev:=strings.Split(f[0],":")
  if len(dev)!=2{return nil,fmt.Errorf("invalid I/O device")}
  for _,v:=range dev{
   n,e:=strconv.ParseUint(v,10,32);if e!=nil||strconv.FormatUint(n,10)!=v{return nil,fmt.Errorf("invalid I/O device")}
  }
  if f[0]=="0:0"{return nil,fmt.Errorf("invalid I/O device")}
  if _,ok:=out[f[0]];ok{return nil,fmt.Errorf("duplicate I/O device")}
  var tuple aggregateIOTuple
  for _,field:=range f[1:]{
   key,value,ok:=strings.Cut(field,"=");if !ok{return nil,fmt.Errorf("invalid I/O limit")}
   idx:=-1;for i,k:=range keys{if k==key{idx=i;break}}
   if idx<0||tuple[idx]!=0{return nil,fmt.Errorf("unknown or duplicate I/O limit")}
   n,e:=strconv.ParseUint(value,10,64)
   if e!=nil||n==0||strconv.FormatUint(n,10)!=value||n>1<<60||(idx>=2&&n>=1<<32-1){return nil,fmt.Errorf("I/O limit must be finite positive integer")}
   tuple[idx]=n
  }
  out[f[0]]=tuple
 }
 if len(out)==0||len(out)>64{return nil,fmt.Errorf("invalid I/O device inventory")}
 return out,nil
}

func verifyAggregateIOReadback(expected []string,raw string)error{
 want,err:=parseAggregateIO(strings.Join(expected,"\n"));if err!=nil{return err}
 got,err:=parseAggregateIO(raw);if err!=nil{return err}
 if len(want)!=len(got){return fmt.Errorf("I/O device inventory mismatch")}
 for dev,tuple:=range want{if other,ok:=got[dev];!ok||other!=tuple{return fmt.Errorf("I/O limit readback mismatch: %s",dev)}}
 return nil
}

func(p *aggregateParentPolicy) verifyStorageIO(b *guardedResourceBudget)error{
 if err:=p.validateStorageIO();err!=nil{return err}
 if err:=p.verifyStoragePool(b);err!=nil{return err}
 if len(p.IOLimits)==0{return nil}
 path,err:=guardedLimitFile(p.Path,"io.max");if err!=nil{return fmt.Errorf("aggregate I/O controller: %w",err)}
 raw,err:=os.ReadFile(path);if err!=nil{return err}
 return verifyAggregateIOReadback(p.IOLimits,string(raw))
}

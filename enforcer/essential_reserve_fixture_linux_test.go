//go:build linux

package main

import (
 "context"
 "fmt"
 "io"
 "os"
 "os/exec"
 "path/filepath"
 "strconv"
 "strings"
 "syscall"
 "testing"
)

// Provision only synthetic cgroups inside the authorized disposable VM.
func provisionReservedFixture(t *testing.T,parent string,p *aggregateParentPolicy){
 t.Helper()
 envelope,err:=os.MkdirTemp(parent,"gavel-reserve-proof-");if err!=nil{t.Fatal(err)}
 t.Cleanup(func(){if err:=os.Remove(envelope);err!=nil{t.Errorf("envelope cleanup: %v",err)}})
 p.Path=filepath.Join(envelope,"aggregate")
 p.EssentialPath=filepath.Join(envelope,"essential")
 p.ReserveCPU=500;p.ReserveMemory=64<<20;p.ReservePids=32
 put:=func(dir,name,value string){t.Helper();if err:=os.WriteFile(filepath.Join(dir,name),[]byte(value),0);err!=nil{t.Fatal(err)}}
 put(envelope,"cgroup.subtree_control","+cpu +memory +pids")
 for _,dir:=range []string{p.Path,p.EssentialPath}{
  if err:=os.Mkdir(dir,0755);err!=nil{t.Fatal(err)}
  t.Cleanup(func(){if err:=os.Remove(dir);err!=nil{t.Errorf("reserved fixture cleanup: %v",err)}})
 }
 outer,service:=p.reserveLimits()
 for _,item:=range []struct{dir string;limits []guardedLimit}{{envelope,outer},{p.EssentialPath,service},{p.Path,p.limits()}}{
  for _,l:=range item.limits{put(item.dir,l.name,l.value)}
  if _,err:=os.Stat(filepath.Join(item.dir,"cpu.max.burst"));err==nil{put(item.dir,"cpu.max.burst","0")}else if !os.IsNotExist(err){t.Fatal(err)}
 }
 put(p.Path,"cgroup.subtree_control","+cpu +memory +pids")
}

func reservedFixtureCommand(t *testing.T,ctx context.Context,exe string,p *aggregateParentPolicy,pressure string)(*exec.Cmd,*os.File){
 t.Helper()
 fd,err:=os.Open(p.EssentialPath);if err!=nil{t.Fatal(err)}
 cmd:=exec.CommandContext(ctx,exe,"-test.run=^TestAggregateReservedService$","-test.v")
 file:=""
 switch pressure{case "cpu":file="cpu.stat";case "memory":file="memory.events.local";case "pids":file="pids.events";default:t.Fatal("invalid pressure")}
 // Only the trusted test harness opens these two read-only telemetry files.
 // No permission or policy changes and no descriptors passed to workloads.
 for _,path:=range []string{filepath.Join(p.Path,file),filepath.Join(p.EssentialPath,"memory.current")}{
  f,e:=os.Open(path);if e!=nil{t.Fatal(e)}
  t.Cleanup(func(){f.Close()})
  cmd.ExtraFiles=append(cmd.ExtraFiles,f)
 }
 cmd.Env=append(os.Environ(),"GAVEL_TEST_RESERVED_SERVICE=1","GOMAXPROCS=1","GAVEL_TEST_PRESSURE="+pressure)
 cmd.SysProcAttr=&syscall.SysProcAttr{UseCgroupFD:true,CgroupFD:int(fd.Fd()),Credential:&syscall.Credential{Uid:421366,Gid:421366}}
 return cmd,fd
}

func fixtureReserveCounter(cg,file,key string)(uint64,error){
 raw,err:=os.ReadFile(filepath.Join(cg,file));if err!=nil{return 0,err}
 return parseReserveCounter(raw,key)
}

func parseReserveCounter(raw []byte,key string)(uint64,error){
 for _,line:=range strings.Split(string(raw),"\n"){
  fields:=strings.Fields(line)
  if len(fields)==2&&fields[0]==key{return strconv.ParseUint(fields[1],10,64)}
 }
 return 0,fmt.Errorf("missing counter %s",key)
}

func readReserveTelemetry(f *os.File)([]byte,error){
 if _,err:=f.Seek(0,io.SeekStart);err!=nil{return nil,err}
 return io.ReadAll(io.LimitReader(f,65536))
}

func verifyReservedFixtureEffects(t *testing.T,p *aggregateParentPolicy,start,end int64,output string,requirePressure bool){
 t.Helper()
 var identity bool
 total,during:=0,0
 var priorCounter uint64
 for _,line:=range strings.Split(output,"\n"){
  if strings.HasPrefix(line,"service-cgroup=0::")&&strings.HasSuffix(line,"/"+filepath.Base(filepath.Dir(p.Path))+"/essential"){identity=true}
  if !strings.HasPrefix(line,"service-observation="){continue}
  fields:=strings.Fields(strings.TrimPrefix(line,"service-observation="))
  if len(fields)!=3{t.Fatalf("malformed service observation %q",line)}
  tick,e:=strconv.ParseInt(fields[0],10,64);if e!=nil{t.Fatal(e)}
  counter,e:=strconv.ParseUint(fields[1],10,64);if e!=nil{t.Fatal(e)}
  charged,e:=strconv.ParseUint(fields[2],10,64);if e!=nil{t.Fatal(e)}
  if charged<24<<20||counter<priorCounter{t.Fatalf("invalid service charge/counter: %s",line)}
  // New kernel pressure event since the preceding service observation.
  if tick>=start&&tick<=end&&counter>priorCounter{during++}
  priorCounter=counter;total++
 }
 if !identity||total!=51{t.Fatalf("reserved service identity or observations missing: identity=%t count=%d",identity,total)}
 if requirePressure&&during==0{t.Fatal("no service operation observed in an interval with a new aggregate pressure event")}
 for _,item:=range []struct{file,key string}{{"memory.events","oom"},{"memory.events","oom_kill"},{"pids.events","max"}}{
  n,e:=fixtureReserveCounter(p.EssentialPath,item.file,item.key);if e!=nil||n!=0{t.Fatalf("essential limit hit %s/%s=%d (%v)",item.file,item.key,n,e)}
 }
 raw,e:=os.ReadFile(filepath.Join(p.EssentialPath,"pids.current"));if e!=nil||strings.TrimSpace(string(raw))!="0"{t.Fatalf("essential tasks remain: %q %v",raw,e)}
 t.Logf("KERNEL PROOF: reserved service completed %d checked memory/exec operations; %d intervals with new aggregate pressure events; no essential OOM or PID denial",total,during)
}

//go:build linux

package main

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGuardedPolicyDigest(t *testing.T){
	f,err:=guardedSeccompFile(false);if err!=nil{t.Fatal(err)};defer f.Close()
	strict,err:=guardedSeccompFile(true);if err!=nil{t.Fatal(err)};defer strict.Close()
	cfg:=LinuxEnforcerConfig{ProtectAll:true,BlockedIPv4:[]uint32{3,1,3},BlockedIPv6:[][16]byte{{3},{1},{3}}}
	digest:=func(c LinuxEnforcerConfig,uid,gid uint32,source string,fs []string,filter *os.File)string{
		t.Helper();d,err:=guardedPolicyDigest(c,uid,gid,source,fs,filter);if err!=nil{t.Fatal(err)};return d
	}
	base:=digest(cfg,42,43,"local_env",nil,f)
	reordered:=LinuxEnforcerConfig{ProtectAll:true,BlockedIPv4:[]uint32{1,3},BlockedIPv6:[][16]byte{{1},{3}}}
	if got:=digest(reordered,42,43,"local_env",[]string{},f);got!=base{t.Fatal("equivalent policy digest changed")}
	changed:=reordered;changed.BlockedIPv4=[]uint32{1,4}
	proxy:=reordered;proxy.Proxy=LinuxProxyConfig{IPv4:1,Port:2,Enabled:1}
	allowed:=reordered;allowed.AllowedTCP=[][20]byte{{1}}
	profile:=reordered;profile.TCPOnly=true
	for _,got:=range []string{
		digest(changed,42,43,"local_env",nil,f),
		digest(proxy,42,43,"local_env",nil,f),
		digest(allowed,42,43,"local_env",nil,f),
		digest(profile,42,43,"local_env",nil,f),
		digest(reordered,44,43,"local_env",nil,f),
		digest(reordered,42,44,"local_env",nil,f),
		digest(reordered,42,43,"control_plane",nil,f),
		digest(reordered,42,43,"local_env",[]string{"--landlock-access","fs:read-file"},f),
		digest(reordered,42,43,"local_env",nil,strict),
	}{if got==base{t.Fatal("changed policy input did not change digest")}}
	if pos,err:=f.Seek(0,1);err!=nil||pos!=0{t.Fatalf("digest moved filter read offset: %d %v",pos,err)}
	for _,bad:=range []string{"","sha256:no",strings.ToUpper(base),"sha256:"+strings.Repeat("0",64)}{
		t.Setenv(guardedExpectedDigestEnv,bad)
		if err:=verifyGuardedPolicyDigest(base);err==nil{t.Fatalf("bad expected digest accepted: %s",bad)}
	}
	t.Setenv(guardedExpectedDigestEnv,base)
	if err:=verifyGuardedPolicyDigest(base);err!=nil{t.Fatal(err)}
	for _,v:=range guardedWorkloadEnvironment([]string{guardedExpectedDigestEnv+"="+base,"PATH=/bin"}){
		if strings.HasPrefix(v,guardedExpectedDigestEnv+"="){t.Fatal("expected digest leaked to payload")}
	}
}

func TestGuardedProvenanceProbe(t *testing.T){
	if os.Getenv("GAVEL_PROVENANCE_PROBE")!="1"{t.Skip("guarded provenance probe")}
	if os.Getenv(guardedExpectedDigestEnv)!=""{t.Fatal("host digest leaked")}
	if os.Geteuid()!=421342{t.Fatal("unexpected UID")}
	if err:=os.WriteFile(os.Getenv("GAVEL_PROVENANCE_MARKER"),[]byte("ran"),0600);err!=nil{t.Fatal(err)}
}

func TestKernelGuardedPolicyProvenance(t *testing.T){
	if os.Getenv("GAVEL_RUN_KERNEL_TESTS")!="1"{t.Skip("requires isolated privileged VM")}
	if os.Geteuid()!=0{t.Fatal("requires root")}
	dir,err:=os.MkdirTemp("/tmp","gavel-provenance-");if err!=nil{t.Fatal(err)};defer os.RemoveAll(dir)
	if err:=os.Chown(dir,421342,421342);err!=nil{t.Fatal(err)}
	marker:=filepath.Join(dir,"ran")
	t.Setenv("GAVEL_MACHINE_KEY","")
	t.Setenv("GAVEL_MONITORED_PIDS","")
	t.Setenv("GAVEL_BLOCKED_IPS","127.0.0.2")
	t.Setenv("GAVEL_BLOCKED_IPV6","")
	t.Setenv("GAVEL_PROXY_IPV4","")
	t.Setenv("GAVEL_PROXY_PORT","")
	t.Setenv("GAVEL_AGENT_UID","421342")
	t.Setenv("GAVEL_AGENT_GID","421342")
	t.Setenv("GAVEL_PROVENANCE_MARKER",marker)
	t.Setenv("GAVEL_PROVENANCE_PROBE","1")
	exe,err:=os.Executable();if err!=nil{t.Fatal(err)}
	argv:=[]string{exe,"-test.run=^TestGuardedProvenanceProbe$","-test.v"}
	ip,err:=parseIPv4("127.0.0.2");if err!=nil{t.Fatal(err)}
	filter,err:=guardedSeccompFile(false);if err!=nil{t.Fatal(err)};defer filter.Close()
	digest,err:=guardedPolicyDigest(LinuxEnforcerConfig{ProtectAll:true,BlockedIPv4:[]uint32{ip}},421342,421342,"local_env",nil,filter)
	if err!=nil{t.Fatal(err)}
	t.Setenv(guardedExpectedDigestEnv,"sha256:"+strings.Repeat("0",64))
	if err:=runGuardedAgent(argv);err==nil||!strings.Contains(err.Error(),"digest mismatch"){t.Fatalf("mismatched policy must refuse launch: %v",err)}
	if _,err:=os.Stat(marker);!os.IsNotExist(err){t.Fatalf("payload ran or marker error: %v",err)}
	t.Setenv(guardedExpectedDigestEnv,digest)
	var logs bytes.Buffer
	old:=log.Writer();log.SetOutput(&logs);defer log.SetOutput(old)
	if err:=runGuardedAgent(argv);err!=nil{t.Fatalf("matching digest launch: %v\n%s",err,logs.String())}
	if got,err:=os.ReadFile(marker);err!=nil||string(got)!="ran"{t.Fatalf("positive payload marker: %q %v",got,err)}
	if !strings.Contains(logs.String(),"guarded_policy_snapshot schema="+guardedPolicySchema+" digest="+digest+" cgroup="){
		t.Fatalf("missing matching snapshot receipt: %s",logs.String())
	}
	t.Logf("KERNEL PROOF: wrong digest refused before payload; matching digest launched under pinned policy: %s",digest)
}

func TestGuardedAggregatePolicyDigest(t *testing.T){
	t.Setenv(guardedHostProfileEnv,"strict")
	t.Setenv(guardedCPUBudgetEnv,"500")
	t.Setenv(guardedMemoryBudgetEnv,"134217728")
	t.Setenv(guardedPidsBudgetEnv,"64")
	setStorageFixtureEnv(t,"/mnt/gavel-unit-storage")
	f,err:=guardedSeccompFile(true);if err!=nil{t.Fatal(err)};defer f.Close()
	cfg:=LinuxEnforcerConfig{ProtectAll:true,TCPOnly:true}
	digest:=func()string{
		t.Helper()
		d,err:=guardedPolicyDigest(cfg,42,42,"local_env",nil,f);if err!=nil{t.Fatal(err)}
		return d
	}
	t.Setenv(aggregateParentEnv,"")
	if err:=os.Unsetenv(aggregateParentEnv);err!=nil{t.Fatal(err)}
	legacy:=digest()
	const base=`{"path":"/sys/fs/cgroup/envelope/aggregate","cpu_millicores":1000,"memory_bytes":268435456,"pids_max":128,"essential_path":"/sys/fs/cgroup/envelope/essential","reserve_cpu_millicores":500,"reserve_memory_bytes":67108864,"reserve_pids":32,"storage_pool":"/mnt/gavel-pool","storage_pool_bytes":33554432,"storage_pool_inodes":1024,"io_limits":["8:0 rbps=100 wbps=200 riops=300 wiops=400","8:1 rbps=500 wbps=600 riops=700 wiops=800"]}`
	t.Setenv(aggregateParentEnv,base)
	bound:=digest()
	if bound==legacy{t.Fatal("aggregate contract not bound")}
	t.Setenv(guardedExpectedDigestEnv,bound)
	if err:=verifyGuardedPolicyDigest(bound);err!=nil{t.Fatal(err)}
	for _,tc:=range []struct{name,old,new string}{
		{"parent path","/envelope/aggregate","/envelope/other"},
		{"CPU","cpu_millicores\":1000","cpu_millicores\":1100"},
		{"memory","memory_bytes\":268435456","memory_bytes\":272629760"},
		{"PID","pids_max\":128","pids_max\":129"},
		{"reserve","reserve_pids\":32","reserve_pids\":33"},
		{"storage","storage_pool_inodes\":1024","storage_pool_inodes\":1025"},
		{"IO","rbps=100","rbps=101"},
	}{
		t.Run(tc.name,func(t *testing.T){
			t.Setenv(aggregateParentEnv,strings.Replace(base,tc.old,tc.new,1))
			if err:=verifyGuardedPolicyDigest(digest());err==nil{t.Fatal("changed contract accepted")}
		})
	}
	t.Setenv(aggregateParentEnv,strings.Replace(base,"8:0 rbps=100 wbps=200 riops=300 wiops=400\",\"8:1 rbps=500 wbps=600 riops=700 wiops=800","8:1 wiops=800 riops=700 wbps=600 rbps=500\",\"8:0 wiops=400 riops=300 wbps=200 rbps=100",1))
	if got:=digest();got!=bound{t.Fatal("equivalent I/O ordering changed digest")}
	if err:=os.Unsetenv(aggregateParentEnv);err!=nil{t.Fatal(err)}
	if got:=digest();got!=legacy||verifyGuardedPolicyDigest(got)==nil{t.Fatal("missing aggregate accepted or legacy digest changed")}
	t.Setenv(aggregateParentEnv,strings.Replace(base,"\"pids_max\":128","\"pids_max\":128,\"pids_max\":129",1))
	if _,err:=guardedPolicyDigest(cfg,42,42,"local_env",nil,f);err==nil{t.Fatal("ambiguous aggregate accepted")}
}

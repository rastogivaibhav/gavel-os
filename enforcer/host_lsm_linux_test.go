//go:build linux

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

func TestHostLSMActiveListAndPrivileges(t *testing.T) {
	for _, raw := range []string{"capability,bpf", "capability,landlock,yama,bpf\n", "bpf"} {
		if err := parseActiveHostLSM(raw); err != nil { t.Fatalf("valid list: %v", err) }
	}
	for _, raw := range []string{"", "capability,apparmor", "capability,,bpf", "bpf,bpf", "BPF", " bpf", "bpf\n\n", strings.Repeat("x",4097)} {
		if err := parseActiveHostLSM(raw); err == nil { t.Fatal("accepted unavailable or malformed LSM list") }
	}
	for _, tc := range []struct{mask uint64; want bool}{
		{0,false}, {1<<39,false}, {1<<38,false}, {1<<21,true}, {1<<39|1<<38,true},
	}{
		if hostLSMPrivilege(tc.mask) != tc.want { t.Fatalf("privilege mask %x",tc.mask) }
	}
}

func TestHostLSMProbePassThroughAndHook(t *testing.T) {
	want := asm.Instructions{asm.LoadMem(asm.R0, asm.R1, 8, asm.DWord), asm.Return()}
	if !reflect.DeepEqual(hostLSMProbeInstructions(),want) { t.Fatal("probe must return the previous LSM decision verbatim") }
	valid := func() *btf.Func {
		return &btf.Func{Name:"bpf_lsm_file_open", Type:&btf.FuncProto{
			Return:&btf.Int{Name:"int",Size:4,Encoding:btf.Signed},
			Params:[]btf.FuncParam{{Name:"file",Type:&btf.Pointer{Target:&btf.Struct{Name:"file"}}}},
		}}
	}
	if err:=verifyHostLSMHook(valid());err!=nil{t.Fatal(err)}
	for _, change := range []func(*btf.Func){
		func(f *btf.Func){f.Name="wrong"},
		func(f *btf.Func){f.Type=&btf.Int{}},
		func(f *btf.Func){f.Type.(*btf.FuncProto).Params=nil},
		func(f *btf.Func){f.Type.(*btf.FuncProto).Return=&btf.Int{Size:8,Encoding:btf.Signed}},
		func(f *btf.Func){f.Type.(*btf.FuncProto).Return=&btf.Int{Size:4,Encoding:btf.Unsigned}},
		func(f *btf.Func){f.Type.(*btf.FuncProto).Params[0].Type=&btf.Int{}},
		func(f *btf.Func){f.Type.(*btf.FuncProto).Params[0].Type=&btf.Pointer{Target:&btf.Struct{Name:"wrong"}}},
	}{
		f:=valid();change(f)
		if err:=verifyHostLSMHook(f);err==nil{t.Fatal("accepted incompatible hook")}
	}
}

func TestHostLSMProbeTagConcreteEndian(t *testing.T) {
	order := hostDeviceInstructionByteOrder(binary.NativeEndian)
	if order != binary.LittleEndian && order != binary.BigEndian {
		t.Fatal("expected concrete assembler byte order")
	}
	tag, err := hostLSMProbeInstructions().Tag(order)
	if err != nil { t.Fatal(err) }
	if err := verifyHostLSMProbeTag(tag); err != nil {
		t.Fatalf("exact probe tag rejected: %v", err)
	}
	other := asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}
	wrong, err := other.Tag(order)
	if err != nil { t.Fatal(err) }
	if wrong == tag { t.Fatal("fixture tags must differ") }
	for _, bad := range []string{"", "0000000000000000", "zzzzzzzzzzzzzzzz", "abc", tag+"00", wrong} {
		if err := verifyHostLSMProbeTag(bad); err == nil {
			t.Fatalf("invalid probe tag accepted: %q", bad)
		}
	}
}

type hostLSMFixtureCloser struct { name string; steps *[]string; fault bool }
func (c hostLSMFixtureCloser) Close() error {
	*c.steps=append(*c.steps,"close-"+c.name)
	if c.fault { return fmt.Errorf("fixture close error") }
	return nil
}

func TestHostLSMProbeStageFailures(t *testing.T) {
	for _, tc := range []struct{fault string; want []string}{
		{"discover",[]string{"discover"}},
		{"load",[]string{"discover","load"}},
		{"attach",[]string{"discover","load","attach","close-program"}},
		{"verify",[]string{"discover","load","attach","verify","close-link","close-program"}},
		{"identity",[]string{"discover","load","attach","verify","close-link","close-program"}},
		{"close-link",[]string{"discover","load","attach","verify","close-link","close-program"}},
		{"close-program",[]string{"discover","load","attach","verify","close-link","close-program"}},
		{"gone",[]string{"discover","load","attach","verify","close-link","close-program","gone"}},
		{"",[]string{"discover","load","attach","verify","close-link","close-program","gone"}},
	}{
		t.Run(tc.fault,func(t *testing.T){
			var steps []string
			fail:=func(stage string)error{steps=append(steps,stage);if stage==tc.fault{return errors.New("fixture fault")};return nil}
			ops:=hostLSMProbeOps{
				discover:func()(uint32,error){return 7,fail("discover")},
				load:func()(io.Closer,error){if err:=fail("load");err!=nil{return nil,err};return hostLSMFixtureCloser{"program",&steps,tc.fault=="close-program"},nil},
				attach:func(io.Closer)(io.Closer,error){if err:=fail("attach");err!=nil{return nil,err};return hostLSMFixtureCloser{"link",&steps,tc.fault=="close-link"},nil},
				verify:func(io.Closer,io.Closer,uint32)(hostLSMEvidence,error){e:=hostLSMEvidence{7,8,9};if tc.fault=="identity"{e.Link=0};return e,fail("verify")},
				gone:func(hostLSMEvidence)error{return fail("gone")},
			}
			e,err:=executeHostLSMProbe(ops)
			if tc.fault=="" {if err!=nil||e!=(hostLSMEvidence{7,8,9}){t.Fatalf("valid proof: %v %v",e,err)}} else if err==nil||e!=(hostLSMEvidence{}){t.Fatalf("failure advertised capability: %v %v",e,err)}
			if !reflect.DeepEqual(steps,tc.want){t.Fatalf("unexpected stage sequence: %v",steps)}
		})
	}
}

func TestHostLSMCapabilityContract(t *testing.T) {
	for _,tc:=range []struct{raw string; set bool; err bool; calls int}{
		{"",false,false,0},{"",true,true,0},{"optional",true,true,0},{" required",true,true,0},{"protection-required",true,true,0},{"required",true,false,1},
	}{
		calls:=0
		err:=checkHostLSMCapabilityContract(tc.raw,tc.set,func()(hostLSMEvidence,error){calls++;return hostLSMEvidence{7,8,9},nil})
		if (err!=nil)!=tc.err||calls!=tc.calls{t.Fatalf("contract %q set=%t err=%v calls=%d",tc.raw,tc.set,err,calls)}
	}
	for _,probe:=range []func()(hostLSMEvidence,error){
		func()(hostLSMEvidence,error){return hostLSMEvidence{},errors.New("fixture unavailable")},
		func()(hostLSMEvidence,error){return hostLSMEvidence{},nil},
	}{
		if err:=checkHostLSMCapabilityContract("required",true,probe);err==nil{t.Fatal("missing capability allowed")}
	}
}

func TestKernelHostLSMCapability(t *testing.T) {
	if os.Getenv("GAVEL_RUN_KERNEL_TESTS")!="1"{t.Skip("requires authorized isolated VM")}
	if os.Geteuid()!=0{t.Fatal("requires root")}
	// Actual discovery is reported independently of version or build config.
	active,readErr:=os.ReadFile(hostLSMActivePath)
	if readErr==nil && len(active)<=4096 { t.Logf("BPF LSM discovery active=%q",string(active)) } else { t.Logf("BPF LSM discovery active-list unavailable: %v",readErr) }
	_,btfErr:=os.Stat(hostLSMBTFPath)
	t.Logf("BPF LSM discovery kernel=%s BTF available=%t effective_privileges=%t",readKernelVersion(),btfErr==nil,hostLSMPrivilege(readEffectiveCapabilityMask()))
	marker:=filepath.Join(t.TempDir(),"unexpected-launch")
	argv:=[]string{"/usr/bin/touch",marker}
	assertRefused:=func(){
		t.Helper()
		err:=runGuardedAgent(argv)
		if err==nil||!strings.Contains(err.Error(),"BPF LSM prerequisite"){t.Fatalf("guarded launch did not fail at required capability: %v",err)}
		if _,err:=os.Lstat(marker);!os.IsNotExist(err){t.Fatal("refused launch executed payload")}
		_,err=hostAdmissionCommand(hostAdmissionRequest{})
		if err==nil||!strings.Contains(err.Error(),"BPF LSM prerequisite"){t.Fatalf("systemd admission did not fail at required capability: %v",err)}
	}
	t.Setenv(hostLSMCapabilityEnv,"")
	assertRefused()
	t.Setenv(hostLSMCapabilityEnv,"required")
	evidence,err:=probeHostLSMCapability()
	if err!=nil{
		t.Logf("BPF LSM POSITIVE ATTACH QUALIFICATION BLOCKED: %v",err)
		assertRefused()
		t.Log("KERNEL PROOF: explicit BPF LSM prerequisite refused guarded and systemd admission before payload or admission side effects")
		// Unsupported/missing prerequisites are a qualified negative control,
		// not a positive attach pass. Once discovery succeeds, load/attach/
		// readback/cleanup failure needs investigation, not a green substitute.
		if !strings.HasPrefix(err.Error(),"discovery:"){t.Fatalf("BPF LSM discovered but actual installation qualification failed: %v",err)}
		return
	}
	if err:=requireHostLSMCapability();err!=nil{t.Fatalf("explicit capability recheck: %v",err)}
	t.Logf("KERNEL PROOF: BPF LSM capability verified hook=%s BTF=%d program=%d link=%d owned objects absent after cleanup; no operative denial policy",hostLSMHook,evidence.Target,evidence.Program,evidence.Link)
}

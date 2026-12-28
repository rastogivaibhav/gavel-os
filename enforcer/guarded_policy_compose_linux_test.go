//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"slices"
	"testing"
)

func TestComposeGuardedTCPDenials(t *testing.T) {
	endpoints := func(values ...string) [][20]byte {
		t.Helper()
		if values == nil { values = []string{} }
		raw, err := json.Marshal(values)
		if err != nil { t.Fatal(err) }
		keys, err := parseGuardedTCPAllow(string(raw))
		if err != nil { t.Fatal(err) }
		return keys
	}
	v4 := func(s string) uint32 {
		t.Helper()
		ip, err := parseIPv4(s)
		if err != nil { t.Fatal(err) }
		return ip
	}
	v6 := func(s string) [16]byte {
		t.Helper()
		ip, err := parseIPv6(s)
		if err != nil { t.Fatal(err) }
		return ip
	}
	a, b, c, d, e := "192.0.2.1:443", "192.0.2.1:8443", "192.0.2.2:443", "[2001:db8::1]:443", "[2001:db8::2]:8443"
	keys := endpoints(a,b,c,d,e,"[::ffff:192.0.2.1]:443")
	if len(keys)!=5 { t.Fatal("fixture mapped alias not canonicalized") }
	local := LinuxEnforcerConfig{ProtectAll:true,TCPOnly:true,AllowedTCP:keys}
	for _, tc := range []struct{
		name string
		local LinuxEnforcerConfig
		remote LinuxEnforcerConfig
		want [][20]byte
	}{
		{"unchanged",local,LinuxEnforcerConfig{},endpoints(a,b,c,d,e)},
		{"all-ports-ipv4",local,LinuxEnforcerConfig{BlockedIPv4:[]uint32{v4("192.0.2.1")}},endpoints(c,d,e)},
		{"mapped-ipv4",local,LinuxEnforcerConfig{BlockedIPv4:[]uint32{v4("::ffff:192.0.2.1")}},endpoints(c,d,e)},
		{"native-ipv6",local,LinuxEnforcerConfig{BlockedIPv6:[][16]byte{v6("2001:db8::1")}},endpoints(a,b,c,e)},
		{"both-families",local,LinuxEnforcerConfig{BlockedIPv4:[]uint32{v4("192.0.2.1")},BlockedIPv6:[][16]byte{v6("2001:db8::1")}},endpoints(c,e)},
		{"irrelevant-deny-cannot-add-allow",local,LinuxEnforcerConfig{BlockedIPv4:[]uint32{v4("192.0.2.99")}},endpoints(a,b,c,d,e)},
		{"deny-all",local,LinuxEnforcerConfig{BlockedIPv4:[]uint32{v4("192.0.2.1"),v4("192.0.2.2")},BlockedIPv6:[][16]byte{v6("2001:db8::1"),v6("2001:db8::2")}},endpoints()},
		{"empty-local",LinuxEnforcerConfig{ProtectAll:true,TCPOnly:true},LinuxEnforcerConfig{},endpoints()},
		{"empty-local-with-denials",LinuxEnforcerConfig{ProtectAll:true,TCPOnly:true},LinuxEnforcerConfig{BlockedIPv4:[]uint32{v4("192.0.2.1")}},endpoints()},
	} {
		t.Run(tc.name,func(t *testing.T){
			lBefore := slices.Clone(tc.local.AllowedTCP)
			r4Before := slices.Clone(tc.remote.BlockedIPv4)
			r6Before := slices.Clone(tc.remote.BlockedIPv6)
			out,err:=composeGuardedTCPDenials(tc.local,tc.remote)
			if err!=nil {t.Fatal(err)}
			if !out.ProtectAll || !out.TCPOnly || !linuxPolicyConfigured(out) ||
				len(out.BlockedIPv4)!=0 || len(out.BlockedIPv6)!=0 || len(out.MonitoredPIDs)!=0 || out.Proxy!=(LinuxProxyConfig{}) {
				t.Fatal("output is not representable as strict TCP-only config")
			}
			if len(out.AllowedTCP)!=len(tc.want){t.Fatalf("unexpected endpoint count: %d want %d",len(out.AllowedTCP),len(tc.want))}
			for _,key:=range tc.want{if !slices.Contains(out.AllowedTCP,key){t.Fatalf("missing expected key %x",key)}}
			for i,key:=range out.AllowedTCP{
				if !slices.Contains(lBefore,key){t.Fatal("composition widened local allowlist")}
				if i>0 && bytes.Compare(out.AllowedTCP[i-1][:],key[:])>=0{t.Fatal("noncanonical output")}
			}
			if len(out.AllowedTCP)>0 {out.AllowedTCP[0][0]^=1}
			if !slices.Equal(tc.local.AllowedTCP,lBefore)||!slices.Equal(tc.remote.BlockedIPv4,r4Before)||!slices.Equal(tc.remote.BlockedIPv6,r6Before){t.Fatal("input mutated or shared output backing array")}
		})
	}
	// Permuted and repeated parsed keys must give byte-identical output.
	permuted:=local
	permuted.AllowedTCP=append(slices.Clone(keys),keys[0],keys[2])
	slices.Reverse(permuted.AllowedTCP)
	remote:=LinuxEnforcerConfig{BlockedIPv4:[]uint32{v4("192.0.2.1"),v4("192.0.2.99")},BlockedIPv6:[][16]byte{v6("2001:db8::1"),v6("2001:db8::99")}}
	first,err:=composeGuardedTCPDenials(local,remote);if err!=nil{t.Fatal(err)}
	repeated:=remote
	repeated.BlockedIPv4=append(slices.Clone(remote.BlockedIPv4),remote.BlockedIPv4[0])
	repeated.BlockedIPv6=append(slices.Clone(remote.BlockedIPv6),remote.BlockedIPv6[0])
	slices.Reverse(repeated.BlockedIPv4);slices.Reverse(repeated.BlockedIPv6)
	second,err:=composeGuardedTCPDenials(permuted,repeated);if err!=nil{t.Fatal(err)}
	if !slices.Equal(first.AllowedTCP,second.AllowedTCP){t.Fatal("permutation or duplicates changed output")}
}

func TestComposeGuardedTCPDenialsRejectsInvalidConfig(t *testing.T) {
	keys,err:=parseGuardedTCPAllow(`["192.0.2.1:443"]`);if err!=nil{t.Fatal(err)}
	local:=LinuxEnforcerConfig{ProtectAll:true,TCPOnly:true,AllowedTCP:keys}
	for _,tc:=range []struct{name string; change func(*LinuxEnforcerConfig)}{
		{"local-scope",func(c *LinuxEnforcerConfig){c.ProtectAll=false}},
		{"local-tcp",func(c *LinuxEnforcerConfig){c.TCPOnly=false}},
		{"local-pid",func(c *LinuxEnforcerConfig){c.MonitoredPIDs=[]uint32{1}}},
		{"local-v4",func(c *LinuxEnforcerConfig){c.BlockedIPv4=[]uint32{1}}},
		{"local-v6",func(c *LinuxEnforcerConfig){c.BlockedIPv6=[][16]byte{{1}}}},
		{"local-proxy",func(c *LinuxEnforcerConfig){c.Proxy=LinuxProxyConfig{Port:443}}},
		{"zero-port",func(c *LinuxEnforcerConfig){c.AllowedTCP[0][16]=0;c.AllowedTCP[0][17]=0}},
		{"bad-padding",func(c *LinuxEnforcerConfig){c.AllowedTCP[0][19]=1}},
		{"unspecified-v4",func(c *LinuxEnforcerConfig){copy(c.AllowedTCP[0][:16],[]byte{0,0,0,0,0,0,0,0,0,0,255,255,0,0,0,0})}},
		{"unspecified-v6",func(c *LinuxEnforcerConfig){clear(c.AllowedTCP[0][:16])}},
		{"multicast-v4",func(c *LinuxEnforcerConfig){c.AllowedTCP[0][12]=224}},
		{"multicast-v6",func(c *LinuxEnforcerConfig){c.AllowedTCP[0][0]=255}},
		{"oversize",func(c *LinuxEnforcerConfig){c.AllowedTCP=make([][20]byte,1025)}},
	}{
		t.Run(tc.name,func(t *testing.T){
			bad:=local;bad.AllowedTCP=slices.Clone(keys);tc.change(&bad)
			if _,err:=composeGuardedTCPDenials(bad,LinuxEnforcerConfig{});err==nil{t.Fatal("invalid local config accepted")}
		})
	}
	for _,tc:=range []struct{name string; remote LinuxEnforcerConfig}{
		{"remote-protectall",LinuxEnforcerConfig{ProtectAll:true}},
		{"remote-tcp",LinuxEnforcerConfig{TCPOnly:true}},
		{"remote-allow",LinuxEnforcerConfig{AllowedTCP:keys}},
		{"remote-pid",LinuxEnforcerConfig{MonitoredPIDs:[]uint32{1}}},
		{"remote-proxy",LinuxEnforcerConfig{Proxy:LinuxProxyConfig{Enabled:1,IPv4:1,Port:443}}},
		{"remote-dormant-proxy",LinuxEnforcerConfig{Proxy:LinuxProxyConfig{Port:443}}},
		{"remote-mapped-v6",LinuxEnforcerConfig{BlockedIPv6:[][16]byte{netip.MustParseAddr("::ffff:192.0.2.1").As16()}}},
	}{
		t.Run(tc.name,func(t *testing.T){
			if _,err:=composeGuardedTCPDenials(local,tc.remote);err==nil{t.Fatal("unsupported remote config accepted")}
		})
	}
}

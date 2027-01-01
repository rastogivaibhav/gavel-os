//go:build linux

package main

import (
 "os"
 "path/filepath"
 "testing"
)

// Opt-in only for the separate pinned-wrapper CI comparison. The default
// kernel regression suite retains its original execution path and thresholds.
func artexFixtureArgv(t *testing.T, argv []string) []string {
 t.Helper()
 wrapper:=os.Getenv("GAVEL_ARTEX_COMPONENT")
 if wrapper=="" {return argv}
 if os.Getenv("GAVEL_RUN_KERNEL_TESTS")!="1" || os.Geteuid()!=0 || !filepath.IsAbs(wrapper) {
  t.Fatal("ARTEX fixture requires authorized disposable CI and absolute wrapper")
 }
 t.Log("ARTEX wrapper enabled for bounded fixture:", filepath.Base(argv[0]))
 return append([]string{wrapper,"--landlock=off","15000","--"},argv...)
}

func artexFixturePaths(t *testing.T, read, execute []string)([]string,[]string){
 t.Helper()
 if wrapper:=os.Getenv("GAVEL_ARTEX_COMPONENT");wrapper!="" {
  if !filepath.IsAbs(wrapper){t.Fatal("invalid wrapper path")}
  read=append(read,wrapper)
  execute=append(execute,wrapper)
 }
 return read,execute
}

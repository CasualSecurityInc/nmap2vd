package nmap2vd

import "testing"

func TestParseOutputFlagsAllowsInterspersedFlags(t *testing.T) {
	positionals, outdir, force, err := ParseOutputFlags([]string{"scan.xml", "-o", "out", "--force"})
	if err != nil {
		t.Fatalf("ParseOutputFlags() error = %v", err)
	}
	if len(positionals) != 1 || positionals[0] != "scan.xml" {
		t.Fatalf("positionals = %#v, want scan.xml", positionals)
	}
	if outdir != "out" {
		t.Fatalf("outdir = %q, want out", outdir)
	}
	if !force {
		t.Fatal("force = false, want true")
	}
}

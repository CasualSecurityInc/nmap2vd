package nmap2vd

import (
	"strings"
	"testing"
)

func TestParseFile(t *testing.T) {
	scan, err := ParseFile("../../testdata/basic.xml")
	if err != nil {
		t.Fatalf("ParseFile() error = %v", err)
	}
	if got, want := len(scan.Hosts), 2; got != want {
		t.Fatalf("len(Hosts) = %d, want %d", got, want)
	}
	host := scan.Hosts[0]
	if got, want := host.ID, "192_0_2_10"; got != want {
		t.Errorf("host.ID = %q, want %q", got, want)
	}
	if got, want := host.PreferredHostname, "web1.example.test"; got != want {
		t.Errorf("PreferredHostname = %q, want %q", got, want)
	}
	if got, want := len(host.Ports), 3; got != want {
		t.Errorf("len(Ports) = %d, want %d", got, want)
	}
	if got, want := host.Ports[1].Scripts[0].KVs[0].Path, "subject.commonName"; got != want {
		t.Errorf("script kv path = %q, want %q", got, want)
	}
}

func TestParseRejectsNonNmapXML(t *testing.T) {
	_, err := Parse(strings.NewReader("<root></root>"))
	if err == nil {
		t.Fatal("Parse() error = nil, want error")
	}
	if !strings.Contains(err.Error(), "not nmaprun") {
		t.Fatalf("Parse() error = %q, want root explanation", err)
	}
}

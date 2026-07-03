package nmap2vd

import "testing"

func TestDiff(t *testing.T) {
	oldScan, err := ParseFile("../../testdata/old.xml")
	if err != nil {
		t.Fatalf("ParseFile(old) error = %v", err)
	}
	newScan, err := ParseFile("../../testdata/new.xml")
	if err != nil {
		t.Fatalf("ParseFile(new) error = %v", err)
	}
	deltas := Diff(oldScan, newScan)
	types := map[string]bool{}
	for _, delta := range deltas {
		types[delta.ChangeType] = true
	}
	for _, want := range []string{"new_host", "removed_host", "new_port", "removed_port", "service_changed", "script_changed"} {
		if !types[want] {
			t.Fatalf("missing delta type %q in %#v", want, deltas)
		}
	}
}

package nmap2vd

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteWorkbook(t *testing.T) {
	scan, err := ParseFile("../../testdata/basic.xml")
	if err != nil {
		t.Fatalf("ParseFile() error = %v", err)
	}
	outdir := filepath.Join(t.TempDir(), "out")
	if err := WriteWorkbook(outdir, "test", WorkbookConvert, []string{"basic.xml"}, scan, nil, ConvertOptions{}); err != nil {
		t.Fatalf("WriteWorkbook() error = %v", err)
	}

	tests := []struct {
		name    string
		file    string
		header  []string
		minRows int
	}{
		{name: "hosts", file: "hosts.tsv", header: []string{"host_id", "addresses", "preferred_hostname", "status", "latency_ms", "reason", "start_time", "end_time", "open_port_count", "service_count", "finding_count"}, minRows: 2},
		{name: "ports", file: "ports.tsv", header: []string{"host_id", "address", "proto", "port", "state", "reason", "service", "product", "version", "extrainfo", "tunnel", "cpe", "confidence"}, minRows: 3},
		{name: "findings", file: "findings.tsv", header: []string{"host_id", "address", "proto", "port", "category", "signal", "explanation", "service", "product"}, minRows: 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rows := readTSV(t, filepath.Join(outdir, "sheets", tt.file))
			if got := rows[0]; !sameStrings(got, tt.header) {
				t.Fatalf("header = %#v, want %#v", got, tt.header)
			}
			if got := len(rows) - 1; got < tt.minRows {
				t.Fatalf("data rows = %d, want at least %d", got, tt.minRows)
			}
		})
	}
	if _, err := os.Stat(filepath.Join(outdir, "vd-open.sh")); err != nil {
		t.Fatalf("vd-open.sh missing: %v", err)
	}
	script, err := os.ReadFile(filepath.Join(outdir, "vd-open.sh"))
	if err != nil {
		t.Fatalf("read vd-open.sh: %v", err)
	}
	if strings.Contains(string(script), "--play") {
		t.Fatalf("vd-open.sh contains --play; helper should open stable TSV sheets only")
	}
}

func TestWriteWorkbookRefusesExistingOutdir(t *testing.T) {
	scan, err := ParseFile("../../testdata/basic.xml")
	if err != nil {
		t.Fatalf("ParseFile() error = %v", err)
	}
	outdir := t.TempDir()
	err = WriteWorkbook(outdir, "test", WorkbookConvert, []string{"basic.xml"}, scan, nil, ConvertOptions{})
	if err == nil {
		t.Fatal("WriteWorkbook() error = nil, want existing directory error")
	}
}

func readTSV(t *testing.T, path string) [][]string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open TSV: %v", err)
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.Comma = '\t'
	rows, err := r.ReadAll()
	if err != nil {
		t.Fatalf("read TSV: %v", err)
	}
	return rows
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

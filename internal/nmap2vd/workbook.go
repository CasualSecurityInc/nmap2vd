package nmap2vd

import (
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type ConvertOptions struct {
	Force bool
}

type WorkbookKind string

const (
	WorkbookConvert WorkbookKind = "convert"
	WorkbookDiff    WorkbookKind = "diff"
)

type WorkbookManifest struct {
	Tool       string       `json:"tool"`
	Version    string       `json:"version"`
	Kind       WorkbookKind `json:"kind"`
	Generated  string       `json:"generated"`
	Inputs     []string     `json:"inputs"`
	Sheets     []string     `json:"sheets"`
	Views      []string     `json:"views"`
	HostCount  int          `json:"host_count"`
	PortCount  int          `json:"port_count"`
	DeltaCount int          `json:"delta_count,omitempty"`
}

func DefaultOutputDir(input string) string {
	base := filepath.Base(input)
	ext := filepath.Ext(base)
	if ext != "" {
		base = strings.TrimSuffix(base, ext)
	}
	if base == "" || base == "." || base == string(filepath.Separator) {
		base = "scan"
	}
	return "nmap2vd-" + base
}

func ConvertFile(input, outdir, version string, opts ConvertOptions) error {
	scan, err := ParseFile(input)
	if err != nil {
		return err
	}
	return WriteWorkbook(outdir, version, WorkbookConvert, []string{input}, scan, nil, opts)
}

func WriteWorkbook(outdir, version string, kind WorkbookKind, inputs []string, scan *Scan, deltas []Delta, opts ConvertOptions) error {
	if err := prepareOutdir(outdir, opts.Force); err != nil {
		return err
	}
	for _, dir := range []string{filepath.Join(outdir, "sheets"), filepath.Join(outdir, "views")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create workbook directory: %w", err)
		}
	}

	var sheets []string
	writeSheet := func(name string, header []string, rows [][]string) error {
		rel := filepath.Join("sheets", name)
		if err := writeTSV(filepath.Join(outdir, rel), header, rows); err != nil {
			return err
		}
		sheets = append(sheets, rel)
		return nil
	}

	hostRows, addressRows, hostnameRows, portRows, scriptRows, scriptKVRows, serviceRows, osRows, findingRows, metaRows := buildRows(scan)
	if err := writeSheet("hosts.tsv", []string{"host_id", "addresses", "preferred_hostname", "status", "latency_ms", "reason", "start_time", "end_time", "open_port_count", "service_count", "finding_count"}, hostRows); err != nil {
		return err
	}
	if err := writeSheet("addresses.tsv", []string{"host_id", "address", "addr_type", "vendor"}, addressRows); err != nil {
		return err
	}
	if err := writeSheet("hostnames.tsv", []string{"host_id", "hostname", "type"}, hostnameRows); err != nil {
		return err
	}
	if err := writeSheet("ports.tsv", []string{"host_id", "address", "proto", "port", "state", "reason", "service", "product", "version", "extrainfo", "tunnel", "cpe", "confidence"}, portRows); err != nil {
		return err
	}
	if err := writeSheet("scripts.tsv", []string{"host_id", "address", "proto", "port", "script_id", "output"}, scriptRows); err != nil {
		return err
	}
	if err := writeSheet("script_kv.tsv", []string{"host_id", "address", "proto", "port", "script_id", "path", "key", "value", "raw"}, scriptKVRows); err != nil {
		return err
	}
	if err := writeSheet("services.tsv", []string{"service", "product", "version", "port_count", "host_count", "ports", "hosts"}, serviceRows); err != nil {
		return err
	}
	if err := writeSheet("os.tsv", []string{"host_id", "address", "os_name", "accuracy", "line", "class_type", "vendor", "family", "generation", "class_accuracy", "cpe"}, osRows); err != nil {
		return err
	}
	if err := writeSheet("findings.tsv", []string{"host_id", "address", "proto", "port", "category", "signal", "explanation", "service", "product"}, findingRows); err != nil {
		return err
	}
	if err := writeSheet("scan_meta.tsv", []string{"key", "value"}, metaRows); err != nil {
		return err
	}
	if kind == WorkbookDiff {
		rows := deltaRows(deltas)
		if err := writeSheet("deltas.tsv", []string{"change_type", "host_id", "address", "proto", "port", "old_state", "new_state", "old_service_banner", "new_service_banner", "old_script_hash", "new_script_hash"}, rows); err != nil {
			return err
		}
	}

	views := []string{"views/overview.vdj", "views/web.vdj", "views/remote-admin.vdj", "views/scripts.vdj", "views/findings.vdj"}
	for _, view := range views {
		if err := writeView(filepath.Join(outdir, view), filepath.Base(view)); err != nil {
			return err
		}
	}
	if err := writeOpenScripts(outdir); err != nil {
		return err
	}
	if err := writeReadme(outdir, kind); err != nil {
		return err
	}

	manifest := WorkbookManifest{
		Tool: "nmap2vd", Version: version, Kind: kind, Generated: time.Now().UTC().Format(time.RFC3339),
		Inputs: inputs, Sheets: sheets, Views: views, HostCount: len(scan.Hosts), PortCount: len(portRows), DeltaCount: len(deltas),
	}
	if err := writeJSON(filepath.Join(outdir, "manifest.json"), manifest); err != nil {
		return err
	}
	return nil
}

func prepareOutdir(outdir string, force bool) error {
	if outdir == "" {
		return fmt.Errorf("output directory is required")
	}
	if _, err := os.Stat(outdir); err == nil {
		if !force {
			return fmt.Errorf("output directory %q already exists; pass --force to overwrite", outdir)
		}
		if err := os.RemoveAll(outdir); err != nil {
			return fmt.Errorf("remove existing output directory: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat output directory: %w", err)
	}
	return os.MkdirAll(outdir, 0o755)
}

func buildRows(scan *Scan) ([][]string, [][]string, [][]string, [][]string, [][]string, [][]string, [][]string, [][]string, [][]string, [][]string) {
	findings := BuildFindings(scan)
	findingsByHost := map[string]int{}
	for _, finding := range findings {
		findingsByHost[finding.HostID]++
	}

	var hostRows, addressRows, hostnameRows, portRows, scriptRows, scriptKVRows, osRows, findingRows [][]string
	serviceGroups := map[string]*serviceGroup{}

	for _, host := range scan.Hosts {
		openPorts := 0
		serviceCount := 0
		for _, port := range host.Ports {
			if port.State == "open" {
				openPorts++
			}
			if port.Service.Name != "" {
				serviceCount++
			}
		}
		hostRows = append(hostRows, []string{
			host.ID, strings.Join(addressValues(host.Addresses), ","), host.PreferredHostname, host.Status, host.Latency,
			host.StatusReason, host.StartTime, host.EndTime, strconv.Itoa(openPorts), strconv.Itoa(serviceCount), strconv.Itoa(findingsByHost[host.ID]),
		})
		for _, addr := range host.Addresses {
			addressRows = append(addressRows, []string{host.ID, addr.Addr, addr.Type, addr.Vendor})
		}
		for _, hostname := range host.Hostnames {
			hostnameRows = append(hostnameRows, []string{host.ID, hostname.Name, hostname.Type})
		}
		for _, port := range host.Ports {
			cpe := strings.Join(port.Service.CPEs, ",")
			portRows = append(portRows, []string{
				host.ID, host.PreferredAddress, port.Protocol, port.PortID, port.State, port.Reason, port.Service.Name,
				port.Service.Product, port.Service.Version, port.Service.ExtraInfo, port.Service.Tunnel, cpe, port.Service.Confidence,
			})
			if port.State == "open" && port.Service.Name != "" {
				key := serviceKey(port.Service)
				group := serviceGroups[key]
				if group == nil {
					group = &serviceGroup{service: port.Service.Name, product: port.Service.Product, version: port.Service.Version, hosts: map[string]bool{}, ports: map[string]bool{}}
					serviceGroups[key] = group
				}
				group.hosts[host.ID] = true
				group.ports[port.Protocol+"/"+port.PortID] = true
				group.portCount++
			}
			for _, script := range port.Scripts {
				scriptRows = append(scriptRows, []string{host.ID, host.PreferredAddress, port.Protocol, port.PortID, script.ID, script.Output})
				for _, kv := range script.KVs {
					scriptKVRows = append(scriptKVRows, []string{host.ID, host.PreferredAddress, port.Protocol, port.PortID, script.ID, kv.Path, kv.Key, kv.Value, kv.Raw})
				}
			}
		}
		for _, script := range host.HostScripts {
			scriptRows = append(scriptRows, []string{host.ID, host.PreferredAddress, "", "", script.ID, script.Output})
			for _, kv := range script.KVs {
				scriptKVRows = append(scriptKVRows, []string{host.ID, host.PreferredAddress, "", "", script.ID, kv.Path, kv.Key, kv.Value, kv.Raw})
			}
		}
		for _, match := range host.OSMatches {
			if len(match.Classes) == 0 {
				osRows = append(osRows, []string{host.ID, host.PreferredAddress, match.Name, match.Accuracy, match.Line, "", "", "", "", "", ""})
				continue
			}
			for _, class := range match.Classes {
				osRows = append(osRows, []string{
					host.ID, host.PreferredAddress, match.Name, match.Accuracy, match.Line, class.Type, class.Vendor,
					class.OSFamily, class.OSGen, class.Accuracy, strings.Join(class.CPEs, ","),
				})
			}
		}
	}

	for _, finding := range findings {
		findingRows = append(findingRows, []string{
			finding.HostID, finding.Address, finding.Protocol, finding.Port, finding.Category,
			finding.Signal, finding.Explanation, finding.Service, finding.Product,
		})
	}

	serviceRows := serviceRows(serviceGroups)
	metaRows := [][]string{
		{"scanner", scan.Scanner},
		{"args", scan.Args},
		{"start", scan.Start},
		{"start_utc", scan.StartTime.Format(time.RFC3339)},
		{"version", scan.Version},
		{"host_count", strconv.Itoa(len(scan.Hosts))},
		{"port_count", strconv.Itoa(len(portRows))},
	}
	sortRows(hostRows, 0, 1)
	sortRows(addressRows, 0, 1)
	sortRows(hostnameRows, 0, 1)
	sortRows(portRows, 0, 2, 3)
	sortRows(scriptRows, 0, 2, 3, 4)
	sortRows(scriptKVRows, 0, 2, 3, 4, 5)
	sortRows(osRows, 0, 2)
	sortRows(findingRows, 0, 4, 3)
	return hostRows, addressRows, hostnameRows, portRows, scriptRows, scriptKVRows, serviceRows, osRows, findingRows, metaRows
}

type serviceGroup struct {
	service   string
	product   string
	version   string
	portCount int
	hosts     map[string]bool
	ports     map[string]bool
}

func serviceRows(groups map[string]*serviceGroup) [][]string {
	var rows [][]string
	for _, group := range groups {
		rows = append(rows, []string{
			group.service, group.product, group.version, strconv.Itoa(group.portCount), strconv.Itoa(len(group.hosts)),
			strings.Join(sortedSet(group.ports), ","), strings.Join(sortedSet(group.hosts), ","),
		})
	}
	sortRows(rows, 0, 1, 2)
	return rows
}

func writeTSV(path string, header []string, rows [][]string) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	defer f.Close()
	w := csv.NewWriter(f)
	w.Comma = '\t'
	w.UseCRLF = false
	if err := w.Write(header); err != nil {
		return fmt.Errorf("write %s header: %w", path, err)
	}
	for _, row := range rows {
		if err := w.Write(row); err != nil {
			return fmt.Errorf("write %s row: %w", path, err)
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return fmt.Errorf("flush %s: %w", path, err)
	}
	return nil
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("encode manifest: %w", err)
	}
	b = append(b, '\n')
	if err := os.WriteFile(path, b, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func writeReadme(outdir string, kind WorkbookKind) error {
	body := "# nmap2vd workbook\n\nOpen with VisiData:\n\n```sh\n./vd-open.sh\n```\n\nOr open the stable TSV sheets directly:\n\n```sh\nvd sheets/*.tsv\n```\n\nThe `views/*.vdj` files are best-effort presets. The TSV sheets are the stable interface.\n"
	if kind == WorkbookDiff {
		body += "\nDiff output includes `sheets/deltas.tsv`.\n"
	}
	if err := os.WriteFile(filepath.Join(outdir, "README.md"), []byte(body), 0o644); err != nil {
		return fmt.Errorf("write README: %w", err)
	}
	return nil
}

func writeOpenScripts(outdir string) error {
	sh := "#!/bin/sh\nset -eu\ncd \"$(dirname \"$0\")\"\nif [ -f views/overview.vdj ]; then\n  exec vd --play views/overview.vdj sheets/*.tsv\nfi\nexec vd sheets/*.tsv\n"
	if err := os.WriteFile(filepath.Join(outdir, "vd-open.sh"), []byte(sh), 0o755); err != nil {
		return fmt.Errorf("write vd-open.sh: %w", err)
	}
	ps1 := "Set-Location $PSScriptRoot\nif (Test-Path views/overview.vdj) {\n  vd --play views/overview.vdj sheets/*.tsv\n} else {\n  vd sheets/*.tsv\n}\n"
	if err := os.WriteFile(filepath.Join(outdir, "vd-open.ps1"), []byte(ps1), 0o644); err != nil {
		return fmt.Errorf("write vd-open.ps1: %w", err)
	}
	return nil
}

func writeView(path, name string) error {
	contents := "# Best-effort VisiData cmdlog preset generated by nmap2vd.\n# Open the TSV sheets directly if your VisiData version does not accept this file.\n"
	switch name {
	case "overview.vdj":
		contents += "# Suggested manual view: hosts.tsv sorted by finding_count and open_port_count.\n"
	case "web.vdj":
		contents += "# Suggested manual view: findings.tsv filtered to category == web.\n"
	case "remote-admin.vdj":
		contents += "# Suggested manual view: findings.tsv filtered to category == remote_admin.\n"
	case "scripts.vdj":
		contents += "# Suggested manual view: scripts.tsv sorted by script_id.\n"
	case "findings.vdj":
		contents += "# Suggested manual view: findings.tsv sorted by category.\n"
	}
	if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
		return fmt.Errorf("write view %s: %w", path, err)
	}
	return nil
}

func addressValues(addresses []Address) []string {
	out := make([]string, 0, len(addresses))
	for _, addr := range addresses {
		if addr.Addr != "" {
			out = append(out, addr.Addr)
		}
	}
	return out
}

func serviceKey(service Service) string {
	return strings.Join([]string{service.Name, service.Product, service.Version}, "\x00")
}

func sortedSet(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for v := range set {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func sortRows(rows [][]string, cols ...int) {
	sort.Slice(rows, func(i, j int) bool {
		for _, col := range cols {
			var a, b string
			if col < len(rows[i]) {
				a = rows[i][col]
			}
			if col < len(rows[j]) {
				b = rows[j][col]
			}
			if a != b {
				return a < b
			}
		}
		return strings.Join(rows[i], "\x00") < strings.Join(rows[j], "\x00")
	})
}

func hashScriptValues(values []string) string {
	if len(values) == 0 {
		return ""
	}
	sort.Strings(values)
	sum := sha256.Sum256([]byte(strings.Join(values, "\x00")))
	return hex.EncodeToString(sum[:])
}

package nmap2vd

import (
	"fmt"
	"sort"
	"strings"
)

type Delta struct {
	ChangeType       string
	HostID           string
	Address          string
	Protocol         string
	Port             string
	OldState         string
	NewState         string
	OldServiceBanner string
	NewServiceBanner string
	OldScriptHash    string
	NewScriptHash    string
}

type diffRecord struct {
	hostID        string
	address       string
	proto         string
	port          string
	state         string
	serviceBanner string
	scriptHash    string
}

func DiffFiles(oldInput, newInput, outdir, version string, opts ConvertOptions) error {
	oldScan, err := ParseFile(oldInput)
	if err != nil {
		return fmt.Errorf("parse old scan: %w", err)
	}
	newScan, err := ParseFile(newInput)
	if err != nil {
		return fmt.Errorf("parse new scan: %w", err)
	}
	deltas := Diff(oldScan, newScan)
	return WriteWorkbook(outdir, version, WorkbookDiff, []string{oldInput, newInput}, newScan, deltas, opts)
}

func Diff(oldScan, newScan *Scan) []Delta {
	oldHosts := hostSet(oldScan)
	newHosts := hostSet(newScan)
	oldRecords := portRecordMap(oldScan)
	newRecords := portRecordMap(newScan)
	var deltas []Delta

	for hostID, address := range newHosts {
		if _, ok := oldHosts[hostID]; !ok {
			deltas = append(deltas, Delta{ChangeType: "new_host", HostID: hostID, Address: address})
		}
	}
	for hostID, address := range oldHosts {
		if _, ok := newHosts[hostID]; !ok {
			deltas = append(deltas, Delta{ChangeType: "removed_host", HostID: hostID, Address: address})
		}
	}

	seen := map[string]bool{}
	for key, newRec := range newRecords {
		seen[key] = true
		oldRec, ok := oldRecords[key]
		if !ok {
			deltas = append(deltas, Delta{
				ChangeType: "new_port", HostID: newRec.hostID, Address: newRec.address, Protocol: newRec.proto, Port: newRec.port,
				NewState: newRec.state, NewServiceBanner: newRec.serviceBanner, NewScriptHash: newRec.scriptHash,
			})
			continue
		}
		if oldRec.state != newRec.state {
			deltas = append(deltas, Delta{
				ChangeType: "state_changed", HostID: newRec.hostID, Address: newRec.address, Protocol: newRec.proto, Port: newRec.port,
				OldState: oldRec.state, NewState: newRec.state, OldServiceBanner: oldRec.serviceBanner, NewServiceBanner: newRec.serviceBanner,
				OldScriptHash: oldRec.scriptHash, NewScriptHash: newRec.scriptHash,
			})
			continue
		}
		if oldRec.serviceBanner != newRec.serviceBanner {
			deltas = append(deltas, Delta{
				ChangeType: "service_changed", HostID: newRec.hostID, Address: newRec.address, Protocol: newRec.proto, Port: newRec.port,
				OldState: oldRec.state, NewState: newRec.state, OldServiceBanner: oldRec.serviceBanner, NewServiceBanner: newRec.serviceBanner,
				OldScriptHash: oldRec.scriptHash, NewScriptHash: newRec.scriptHash,
			})
		}
		if oldRec.scriptHash != newRec.scriptHash {
			deltas = append(deltas, Delta{
				ChangeType: "script_changed", HostID: newRec.hostID, Address: newRec.address, Protocol: newRec.proto, Port: newRec.port,
				OldState: oldRec.state, NewState: newRec.state, OldServiceBanner: oldRec.serviceBanner, NewServiceBanner: newRec.serviceBanner,
				OldScriptHash: oldRec.scriptHash, NewScriptHash: newRec.scriptHash,
			})
		}
	}
	for key, oldRec := range oldRecords {
		if seen[key] {
			continue
		}
		deltas = append(deltas, Delta{
			ChangeType: "removed_port", HostID: oldRec.hostID, Address: oldRec.address, Protocol: oldRec.proto, Port: oldRec.port,
			OldState: oldRec.state, OldServiceBanner: oldRec.serviceBanner, OldScriptHash: oldRec.scriptHash,
		})
	}

	sort.Slice(deltas, func(i, j int) bool {
		a := deltaSortKey(deltas[i])
		b := deltaSortKey(deltas[j])
		return a < b
	})
	return deltas
}

func hostSet(scan *Scan) map[string]string {
	out := map[string]string{}
	for _, host := range scan.Hosts {
		out[host.ID] = host.PreferredAddress
	}
	return out
}

func portRecordMap(scan *Scan) map[string]diffRecord {
	out := map[string]diffRecord{}
	for _, host := range scan.Hosts {
		for _, port := range host.Ports {
			var scripts []string
			for _, script := range port.Scripts {
				scripts = append(scripts, script.ID+"="+script.Output)
			}
			rec := diffRecord{
				hostID: host.ID, address: host.PreferredAddress, proto: port.Protocol, port: port.PortID,
				state: port.State, serviceBanner: banner(port.Service), scriptHash: hashScriptValues(scripts),
			}
			out[host.ID+"\x00"+port.Protocol+"\x00"+port.PortID] = rec
		}
	}
	return out
}

func banner(service Service) string {
	parts := []string{service.Name, service.Product, service.Version, service.ExtraInfo, service.Tunnel}
	var nonempty []string
	for _, part := range parts {
		if part != "" {
			nonempty = append(nonempty, part)
		}
	}
	return strings.Join(nonempty, " ")
}

func deltaRows(deltas []Delta) [][]string {
	rows := make([][]string, 0, len(deltas))
	for _, delta := range deltas {
		rows = append(rows, []string{
			delta.ChangeType, delta.HostID, delta.Address, delta.Protocol, delta.Port, delta.OldState, delta.NewState,
			delta.OldServiceBanner, delta.NewServiceBanner, delta.OldScriptHash, delta.NewScriptHash,
		})
	}
	return rows
}

func deltaSortKey(delta Delta) string {
	return strings.Join([]string{delta.HostID, delta.Protocol, delta.Port, delta.ChangeType}, "\x00")
}

package nmap2vd

import (
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

type nmapRunXML struct {
	XMLName xml.Name  `xml:"nmaprun"`
	Scanner string    `xml:"scanner,attr"`
	Args    string    `xml:"args,attr"`
	Start   string    `xml:"start,attr"`
	Version string    `xml:"version,attr"`
	Hosts   []hostXML `xml:"host"`
}

type hostXML struct {
	StartTime  string        `xml:"starttime,attr"`
	EndTime    string        `xml:"endtime,attr"`
	Status     statusXML     `xml:"status"`
	Addresses  []addressXML  `xml:"address"`
	Hostnames  []hostnameXML `xml:"hostnames>hostname"`
	Ports      []portXML     `xml:"ports>port"`
	HostScript []scriptXML   `xml:"hostscript>script"`
	OSMatches  []osMatchXML  `xml:"os>osmatch"`
	Times      timesXML      `xml:"times"`
}

type statusXML struct {
	State  string `xml:"state,attr"`
	Reason string `xml:"reason,attr"`
}

type addressXML struct {
	Addr   string `xml:"addr,attr"`
	Type   string `xml:"addrtype,attr"`
	Vendor string `xml:"vendor,attr"`
}

type hostnameXML struct {
	Name string `xml:"name,attr"`
	Type string `xml:"type,attr"`
}

type timesXML struct {
	SRTT string `xml:"srtt,attr"`
}

type portXML struct {
	Protocol string      `xml:"protocol,attr"`
	PortID   string      `xml:"portid,attr"`
	State    stateXML    `xml:"state"`
	Service  serviceXML  `xml:"service"`
	Scripts  []scriptXML `xml:"script"`
}

type stateXML struct {
	State  string `xml:"state,attr"`
	Reason string `xml:"reason,attr"`
}

type serviceXML struct {
	Name       string   `xml:"name,attr"`
	Product    string   `xml:"product,attr"`
	Version    string   `xml:"version,attr"`
	ExtraInfo  string   `xml:"extrainfo,attr"`
	Tunnel     string   `xml:"tunnel,attr"`
	Method     string   `xml:"method,attr"`
	Confidence string   `xml:"conf,attr"`
	CPEs       []string `xml:"cpe"`
}

type scriptXML struct {
	ID     string     `xml:"id,attr"`
	Output string     `xml:"output,attr"`
	Tables []tableXML `xml:"table"`
	Elems  []elemXML  `xml:"elem"`
}

type tableXML struct {
	Key    string     `xml:"key,attr"`
	Text   string     `xml:",chardata"`
	Tables []tableXML `xml:"table"`
	Elems  []elemXML  `xml:"elem"`
}

type elemXML struct {
	Key  string `xml:"key,attr"`
	Text string `xml:",chardata"`
}

type osMatchXML struct {
	Name     string       `xml:"name,attr"`
	Accuracy string       `xml:"accuracy,attr"`
	Line     string       `xml:"line,attr"`
	Classes  []osClassXML `xml:"osclass"`
}

type osClassXML struct {
	Type     string   `xml:"type,attr"`
	Vendor   string   `xml:"vendor,attr"`
	OSFamily string   `xml:"osfamily,attr"`
	OSGen    string   `xml:"osgen,attr"`
	Accuracy string   `xml:"accuracy,attr"`
	CPEs     []string `xml:"cpe"`
}

func ParseFile(path string) (*Scan, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open XML input: %w", err)
	}
	defer f.Close()

	return Parse(f)
}

func Parse(r io.Reader) (*Scan, error) {
	dec := xml.NewDecoder(r)
	var run nmapRunXML
	if err := dec.Decode(&run); err != nil {
		if strings.Contains(err.Error(), "expected element type <nmaprun>") {
			return nil, fmt.Errorf("parse nmap XML: root element is not nmaprun: %w", err)
		}
		return nil, fmt.Errorf("parse nmap XML: %w", err)
	}
	if run.XMLName.Local != "nmaprun" {
		return nil, fmt.Errorf("parse nmap XML: root element is %q, want nmaprun", run.XMLName.Local)
	}

	scan := &Scan{
		Args:    clean(run.Args),
		Scanner: clean(run.Scanner),
		Start:   clean(run.Start),
		Version: clean(run.Version),
	}
	if run.Start != "" {
		if sec, err := strconv.ParseInt(run.Start, 10, 64); err == nil {
			scan.StartTime = time.Unix(sec, 0).UTC()
		}
	}

	for _, hx := range run.Hosts {
		host := Host{
			Status:       clean(hx.Status.State),
			StatusReason: clean(hx.Status.Reason),
			StartTime:    clean(hx.StartTime),
			EndTime:      clean(hx.EndTime),
			Latency:      latencyMillis(hx.Times.SRTT),
		}
		for _, ax := range hx.Addresses {
			host.Addresses = append(host.Addresses, Address{Addr: clean(ax.Addr), Type: clean(ax.Type), Vendor: clean(ax.Vendor)})
		}
		for _, hn := range hx.Hostnames {
			host.Hostnames = append(host.Hostnames, Hostname{Name: clean(hn.Name), Type: clean(hn.Type)})
		}
		host.PreferredAddress = preferredAddress(host.Addresses)
		host.PreferredHostname = preferredHostname(host.Hostnames)
		host.ID = stableHostID(host.PreferredAddress, host.PreferredHostname)

		for _, px := range hx.Ports {
			port := Port{
				Protocol: clean(px.Protocol),
				PortID:   clean(px.PortID),
				State:    clean(px.State.State),
				Reason:   clean(px.State.Reason),
				Service: Service{
					Name:       clean(px.Service.Name),
					Product:    clean(px.Service.Product),
					Version:    clean(px.Service.Version),
					ExtraInfo:  clean(px.Service.ExtraInfo),
					Tunnel:     clean(px.Service.Tunnel),
					Method:     clean(px.Service.Method),
					Confidence: clean(px.Service.Confidence),
					CPEs:       cleanStrings(px.Service.CPEs),
				},
			}
			for _, sx := range px.Scripts {
				port.Scripts = append(port.Scripts, convertScript(sx))
			}
			host.Ports = append(host.Ports, port)
		}
		for _, sx := range hx.HostScript {
			host.HostScripts = append(host.HostScripts, convertScript(sx))
		}
		for _, ox := range hx.OSMatches {
			match := OSMatch{Name: clean(ox.Name), Accuracy: clean(ox.Accuracy), Line: clean(ox.Line)}
			for _, cx := range ox.Classes {
				match.Classes = append(match.Classes, OSClass{
					Type: clean(cx.Type), Vendor: clean(cx.Vendor), OSFamily: clean(cx.OSFamily),
					OSGen: clean(cx.OSGen), Accuracy: clean(cx.Accuracy), CPEs: cleanStrings(cx.CPEs),
				})
			}
			host.OSMatches = append(host.OSMatches, match)
		}
		scan.Hosts = append(scan.Hosts, host)
	}

	return scan, nil
}

func convertScript(sx scriptXML) Script {
	s := Script{ID: clean(sx.ID), Output: clean(sx.Output)}
	for _, elem := range sx.Elems {
		key := clean(elem.Key)
		if key == "" {
			key = "elem"
		}
		s.KVs = append(s.KVs, ScriptKV{Key: key, Value: clean(elem.Text), Path: key})
	}
	for _, table := range sx.Tables {
		collectTableKVs(&s.KVs, "", table)
	}
	if len(s.KVs) == 0 && s.Output != "" {
		s.KVs = append(s.KVs, ScriptKV{Key: "output", Value: s.Output, Raw: s.Output, Path: "output"})
	}
	return s
}

func collectTableKVs(out *[]ScriptKV, prefix string, table tableXML) {
	key := clean(table.Key)
	if key == "" {
		key = "table"
	}
	path := key
	if prefix != "" {
		path = prefix + "." + key
	}
	text := clean(table.Text)
	if text != "" {
		*out = append(*out, ScriptKV{Key: key, Value: text, Raw: text, Path: path})
	}
	for _, elem := range table.Elems {
		elemKey := clean(elem.Key)
		if elemKey == "" {
			elemKey = "elem"
		}
		elemPath := path + "." + elemKey
		value := clean(elem.Text)
		*out = append(*out, ScriptKV{Key: elemKey, Value: value, Raw: value, Path: elemPath})
	}
	for _, nested := range table.Tables {
		collectTableKVs(out, path, nested)
	}
}

func preferredAddress(addresses []Address) string {
	for _, addr := range addresses {
		if addr.Type == "ipv4" && addr.Addr != "" {
			return addr.Addr
		}
	}
	for _, addr := range addresses {
		if addr.Type == "ipv6" && addr.Addr != "" {
			return addr.Addr
		}
	}
	for _, addr := range addresses {
		if addr.Addr != "" {
			return addr.Addr
		}
	}
	return ""
}

func preferredHostname(hostnames []Hostname) string {
	for _, hostname := range hostnames {
		if hostname.Name != "" {
			return hostname.Name
		}
	}
	return ""
}

func stableHostID(address, hostname string) string {
	base := address
	if base == "" {
		base = hostname
	}
	base = strings.ToLower(strings.TrimSpace(base))
	base = strings.NewReplacer(":", "_", ".", "_", "/", "_", " ", "_").Replace(base)
	if base == "" {
		return "unknown-host"
	}
	return base
}

func clean(v string) string {
	return strings.TrimSpace(strings.ReplaceAll(v, "\x00", ""))
}

func cleanStrings(values []string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		if c := clean(v); c != "" {
			out = append(out, c)
		}
	}
	return out
}

func latencyMillis(srtt string) string {
	if srtt == "" {
		return ""
	}
	us, err := strconv.ParseFloat(srtt, 64)
	if err != nil {
		return ""
	}
	return strconv.FormatFloat(us/1000.0, 'f', 3, 64)
}

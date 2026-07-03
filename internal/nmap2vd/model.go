package nmap2vd

import "time"

type Scan struct {
	Args      string
	Scanner   string
	Start     string
	StartTime time.Time
	Version   string
	Hosts     []Host
}

type Host struct {
	ID                string
	Status            string
	StatusReason      string
	StartTime         string
	EndTime           string
	Latency           string
	Addresses         []Address
	Hostnames         []Hostname
	Ports             []Port
	HostScripts       []Script
	OSMatches         []OSMatch
	PreferredAddress  string
	PreferredHostname string
}

type Address struct {
	Addr   string
	Type   string
	Vendor string
}

type Hostname struct {
	Name string
	Type string
}

type Port struct {
	Protocol string
	PortID   string
	State    string
	Reason   string
	Service  Service
	Scripts  []Script
}

type Service struct {
	Name       string
	Product    string
	Version    string
	ExtraInfo  string
	Tunnel     string
	Method     string
	Confidence string
	CPEs       []string
}

type Script struct {
	ID     string
	Output string
	KVs    []ScriptKV
}

type ScriptKV struct {
	Key   string
	Value string
	Raw   string
	Path  string
}

type OSMatch struct {
	Name     string
	Accuracy string
	Line     string
	Classes  []OSClass
}

type OSClass struct {
	Type     string
	Vendor   string
	OSFamily string
	OSGen    string
	Accuracy string
	CPEs     []string
}

type Finding struct {
	HostID      string
	Address     string
	Protocol    string
	Port        string
	Category    string
	Signal      string
	Explanation string
	Service     string
	Product     string
}

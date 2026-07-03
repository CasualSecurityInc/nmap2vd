package nmap2vd

import "strings"

func BuildFindings(scan *Scan) []Finding {
	var findings []Finding
	for _, host := range scan.Hosts {
		for _, port := range host.Ports {
			if port.State != "open" {
				continue
			}
			service := strings.ToLower(port.Service.Name)
			product := strings.ToLower(port.Service.Product)
			add := func(category, signal, explanation string) {
				findings = append(findings, Finding{
					HostID: host.ID, Address: host.PreferredAddress, Protocol: port.Protocol, Port: port.PortID,
					Category: category, Signal: signal, Explanation: explanation, Service: port.Service.Name, Product: port.Service.Product,
				})
			}
			if isWebService(service, port.PortID) {
				add("web", port.Service.Name, "open HTTP-like service")
			}
			if isRemoteAdmin(service, port.PortID) {
				add("remote_admin", port.Service.Name, "open remote administration service")
			}
			if isDatabase(service, port.PortID) {
				add("database", port.Service.Name, "open database service")
			}
			if service == "microsoft-ds" || service == "netbios-ssn" || port.PortID == "445" || port.PortID == "139" {
				add("smb", port.Service.Name, "open SMB or NetBIOS service")
			}
			if service == "unknown" || (service == "" && product == "") {
				add("unknown_service", port.PortID, "open port without a confident service name")
			}
			if strings.Contains(product, "openssl") || service == "ssl" || port.Service.Tunnel == "ssl" {
				add("tls", port.Service.Tunnel, "TLS or SSL service indicator")
			}
			for _, script := range port.Scripts {
				classifyScript(host, port, script, &findings)
			}
		}
		for _, script := range host.HostScripts {
			classifyScript(host, Port{}, script, &findings)
		}
	}
	sortRows(findingToRows(findings), 0)
	return findings
}

func classifyScript(host Host, port Port, script Script, findings *[]Finding) {
	id := strings.ToLower(script.ID)
	output := strings.ToLower(script.Output)
	add := func(category, signal, explanation string) {
		*findings = append(*findings, Finding{
			HostID: host.ID, Address: host.PreferredAddress, Protocol: port.Protocol, Port: port.PortID,
			Category: category, Signal: signal, Explanation: explanation, Service: port.Service.Name, Product: port.Service.Product,
		})
	}
	if strings.Contains(id, "anonymous") || strings.Contains(output, "anonymous") {
		add("auth_hint", script.ID, "script mentions anonymous access")
	}
	if strings.Contains(id, "auth") || strings.Contains(output, "authentication") || strings.Contains(output, "login") {
		add("auth_hint", script.ID, "script mentions authentication or login")
	}
	if strings.Contains(id, "ssl") || strings.Contains(id, "tls") || strings.Contains(id, "cert") {
		add("tls", script.ID, "TLS/certificate-related script output is present")
	}
}

func isWebService(service, port string) bool {
	switch service {
	case "http", "https", "http-proxy", "ssl/http", "http-alt":
		return true
	}
	switch port {
	case "80", "81", "443", "8000", "8008", "8080", "8081", "8443", "8888", "9443":
		return true
	}
	return false
}

func isRemoteAdmin(service, port string) bool {
	switch service {
	case "ssh", "telnet", "ms-wbt-server", "rdp", "vnc", "winrm", "x11", "pcanywheredata":
		return true
	}
	switch port {
	case "22", "23", "3389", "5900", "5901", "5985", "5986":
		return true
	}
	return false
}

func isDatabase(service, port string) bool {
	switch service {
	case "mysql", "postgresql", "ms-sql-s", "mongodb", "redis", "cassandra", "oracle", "elasticsearch", "memcached":
		return true
	}
	switch port {
	case "1433", "1521", "2379", "27017", "3306", "5432", "6379", "9200", "11211":
		return true
	}
	return false
}

func findingToRows(findings []Finding) [][]string {
	rows := make([][]string, 0, len(findings))
	for _, finding := range findings {
		rows = append(rows, []string{finding.HostID, finding.Category, finding.Protocol, finding.Port, finding.Signal})
	}
	return rows
}

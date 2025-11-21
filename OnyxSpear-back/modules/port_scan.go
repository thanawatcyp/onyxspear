package modules

import (
	"encoding/xml"
	"fmt"
	"os/exec"
	"strings"

	"github.com/yourusername/onyxspear/models"
)

// NmapRun represents the XML output structure from nmap
type NmapRun struct {
	XMLName xml.Name   `xml:"nmaprun"`
	Hosts   []NmapHost `xml:"host"`
	Stats   NmapStats  `xml:"runstats"`
}

type NmapHost struct {
	Status    NmapStatus    `xml:"status"`
	Address   NmapAddress   `xml:"address"`
	Hostnames NmapHostnames `xml:"hostnames"`
	Ports     NmapPorts     `xml:"ports"`
	OS        NmapOS        `xml:"os"`
}

type NmapStatus struct {
	State  string `xml:"state,attr"`
	Reason string `xml:"reason,attr"`
}

type NmapAddress struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
}

type NmapHostnames struct {
	Hostnames []NmapHostname `xml:"hostname"`
}

type NmapHostname struct {
	Name string `xml:"name,attr"`
	Type string `xml:"type,attr"`
}

type NmapPorts struct {
	Ports []NmapPort `xml:"port"`
}

type NmapPort struct {
	Protocol string      `xml:"protocol,attr"`
	PortID   int         `xml:"portid,attr"`
	State    NmapState   `xml:"state"`
	Service  NmapService `xml:"service"`
}

type NmapState struct {
	State  string `xml:"state,attr"`
	Reason string `xml:"reason,attr"`
}

type NmapService struct {
	Name    string `xml:"name,attr"`
	Product string `xml:"product,attr"`
	Version string `xml:"version,attr"`
}

type NmapOS struct {
	OSMatches []NmapOSMatch `xml:"osmatch"`
}

type NmapOSMatch struct {
	Name     string `xml:"name,attr"`
	Accuracy string `xml:"accuracy,attr"`
}

type NmapStats struct {
	Finished NmapFinished `xml:"finished"`
}

type NmapFinished struct {
	Time    string `xml:"time,attr"`
	Elapsed string `xml:"elapsed,attr"`
}

// PortScanner handles nmap-based port scanning
type PortScanner struct {
	Target   string
	ScanType string // "common", "tcp_connect", "syn", "version", "os", "fast", "custom"
	Ports    string // For custom port list
}

// NewPortScanner creates a new port scanner instance
func NewPortScanner(target string) *PortScanner {
	return &PortScanner{
		Target:   target,
		ScanType: "common", // Default to common scan
	}
}

// Run executes the port scan using nmap
func (ps *PortScanner) Run() ([]*models.TaskResult, error) {
	// Build nmap command based on scan type
	args := ps.buildNmapCommand()

	// Execute nmap command
	cmd := exec.Command("nmap", args...)
	output, err := cmd.CombinedOutput()

	if err != nil {
		// Check if nmap is installed
		if strings.Contains(err.Error(), "executable file not found") {
			return []*models.TaskResult{
				{
					Module:      "port_scan",
					Title:       "Nmap Not Installed",
					Description: "Nmap is not installed or not found in system PATH",
					Severity:    "critical",
					Evidence: models.JSONB{
						"error": err.Error(),
					},
					Remediation: "Install nmap: On Windows download from https://nmap.org/download.html, On Linux: sudo apt install nmap",
				},
			}, nil
		}

		return nil, fmt.Errorf("nmap scan failed: %w - Output: %s", err, string(output))
	}

	// Parse nmap XML output
	var nmapResult NmapRun
	err = xml.Unmarshal(output, &nmapResult)
	if err != nil {
		return nil, fmt.Errorf("failed to parse nmap output: %w", err)
	}

	// Convert nmap results to TaskResult
	results := ps.convertToTaskResults(&nmapResult)

	return results, nil
}

// buildNmapCommand builds the nmap command arguments based on scan type
func (ps *PortScanner) buildNmapCommand() []string {
	args := []string{"-oX", "-"} // Output XML to stdout

	switch ps.ScanType {
	case "common":
		// Top 1000 ports (nmap default)
		args = append(args, ps.Target)

	case "tcp_connect":
		// Full TCP connect scan
		args = append(args, "-sT", ps.Target)

	case "syn":
		// SYN stealth scan (requires root/admin)
		args = append(args, "-sS", ps.Target)

	case "version":
		// Version detection
		args = append(args, "-sV", ps.Target)

	case "os":
		// OS detection (requires root/admin)
		args = append(args, "-O", ps.Target)

	case "fast":
		// Fast scan (top 100 ports)
		args = append(args, "-F", ps.Target)

	case "custom":
		// Custom port list
		if ps.Ports != "" {
			args = append(args, "-p", ps.Ports, ps.Target)
		} else {
			args = append(args, ps.Target)
		}

	default:
		// Default to common scan
		args = append(args, ps.Target)
	}

	return args
}

// convertToTaskResults converts nmap XML results to TaskResult format
func (ps *PortScanner) convertToTaskResults(nmapResult *NmapRun) []*models.TaskResult {
	var results []*models.TaskResult

	if len(nmapResult.Hosts) == 0 {
		return []*models.TaskResult{
			{
				Module:      "port_scan",
				Title:       "Host Not Reachable",
				Description: fmt.Sprintf("Target %s is not reachable or no hosts found", ps.Target),
				Severity:    "info",
				Evidence: models.JSONB{
					"target": ps.Target,
				},
				Remediation: "Verify the target address is correct and accessible from your network",
			},
		}
	}

	for _, host := range nmapResult.Hosts {
		// Host status
		hostIP := host.Address.Addr
		hostStatus := host.Status.State

		// Add OS detection results if available
		if len(host.OS.OSMatches) > 0 {
			osMatch := host.OS.OSMatches[0]
			results = append(results, &models.TaskResult{
				Module:      "port_scan",
				Title:       "OS Detection",
				Description: fmt.Sprintf("Detected OS: %s (Accuracy: %s%%)", osMatch.Name, osMatch.Accuracy),
				Severity:    "info",
				Evidence: models.JSONB{
					"os_name":  osMatch.Name,
					"accuracy": osMatch.Accuracy,
					"host":     hostIP,
				},
				Remediation: "Informational - OS fingerprinting can help identify vulnerabilities specific to this OS version",
			})
		}

		// Process open ports
		openPorts := 0
		for _, port := range host.Ports.Ports {
			if port.State.State == "open" {
				openPorts++

				serviceName := port.Service.Name
				if serviceName == "" {
					serviceName = "unknown"
				}

				serviceInfo := serviceName
				if port.Service.Product != "" {
					serviceInfo += fmt.Sprintf(" (%s", port.Service.Product)
					if port.Service.Version != "" {
						serviceInfo += fmt.Sprintf(" %s", port.Service.Version)
					}
					serviceInfo += ")"
				}

				results = append(results, &models.TaskResult{
					Module:      "port_scan",
					Title:       fmt.Sprintf("Open Port: %d/%s", port.PortID, port.Protocol),
					Description: fmt.Sprintf("Port %d is open - Service: %s", port.PortID, serviceInfo),
					Severity:    ps.getSeverity(port.PortID, serviceName),
					Evidence: models.JSONB{
						"port":     port.PortID,
						"protocol": port.Protocol,
						"state":    port.State.State,
						"service":  serviceName,
						"product":  port.Service.Product,
						"version":  port.Service.Version,
						"reason":   port.State.Reason,
						"host":     hostIP,
					},
					Remediation: ps.getRemediation(port.PortID, serviceName),
				})
			}
		}

		// Summary result
		if openPorts == 0 {
			results = append(results, &models.TaskResult{
				Module:      "port_scan",
				Title:       "No Open Ports Detected",
				Description: fmt.Sprintf("Host %s is %s but no open ports found in scan range", hostIP, hostStatus),
				Severity:    "info",
				Evidence: models.JSONB{
					"host":        hostIP,
					"status":      hostStatus,
					"scan_type":   ps.ScanType,
					"total_ports": len(host.Ports.Ports),
				},
				Remediation: "No action required. This indicates good security posture.",
			})
		} else {
			results = append(results, &models.TaskResult{
				Module:      "port_scan",
				Title:       "Port Scan Summary",
				Description: fmt.Sprintf("Found %d open port(s) on %s", openPorts, hostIP),
				Severity:    "info",
				Evidence: models.JSONB{
					"host":       hostIP,
					"open_ports": openPorts,
					"scan_type":  ps.ScanType,
				},
				Remediation: "Review all open ports and ensure only necessary services are exposed",
			})
		}
	}

	return results
}

// getSeverity determines severity based on port and service
func (ps *PortScanner) getSeverity(port int, service string) string {
	// Critical: Dangerous services that should never be exposed
	criticalPorts := map[int]bool{
		23:   true, // Telnet
		445:  true, // SMB
		3389: true, // RDP
		5900: true, // VNC
	}

	// High: Database and sensitive services
	highPorts := map[int]bool{
		3306:  true, // MySQL
		5432:  true, // PostgreSQL
		27017: true, // MongoDB
		6379:  true, // Redis
		1433:  true, // MS-SQL
		1521:  true, // Oracle
	}

	// Medium: Administrative services
	mediumPorts := map[int]bool{
		22:   true, // SSH
		8080: true, // HTTP-Proxy
		8443: true, // HTTPS-Alt
	}

	if criticalPorts[port] {
		return "critical"
	}
	if highPorts[port] {
		return "high"
	}
	if mediumPorts[port] {
		return "medium"
	}

	return "low"
}

// getRemediation provides remediation advice
func (ps *PortScanner) getRemediation(port int, service string) string {
	remediations := map[int]string{
		23:    "CRITICAL: Disable Telnet immediately. Use SSH (port 22) for secure remote access.",
		3389:  "Restrict RDP access using firewall rules. Enable Network Level Authentication (NLA) and use VPN.",
		5900:  "VNC should not be exposed to the internet. Use VPN or SSH tunneling.",
		445:   "SMB should be blocked at firewall. Commonly exploited (WannaCry, EternalBlue).",
		3306:  "MySQL should not be exposed publicly. Bind to localhost and use SSH tunneling.",
		5432:  "PostgreSQL should not be exposed publicly. Configure pg_hba.conf properly.",
		27017: "MongoDB should not be exposed publicly. Enable authentication and bind to localhost.",
		6379:  "Redis should not be exposed publicly. Enable authentication (requirepass).",
		22:    "Use key-based authentication, disable root login, and implement fail2ban.",
		80:    "Consider using HTTPS (port 443) instead of HTTP for encrypted communications.",
	}

	if remediation, exists := remediations[port]; exists {
		return remediation
	}

	return fmt.Sprintf("Review if port %d (%s) needs to be publicly accessible. Apply firewall rules if necessary.", port, service)
}

// RunComprehensiveScan runs ALL scan types and combines results into a perfect report
func (ps *PortScanner) RunComprehensiveScan() ([]*models.TaskResult, error) {
	var allResults []*models.TaskResult
	var scanSummary = make(map[string]interface{})

	log := func(msg string) {
		fmt.Printf("[ComprehensiveScan] %s\n", msg)
	}

	log("Starting comprehensive port scan...")

	// 1. TCP Connect Scan (-sT) - Most reliable, works without admin
	log("Running TCP Connect scan...")
	tcpScanner := &PortScanner{
		Target:   ps.Target,
		ScanType: "tcp_connect",
	}
	tcpResults, err := tcpScanner.Run()
	if err != nil {
		log(fmt.Sprintf("TCP Connect scan failed: %v", err))
	} else {
		openPorts := extractOpenPorts(tcpResults)
		scanSummary["tcp_connect_open_ports"] = len(openPorts)
		scanSummary["tcp_connect_ports"] = openPorts
		allResults = append(allResults, tcpResults...)
		log(fmt.Sprintf("TCP Connect scan completed: %d open ports found", len(openPorts)))
	}

	// 2. SYN Scan (-sS) - Fast stealth scan (needs admin)
	log("Running SYN scan...")
	synScanner := &PortScanner{
		Target:   ps.Target,
		ScanType: "syn",
	}
	synResults, err := synScanner.Run()
	if err != nil {
		log(fmt.Sprintf("SYN scan failed (may need admin): %v", err))
		scanSummary["syn_scan_status"] = "failed_needs_admin"
	} else {
		openPorts := extractOpenPorts(synResults)
		scanSummary["syn_open_ports"] = len(openPorts)
		scanSummary["syn_ports"] = openPorts
		// Don't add to allResults to avoid duplicates, just for summary
		log(fmt.Sprintf("SYN scan completed: %d open ports found", len(openPorts)))
	}

	// 3. Version Detection (-sV) - Get service versions
	log("Running Version Detection...")
	versionScanner := &PortScanner{
		Target:   ps.Target,
		ScanType: "version",
	}
	versionResults, err := versionScanner.Run()
	if err != nil {
		log(fmt.Sprintf("Version detection failed: %v", err))
	} else {
		serviceVersions := extractServiceVersions(versionResults)
		scanSummary["service_versions"] = serviceVersions
		allResults = append(allResults, versionResults...)
		log(fmt.Sprintf("Version detection completed: %d services identified", len(serviceVersions)))
	}

	// 4. OS Detection (-O) - Detect operating system (needs admin)
	log("Running OS Detection...")
	osScanner := &PortScanner{
		Target:   ps.Target,
		ScanType: "os",
	}
	osResults, err := osScanner.Run()
	if err != nil {
		log(fmt.Sprintf("OS detection failed (may need admin): %v", err))
		scanSummary["os_detection_status"] = "failed_needs_admin"
	} else {
		osInfo := extractOSInfo(osResults)
		scanSummary["os_detection"] = osInfo
		allResults = append(allResults, osResults...)
		log("OS detection completed")
	}

	// 5. Fast Scan (-F) - Quick verification of top 100 ports
	log("Running Fast scan...")
	fastScanner := &PortScanner{
		Target:   ps.Target,
		ScanType: "fast",
	}
	fastResults, err := fastScanner.Run()
	if err != nil {
		log(fmt.Sprintf("Fast scan failed: %v", err))
	} else {
		openPorts := extractOpenPorts(fastResults)
		scanSummary["fast_scan_open_ports"] = len(openPorts)
		scanSummary["fast_scan_ports"] = openPorts
		log(fmt.Sprintf("Fast scan completed: %d open ports in top 100", len(openPorts)))
	}

	// 6. Custom Dangerous Ports Scan - Check for commonly exploited services
	log("Running Custom Dangerous Ports scan...")
	dangerousPorts := "23,445,3389,5900,3306,5432,27017,6379,1433,1521"
	customScanner := &PortScanner{
		Target:   ps.Target,
		ScanType: "custom",
		Ports:    dangerousPorts,
	}
	customResults, err := customScanner.Run()
	if err != nil {
		log(fmt.Sprintf("Custom ports scan failed: %v", err))
	} else {
		dangerousOpen := extractOpenPorts(customResults)
		scanSummary["dangerous_ports_open"] = len(dangerousOpen)
		scanSummary["dangerous_ports_found"] = dangerousOpen
		log(fmt.Sprintf("Dangerous ports scan completed: %d critical ports exposed", len(dangerousOpen)))
	}

	// Create comprehensive summary result
	summaryResult := &models.TaskResult{
		Module:      "port_scan",
		Title:       "Comprehensive Port Scan Summary",
		Description: fmt.Sprintf("Complete security assessment of %s using multiple scan techniques", ps.Target),
		Severity:    "info",
		Evidence:    models.JSONB(scanSummary),
		Remediation: "Review all findings and apply recommended security measures for each discovered vulnerability",
	}

	// Add summary at the beginning
	finalResults := append([]*models.TaskResult{summaryResult}, allResults...)

	log(fmt.Sprintf("Comprehensive scan completed! Total findings: %d", len(finalResults)))
	return finalResults, nil
}

// Helper functions to extract information from results

func extractOpenPorts(results []*models.TaskResult) []int {
	var ports []int
	for _, result := range results {
		if port, ok := result.Evidence["port"].(int); ok {
			if state, ok := result.Evidence["state"].(string); ok && state == "open" {
				ports = append(ports, port)
			}
		}
	}
	return ports
}

func extractServiceVersions(results []*models.TaskResult) []map[string]interface{} {
	var versions []map[string]interface{}
	for _, result := range results {
		if product, ok := result.Evidence["product"].(string); ok && product != "" {
			service := make(map[string]interface{})
			service["port"] = result.Evidence["port"]
			service["service"] = result.Evidence["service"]
			service["product"] = product
			if version, ok := result.Evidence["version"].(string); ok {
				service["version"] = version
			}
			versions = append(versions, service)
		}
	}
	return versions
}

func extractOSInfo(results []*models.TaskResult) map[string]interface{} {
	for _, result := range results {
		if result.Title == "OS Detection" {
			return map[string]interface{}{
				"os_name":  result.Evidence["os_name"],
				"accuracy": result.Evidence["accuracy"],
			}
		}
	}
	return nil
}

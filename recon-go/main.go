// RAVEN Recon Module (Go)
// =======================
// Fast concurrent TCP scanner with banner grabbing, HTTP title extraction,
// and service detection using goroutine worker pools.
//
// Build: go build -o bin/raven-recon .
// Usage: ./bin/raven-recon -target 10.10.10.10 -ports 80,443,8080 -threads 200

package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ─── Types ───────────────────────────────────────────────────────────────────

type ScanResult struct {
	Host    string `json:"host"`
	Port    int    `json:"port"`
	State   string `json:"state"`
	Service string `json:"service"`
	Banner  string `json:"banner,omitempty"`
	Title   string `json:"title,omitempty"`
}

type ScanReport struct {
	Timestamp    string       `json:"timestamp"`
	Target       string       `json:"target"`
	PortsScanned int          `json:"ports_scanned"`
	HostsScanned int          `json:"hosts_scanned"`
	OpenPorts    int          `json:"open_ports"`
	Results      []ScanResult `json:"results"`
}

// ─── Service Map ─────────────────────────────────────────────────────────────

var serviceMap = map[int]string{
	21:    "FTP",
	22:    "SSH",
	23:    "Telnet",
	25:    "SMTP",
	53:    "DNS",
	80:    "HTTP",
	110:   "POP3",
	111:   "RPC",
	135:   "MSRPC",
	139:   "NetBIOS",
	143:   "IMAP",
	389:   "LDAP",
	443:   "HTTPS",
	445:   "SMB",
	465:   "SMTPS",
	587:   "SMTP-Sub",
	636:   "LDAPS",
	993:   "IMAPS",
	995:   "POP3S",
	1433:  "MSSQL",
	1521:  "Oracle",
	2049:  "NFS",
	2181:  "ZooKeeper",
	3306:  "MySQL",
	3389:  "RDP",
	4444:  "Metasploit",
	5432:  "PostgreSQL",
	5900:  "VNC",
	5985:  "WinRM-HTTP",
	5986:  "WinRM-HTTPS",
	6379:  "Redis",
	7001:  "WebLogic",
	8080:  "HTTP-Alt",
	8443:  "HTTPS-Alt",
	8888:  "HTTP-Dev",
	9200:  "Elasticsearch",
	9300:  "Elasticsearch-Node",
	11211: "Memcached",
	27017: "MongoDB",
	50000: "SAP",
}

// ─── Port Parsing ─────────────────────────────────────────────────────────────

func parsePorts(portStr string) []int {
	portSet := make(map[int]bool)
	for _, part := range strings.Split(portStr, ",") {
		part = strings.TrimSpace(part)
		if strings.Contains(part, "-") {
			rangeParts := strings.SplitN(part, "-", 2)
			start, err1 := strconv.Atoi(rangeParts[0])
			end, err2 := strconv.Atoi(rangeParts[1])
			if err1 == nil && err2 == nil {
				for p := start; p <= end; p++ {
					portSet[p] = true
				}
			}
		} else if p, err := strconv.Atoi(part); err == nil {
			portSet[p] = true
		}
	}
	ports := make([]int, 0, len(portSet))
	for p := range portSet {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	return ports
}

// ─── CIDR Expansion ──────────────────────────────────────────────────────────

func expandCIDR(target string) []string {
	if !strings.Contains(target, "/") {
		return []string{target}
	}
	ip, ipnet, err := net.ParseCIDR(target)
	if err != nil {
		return []string{target}
	}

	var hosts []string
	for ip := ip.Mask(ipnet.Mask); ipnet.Contains(ip); incrementIP(ip) {
		hosts = append(hosts, ip.String())
	}
	// Remove network and broadcast
	if len(hosts) > 2 {
		return hosts[1 : len(hosts)-1]
	}
	return hosts
}

func incrementIP(ip net.IP) {
	for i := len(ip) - 1; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			break
		}
	}
}

func ipToBigInt(ip net.IP) *big.Int {
	return new(big.Int).SetBytes(ip.To16())
}

// ─── TCP Connect ─────────────────────────────────────────────────────────────

func tcpConnect(host string, port int, timeout time.Duration) bool {
	addr := fmt.Sprintf("%s:%d", host, port)
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// ─── Banner Grabbing ─────────────────────────────────────────────────────────

func grabBanner(host string, port int, timeout time.Duration) string {
	addr := fmt.Sprintf("%s:%d", host, port)
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return ""
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(timeout))

	// Send HTTP probe for web ports
	if port == 80 || port == 8080 || port == 8888 {
		fmt.Fprintf(conn, "HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n", host)
	} else {
		fmt.Fprintf(conn, "\r\n")
	}

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 1024), 1024)
	var lines []string
	for i := 0; i < 3 && scanner.Scan(); i++ {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, " | ")
}

// ─── HTTP Title Grabbing ──────────────────────────────────────────────────────

func grabHTTPTitle(host string, port int, timeout time.Duration) string {
	scheme := "http"
	if port == 443 || port == 8443 {
		scheme = "https"
	}
	url := fmt.Sprintf("%s://%s:%d/", scheme, host, port)

	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return fmt.Errorf("too many redirects")
			}
			return nil
		},
	}

	resp, err := client.Get(url)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()

	buf := make([]byte, 4096)
	n, _ := resp.Body.Read(buf)
	body := string(buf[:n])

	// Extract title
	re := regexp.MustCompile(`(?i)<title[^>]*>(.*?)</title>`)
	matches := re.FindStringSubmatch(body)
	if len(matches) > 1 {
		title := strings.TrimSpace(matches[1])
		if len(title) > 80 {
			title = title[:80]
		}
		return title
	}
	return fmt.Sprintf("HTTP %d", resp.StatusCode)
}

// ─── Scan Job ─────────────────────────────────────────────────────────────────

type ScanJob struct {
	Host string
	Port int
}

func worker(
	jobs <-chan ScanJob,
	results chan<- ScanResult,
	timeout time.Duration,
	grabBanners bool,
	wg *sync.WaitGroup,
) {
	defer wg.Done()
	for job := range jobs {
		if tcpConnect(job.Host, job.Port, timeout) {
			service, ok := serviceMap[job.Port]
			if !ok {
				service = "unknown"
			}

			result := ScanResult{
				Host:    job.Host,
				Port:    job.Port,
				State:   "open",
				Service: service,
			}

			if grabBanners {
				if job.Port == 80 || job.Port == 8080 || job.Port == 443 || job.Port == 8443 {
					result.Title = grabHTTPTitle(job.Host, job.Port, timeout)
				} else {
					result.Banner = grabBanner(job.Host, job.Port, timeout)
				}
			}

			results <- result
		}
	}
}

// ─── Color Output ─────────────────────────────────────────────────────────────

const (
	ColorReset  = "\033[0m"
	ColorCyan   = "\033[36m"
	ColorGreen  = "\033[32m"
	ColorYellow = "\033[33m"
	ColorRed    = "\033[31m"
	ColorBold   = "\033[1m"
	ColorDim    = "\033[2m"
)

func colorize(color, text string) string {
	return color + text + ColorReset
}

// ─── Main ─────────────────────────────────────────────────────────────────────

func main() {
	target := flag.String("target", "", "Target IP, CIDR, or hostname")
	portsStr := flag.String("ports", "21,22,23,25,53,80,110,143,443,445,993,995,3306,3389,5432,6379,8080,8443,9200,27017", "Ports to scan")
	threads := flag.Int("threads", 200, "Concurrent goroutines")
	timeoutSec := flag.Int("timeout", 3, "Connection timeout (seconds)")
	doBanner := flag.Bool("banner", false, "Grab service banners")
	outputJSON := flag.Bool("json", false, "Output as JSON")
	flag.Parse()

	if *target == "" {
		fmt.Fprintln(os.Stderr, "Error: -target required")
		os.Exit(1)
	}

	timeout := time.Duration(*timeoutSec) * time.Second
	ports := parsePorts(*portsStr)
	hosts := expandCIDR(*target)

	if !*outputJSON {
		fmt.Printf("%s%s[RAVEN Recon]%s Target: %s | Ports: %d | Threads: %d | Timeout: %ds\n",
			ColorBold, ColorCyan, ColorReset, *target, len(ports), *threads, *timeoutSec)
		fmt.Printf("%s%s─────────────────────────────────────────────────────────%s\n",
			ColorDim, ColorCyan, ColorReset)
	}

	jobs := make(chan ScanJob, *threads*2)
	resultsChan := make(chan ScanResult, 1000)

	var wg sync.WaitGroup
	for i := 0; i < *threads; i++ {
		wg.Add(1)
		go worker(jobs, resultsChan, timeout, *doBanner, &wg)
	}

	// Feed jobs
	go func() {
		for _, host := range hosts {
			for _, port := range ports {
				jobs <- ScanJob{Host: host, Port: port}
			}
		}
		close(jobs)
	}()

	// Close results when done
	go func() {
		wg.Wait()
		close(resultsChan)
	}()

	// Collect results
	var allResults []ScanResult
	for r := range resultsChan {
		allResults = append(allResults, r)
		if !*outputJSON {
			extra := ""
			if r.Title != "" {
				extra = fmt.Sprintf(" | %sTitle:%s %s", ColorDim, ColorReset, r.Title[:min(40, len(r.Title))])
			} else if r.Banner != "" {
				extra = fmt.Sprintf(" | %sBanner:%s %s", ColorDim, ColorReset, r.Banner[:min(40, len(r.Banner))])
			}
			fmt.Printf("  %s[OPEN]%s  %s%-16s%s %s%-6d%s %s%-15s%s%s\n",
				ColorGreen, ColorReset,
				ColorCyan, r.Host, ColorReset,
				ColorBold, r.Port, ColorReset,
				ColorYellow, r.Service, ColorReset,
				extra,
			)
		}
	}

	// Sort by host, then port
	sort.Slice(allResults, func(i, j int) bool {
		if allResults[i].Host != allResults[j].Host {
			return allResults[i].Host < allResults[j].Host
		}
		return allResults[i].Port < allResults[j].Port
	})

	if *outputJSON {
		report := ScanReport{
			Timestamp:    time.Now().Format(time.RFC3339),
			Target:       *target,
			PortsScanned: len(ports),
			HostsScanned: len(hosts),
			OpenPorts:    len(allResults),
			Results:      allResults,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(report)
	} else {
		fmt.Printf("\n%s%sScan complete%s | %d open port(s) found | %d host(s) scanned\n",
			ColorBold, ColorGreen, ColorReset, len(allResults), len(hosts))
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

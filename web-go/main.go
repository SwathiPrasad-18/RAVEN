// RAVEN Web Enumeration Module (Go)
// ===================================
// Fast concurrent directory fuzzing, parameter discovery,
// JWT decoding, cookie analysis, and header inspection.
//
// Build: go build -o bin/raven-web .
// Usage: ./bin/raven-web -url http://target.lab -mode normal

package main

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// ─── Types ────────────────────────────────────────────────────────────────────

type PathResult struct {
	URL           string            `json:"url"`
	Path          string            `json:"path"`
	StatusCode    int               `json:"status_code"`
	ContentLength int64             `json:"content_length"`
	Title         string            `json:"title,omitempty"`
	Headers       map[string]string `json:"headers,omitempty"`
	Redirect      string            `json:"redirect,omitempty"`
}

type WebReport struct {
	Timestamp      string       `json:"timestamp"`
	Target         string       `json:"target"`
	Mode           string       `json:"mode"`
	WordlistSize   int          `json:"wordlist_size"`
	Discovered     int          `json:"discovered"`
	Results        []PathResult `json:"results"`
	SecurityIssues []string     `json:"security_issues,omitempty"`
}

type JWTAnalysis struct {
	Header    map[string]interface{} `json:"header"`
	Payload   map[string]interface{} `json:"payload"`
	Signature string                 `json:"signature"`
	Issues    []string               `json:"issues"`
}

// ─── Wordlists ────────────────────────────────────────────────────────────────

var defaultWordlist = []string{
	"admin", "login", "dashboard", "api", "v1", "v2", "v3",
	"upload", "uploads", "files", "static", "assets", "img", "images",
	"js", "css", "fonts", "vendor", "lib", "libs",
	"config", "configs", "backup", "backups", "bak", "old",
	"test", "tests", "dev", "debug", "staging",
	"user", "users", "account", "accounts", "profile",
	"register", "signup", "logout", "auth", "oauth",
	"search", "find", "query", "filter",
	"wp-admin", "wp-login", "wp-content", "phpinfo.php",
	"robots.txt", "sitemap.xml", "favicon.ico", ".htaccess",
	"server-status", "server-info", "phpMyAdmin", "phpmyadmin",
	"index.php", "index.html", "index.asp",
	"readme.txt", "README.md", "CHANGELOG.md", "LICENSE",
	".git", ".env", ".env.local", ".env.backup",
	"flag", "flag.txt", "secret", "secrets", "key", "keys",
	"private", "internal", "hidden", "temp", "tmp",
	"api/v1", "api/v2", "api/users", "api/admin",
	"console", "shell", "cmd", "exec",
	"swagger", "swagger-ui", "api-docs", "openapi.json",
	"graphql", "graphiql", ".well-known",
	"cgi-bin", "scripts", "include", "includes",
	"error", "errors", "log", "logs",
	"download", "downloads", "export",
	"manage", "management", "panel",
}

var extWordlist = []string{
	".php", ".asp", ".aspx", ".jsp", ".html", ".htm",
	".txt", ".bak", ".old", ".backup", ".zip", ".tar.gz",
	".json", ".xml", ".yaml", ".yml", ".conf", ".config",
	".log", ".sql", ".db",
}

// ─── HTTP Client ──────────────────────────────────────────────────────────────

func newHTTPClient(timeout time.Duration) *http.Client {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		MaxIdleConns:    100,
		IdleConnTimeout: 30 * time.Second,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // Don't follow redirects automatically
		},
	}
}

// ─── Request Helper ───────────────────────────────────────────────────────────

func doRequest(client *http.Client, targetURL string, cookies string, extraHeaders string) (*PathResult, error) {
	req, err := http.NewRequest("GET", targetURL, nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("User-Agent", "Mozilla/5.0 RAVEN-Toolkit/1.0")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*")
	req.Header.Set("Connection", "close")

	if cookies != "" {
		req.Header.Set("Cookie", cookies)
	}
	if extraHeaders != "" {
		for _, h := range strings.Split(extraHeaders, ",") {
			parts := strings.SplitN(h, ":", 2)
			if len(parts) == 2 {
				req.Header.Set(strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]))
			}
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	bodyStr := string(body)

	// Extract title
	title := ""
	titleRe := regexp.MustCompile(`(?i)<title[^>]*>(.*?)</title>`)
	if m := titleRe.FindStringSubmatch(bodyStr); len(m) > 1 {
		title = strings.TrimSpace(m[1])
		if len(title) > 100 {
			title = title[:100]
		}
	}

	// Collect headers
	headers := make(map[string]string)
	interesting := []string{"server", "x-powered-by", "content-type", "set-cookie",
		"x-frame-options", "content-security-policy", "location", "x-debug"}
	for _, h := range interesting {
		if v := resp.Header.Get(h); v != "" {
			headers[h] = v
		}
	}

	parsedURL, _ := url.Parse(targetURL)
	path := parsedURL.Path

	result := &PathResult{
		URL:           targetURL,
		Path:          path,
		StatusCode:    resp.StatusCode,
		ContentLength: resp.ContentLength,
		Title:         title,
		Headers:       headers,
	}

	if loc := resp.Header.Get("Location"); loc != "" {
		result.Redirect = loc
	}

	return result, nil
}

// ─── JWT Decoder ──────────────────────────────────────────────────────────────

func decodeJWT(token string) (*JWTAnalysis, error) {
	token = strings.TrimSpace(token)
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("invalid JWT: expected 3 parts, got %d", len(parts))
	}

	decodePart := func(s string) (map[string]interface{}, error) {
		// Add padding
		switch len(s) % 4 {
		case 2:
			s += "=="
		case 3:
			s += "="
		}
		decoded, err := base64.URLEncoding.DecodeString(s)
		if err != nil {
			decoded, err = base64.StdEncoding.DecodeString(s)
			if err != nil {
				return nil, err
			}
		}
		var result map[string]interface{}
		if err := json.Unmarshal(decoded, &result); err != nil {
			return nil, err
		}
		return result, nil
	}

	header, err := decodePart(parts[0])
	if err != nil {
		return nil, fmt.Errorf("failed to decode header: %w", err)
	}
	payload, err := decodePart(parts[1])
	if err != nil {
		return nil, fmt.Errorf("failed to decode payload: %w", err)
	}

	analysis := &JWTAnalysis{
		Header:    header,
		Payload:   payload,
		Signature: parts[2],
	}

	// Security checks
	if alg, ok := header["alg"].(string); ok {
		switch strings.ToUpper(alg) {
		case "NONE", "":
			analysis.Issues = append(analysis.Issues, "CRITICAL: alg=none — no signature verification!")
		case "HS256", "HS384", "HS512":
			analysis.Issues = append(analysis.Issues, "INFO: HMAC algo — brute-force with hashcat -m 16500")
		case "RS256", "RS384", "RS512":
			analysis.Issues = append(analysis.Issues, "INFO: RSA algo — try RS256→HS256 algorithm confusion")
		}
	}

	if _, hasExp := payload["exp"]; !hasExp {
		analysis.Issues = append(analysis.Issues, "WARN: No 'exp' claim — token may never expire")
	}

	payloadStr := strings.ToLower(fmt.Sprintf("%v", payload))
	if strings.Contains(payloadStr, "admin") || strings.Contains(payloadStr, "role") {
		analysis.Issues = append(analysis.Issues, "INFO: Privilege claims found — try modifying role/admin")
	}
	if _, hasKid := header["kid"]; hasKid {
		analysis.Issues = append(analysis.Issues, "WARN: 'kid' present — test SQL injection / path traversal in kid value")
	}
	if _, hasJku := header["jku"]; hasJku {
		analysis.Issues = append(analysis.Issues, "WARN: 'jku' present — test SSRF / external JWK set injection")
	}

	return analysis, nil
}

// ─── Security Header Analysis ─────────────────────────────────────────────────

func analyzeSecurityHeaders(headers http.Header) []string {
	var issues []string

	checks := []struct {
		header  string
		missing string
	}{
		{"X-Frame-Options", "Missing X-Frame-Options — clickjacking possible"},
		{"Content-Security-Policy", "Missing CSP — XSS may be easier to exploit"},
		{"X-Content-Type-Options", "Missing X-Content-Type-Options — MIME sniffing possible"},
		{"Strict-Transport-Security", "Missing HSTS — downgrade attacks possible"},
		{"Referrer-Policy", "Missing Referrer-Policy"},
	}

	for _, c := range checks {
		if headers.Get(c.header) == "" {
			issues = append(issues, c.missing)
		}
	}

	if server := headers.Get("Server"); server != "" {
		issues = append(issues, fmt.Sprintf("Server header leaks version info: %s", server))
	}
	if powered := headers.Get("X-Powered-By"); powered != "" {
		issues = append(issues, fmt.Sprintf("X-Powered-By reveals stack: %s", powered))
	}
	for _, h := range []string{"X-Debug", "X-Debug-Token", "X-Development-Mode"} {
		if v := headers.Get(h); v != "" {
			issues = append(issues, fmt.Sprintf("Debug header present: %s: %s", h, v))
		}
	}

	return issues
}

// ─── Fuzz Worker ──────────────────────────────────────────────────────────────

type FuzzJob struct {
	URL  string
	Path string
}

func fuzzWorker(
	client *http.Client,
	jobs <-chan FuzzJob,
	results chan<- PathResult,
	cookies string,
	headers string,
	wg *sync.WaitGroup,
) {
	defer wg.Done()
	for job := range jobs {
		result, err := doRequest(client, job.URL, cookies, headers)
		if err != nil {
			continue
		}
		// Filter out 404 and empty responses
		if result.StatusCode != 404 && result.StatusCode != 400 && result.StatusCode != 410 {
			results <- *result
		}
	}
}

// ─── Color Helpers ────────────────────────────────────────────────────────────

const (
	Reset  = "\033[0m"
	Bold   = "\033[1m"
	Dim    = "\033[2m"
	Green  = "\033[32m"
	Yellow = "\033[33m"
	Red    = "\033[31m"
	Cyan   = "\033[36m"
	Blue   = "\033[34m"
)

func statusColor(code int) string {
	switch {
	case code >= 200 && code < 300:
		return Green
	case code >= 300 && code < 400:
		return Yellow
	case code >= 400 && code < 500:
		return Red
	default:
		return Cyan
	}
}

// ─── Load Wordlist ────────────────────────────────────────────────────────────

func loadWordlist(path string, mode string) []string {
	if path != "" {
		f, err := os.Open(path)
		if err == nil {
			defer f.Close()
			var words []string
			scanner := bufio.NewScanner(f)
			for scanner.Scan() {
				if w := strings.TrimSpace(scanner.Text()); w != "" && !strings.HasPrefix(w, "#") {
					words = append(words, w)
				}
			}
			return words
		}
	}

	words := make([]string, len(defaultWordlist))
	copy(words, defaultWordlist)

	if mode == "full" {
		var extended []string
		extended = append(extended, words...)
		for _, w := range words[:30] {
			for _, ext := range extWordlist {
				extended = append(extended, w+ext)
			}
		}
		return extended
	}
	if mode == "quick" {
		return words[:40]
	}
	return words
}

// ─── Main ─────────────────────────────────────────────────────────────────────

func main() {
	targetURL := flag.String("url", "", "Target URL (e.g. http://target.lab)")
	mode := flag.String("mode", "normal", "Scan mode: quick, normal, full")
	wordlistPath := flag.String("wordlist", "", "Path to custom wordlist")
	threads := flag.Int("threads", 50, "Concurrent goroutines")
	timeoutSec := flag.Int("timeout", 5, "Request timeout (seconds)")
	cookies := flag.String("cookies", "", "Cookies to send (key=value,key2=value2)")
	headers := flag.String("headers", "", "Custom headers (key:value,key2:value2)")
	jwt := flag.String("jwt", "", "JWT token to decode and analyze")
	outputJSON := flag.Bool("json", false, "Output as JSON")
	flag.Parse()

	// JWT-only mode
	if *jwt != "" {
		analysis, err := decodeJWT(*jwt)
		if err != nil {
			fmt.Fprintf(os.Stderr, "JWT decode error: %v\n", err)
			os.Exit(1)
		}
		if *outputJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(analysis)
		} else {
			printJWTAnalysis(analysis)
		}
		return
	}

	if *targetURL == "" {
		fmt.Fprintln(os.Stderr, "Error: -url required")
		os.Exit(1)
	}

	timeout := time.Duration(*timeoutSec) * time.Second
	client := newHTTPClient(timeout)

	if !*outputJSON {
		fmt.Printf("%s%s[RAVEN Web Enum]%s Target: %s | Mode: %s | Threads: %d\n",
			Bold, Cyan, Reset, *targetURL, *mode, *threads)
		fmt.Printf("%s─────────────────────────────────────────────────────────%s\n", Dim, Reset)
	}

	// Initial probe
	if !*outputJSON {
		fmt.Printf("\n%s[*] Initial probe...%s\n", Cyan, Reset)
	}
	baseResult, err := doRequest(client, *targetURL, *cookies, *headers)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: Cannot reach target: %v\n", err)
		os.Exit(1)
	}
	if !*outputJSON {
		printProbeResult(baseResult)
	}

	// Security header analysis
	resp, err := http.Get(*targetURL)
	var secIssues []string
	if err == nil {
		secIssues = analyzeSecurityHeaders(resp.Header)
		resp.Body.Close()
		if !*outputJSON && len(secIssues) > 0 {
			fmt.Printf("\n%s[!] Security Header Issues:%s\n", Yellow, Reset)
			for _, issue := range secIssues {
				fmt.Printf("  %s→%s %s\n", Yellow, Reset, issue)
			}
		}
	}

	// Directory fuzzing
	wordlist := loadWordlist(*wordlistPath, *mode)
	if !*outputJSON {
		fmt.Printf("\n%s[*] Fuzzing %d paths...%s\n", Cyan, len(wordlist), Reset)
	}

	jobs := make(chan FuzzJob, *threads*2)
	resultsChan := make(chan PathResult, 1000)

	var wg sync.WaitGroup
	for i := 0; i < *threads; i++ {
		wg.Add(1)
		go fuzzWorker(client, jobs, resultsChan, *cookies, *headers, &wg)
	}

	go func() {
		baseURLClean := strings.TrimRight(*targetURL, "/")
		for _, word := range wordlist {
			jobs <- FuzzJob{
				URL:  baseURLClean + "/" + word,
				Path: "/" + word,
			}
		}
		close(jobs)
	}()

	go func() {
		wg.Wait()
		close(resultsChan)
	}()

	var allResults []PathResult
	for r := range resultsChan {
		allResults = append(allResults, r)
		if !*outputJSON {
			printFuzzResult(r)
		}
	}

	sort.Slice(allResults, func(i, j int) bool {
		return allResults[i].StatusCode < allResults[j].StatusCode
	})

	if *outputJSON {
		report := WebReport{
			Timestamp:      time.Now().Format(time.RFC3339),
			Target:         *targetURL,
			Mode:           *mode,
			WordlistSize:   len(wordlist),
			Discovered:     len(allResults),
			Results:        allResults,
			SecurityIssues: secIssues,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(report)
	} else {
		fmt.Printf("\n%s%s[+] Found %d interesting paths%s\n", Bold, Green, len(allResults), Reset)
	}
}

func printProbeResult(r *PathResult) {
	color := statusColor(r.StatusCode)
	fmt.Printf("  Status:  %s%d%s\n", color, r.StatusCode, Reset)
	if r.Title != "" {
		fmt.Printf("  Title:   %s\n", r.Title)
	}
	for k, v := range r.Headers {
		fmt.Printf("  %s%-25s%s %s\n", Dim, k+":", Reset, v)
	}
}

func printFuzzResult(r PathResult) {
	color := statusColor(r.StatusCode)
	extra := ""
	if r.Title != "" {
		extra = fmt.Sprintf(" | %s%s%s", Dim, r.Title[:min(40, len(r.Title))], Reset)
	} else if r.Redirect != "" {
		extra = fmt.Sprintf(" | %s→ %s%s", Yellow, r.Redirect[:min(50, len(r.Redirect))], Reset)
	}
	fmt.Printf("  %s[%d]%s  %-50s%s\n", color, r.StatusCode, Reset, r.URL[:min(50, len(r.URL))], extra)
}

func printJWTAnalysis(a *JWTAnalysis) {
	fmt.Printf("\n%s%s[JWT Analysis]%s\n", Bold, Cyan, Reset)
	fmt.Printf("%s─────────────────────────────────────────────────%s\n", Dim, Reset)

	headerJSON, _ := json.MarshalIndent(a.Header, "  ", "  ")
	fmt.Printf("\n%sHeader:%s\n  %s\n", Bold, Reset, string(headerJSON))

	payloadJSON, _ := json.MarshalIndent(a.Payload, "  ", "  ")
	fmt.Printf("\n%sPayload:%s\n  %s\n", Bold, Reset, string(payloadJSON))

	fmt.Printf("\n%sSignature:%s %s%s...%s\n", Bold, Reset, Dim, a.Signature[:min(40, len(a.Signature))], Reset)

	if len(a.Issues) > 0 {
		fmt.Printf("\n%s%s[Security Findings]%s\n", Bold, Yellow, Reset)
		for _, issue := range a.Issues {
			prefix := Yellow
			if strings.HasPrefix(issue, "CRITICAL") {
				prefix = Red
			} else if strings.HasPrefix(issue, "INFO") {
				prefix = Cyan
			}
			fmt.Printf("  %s→ %s%s\n", prefix, issue, Reset)
		}
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

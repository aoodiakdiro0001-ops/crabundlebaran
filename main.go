// crabundlebaran - a CRA evidence bundle from the lockfiles a project already has.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

const versionNumber = "1.0.0"

var (
	osvBatchURL = "https://api.osv.dev/v1/querybatch"
	osvVulnURL  = "https://api.osv.dev/v1/vulns/"
	kevURL      = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)

func usage() {
	fmt.Fprint(os.Stderr, `crabundlebaran `+versionNumber+` - CRA evidence from your lockfiles

usage:
  crabundlebaran release --version v1.0.0 [--root .] [--out DIR] [--offline]
  crabundlebaran kev-watch --dir cra-evidence [--offline]
  crabundlebaran vex add --cve CVE-2026-1234 --product pkg:npm/x@1.0.0 \
      --status not_affected [--justification ...] [--dir DIR]
`)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	command, args := os.Args[1], os.Args[2:]
	switch command {
	case "release":
		os.Exit(runRelease(args))
	case "kev-watch":
		os.Exit(runKEVWatch(args))
	case "vex":
		os.Exit(runVEX(args))
	case "version", "--version", "-v":
		fmt.Println("crabundlebaran " + versionNumber)
	case "help", "--help", "-h":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", command)
		usage()
		os.Exit(2)
	}
}

// Client is HTTP plus an on-disk cache (KEV for a day, advisories for a week).
type Client struct {
	HTTP     *http.Client
	CacheDir string
	Now      time.Time
}

func NewClient() Client {
	home, _ := os.UserHomeDir()
	return Client{HTTP: &http.Client{Timeout: 20 * time.Second},
		CacheDir: filepath.Join(home, ".crabundle", "cache"), Now: time.Now()}
}

func (c Client) cached(name string, ttl time.Duration) []byte {
	path := filepath.Join(c.CacheDir, name)
	info, err := os.Stat(path)
	if err != nil || c.Now.Sub(info.ModTime()) > ttl {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return data
}

func (c Client) store(name string, data []byte) {
	if err := os.MkdirAll(c.CacheDir, 0o700); err != nil {
		return
	}
	_ = os.WriteFile(filepath.Join(c.CacheDir, name), data, 0o600)
}

func (c Client) get(url, cacheName string, ttl time.Duration) ([]byte, error) {
	if cacheName != "" {
		if data := c.cached(cacheName, ttl); data != nil {
			return data, nil
		}
	}
	response, err := c.HTTP.Get(url)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", url, response.StatusCode)
	}
	if cacheName != "" {
		c.store(cacheName, data)
	}
	return data, nil
}

func (c Client) post(url string, payload []byte) ([]byte, error) {
	response, err := c.HTTP.Post(url, "application/json", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", url, response.StatusCode)
	}
	return data, nil
}

// AdvisoryFindings asks OSV about every component, in batches of 100.
func (c Client) AdvisoryFindings(components []Component) (map[string][]OSVVuln, error) {
	queries := OSVQueries(components)
	if len(queries) == 0 {
		return map[string][]OSVVuln{}, nil
	}
	var ordered []Component
	for _, item := range components {
		purlType, name, version := SplitPurl(item.Purl)
		if ecosystemOf(purlType) != "" && name != "" && version != "" {
			ordered = append(ordered, item)
		}
	}
	type vulnRef struct {
		ID string `json:"id"`
	}
	type batchResult struct {
		Vulns []vulnRef `json:"vulns"`
	}
	var results []batchResult
	for start := 0; start < len(queries); start += 100 {
		end := start + 100
		if end > len(queries) {
			end = len(queries)
		}
		payload, err := json.Marshal(map[string]any{"queries": queries[start:end]})
		if err != nil {
			return nil, err
		}
		data, err := c.post(osvBatchURL, payload)
		if err != nil {
			return nil, err
		}
		var batch struct {
			Results []batchResult `json:"results"`
		}
		if err := json.Unmarshal(data, &batch); err != nil {
			return nil, err
		}
		results = append(results, batch.Results...)
	}

	details := map[string]OSVVuln{}
	out := map[string][]OSVVuln{}
	for index, result := range results {
		if index >= len(ordered) {
			break
		}
		purl := ordered[index].Purl
		for _, ref := range result.Vulns {
			if ref.ID == "" {
				continue
			}
			detail, exists := details[ref.ID]
			if !exists {
				data, err := c.get(osvVulnURL+ref.ID, "osv-"+ref.ID+".json", 7*24*time.Hour)
				if err != nil {
					continue
				}
				var vuln OSVVuln
				if json.Unmarshal(data, &vuln) != nil {
					continue
				}
				details[ref.ID] = vuln
				detail = vuln
			}
			out[purl] = append(out[purl], detail)
		}
	}
	return out, nil
}

// KEV returns the CISA known-exploited set (one-day cache).
func (c Client) KEV() (map[string]bool, error) {
	data, err := c.get(kevURL, "kev.json", 24*time.Hour)
	if err != nil {
		return nil, err
	}
	return KEVSet(data)
}

func runRelease(args []string) int {
	fs := flag.NewFlagSet("release", flag.ContinueOnError)
	release := fs.String("version", "", "release version (required)")
	out := fs.String("out", "", "evidence folder (default cra-evidence/<version>)")
	root := fs.String("root", ".", "project root")
	product := fs.String("product", "", "product name (default: root folder name)")
	offline := fs.Bool("offline", false, "skip OSV and KEV")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *release == "" {
		fmt.Fprintln(os.Stderr, "--version is required")
		return 2
	}
	dir := *out
	if dir == "" {
		dir = filepath.Join("cra-evidence", *release)
	}
	absoluteRoot, _ := filepath.Abs(*root)
	name := *product
	if name == "" {
		name = filepath.Base(absoluteRoot)
	}
	components, sources, err := ScanLockfiles(*root)
	if err != nil {
		fmt.Fprintln(os.Stderr, "crabundlebaran:", err)
		return 2
	}
	if len(components) == 0 {
		fmt.Fprintln(os.Stderr, "no supported lockfile in "+*root+
			" (package-lock.json, pnpm-lock.yaml, Cargo.lock, go.sum, uv.lock)")
		return 2
	}

	sbom := NewSBOM(name, *release, components)
	findings := []Finding{}
	if !*offline {
		client := NewClient()
		advisories, err := client.AdvisoryFindings(components)
		if err != nil {
			fmt.Fprintln(os.Stderr, "OSV:", err)
		} else if kev, err := client.KEV(); err != nil {
			fmt.Fprintln(os.Stderr, "KEV:", err)
		} else {
			findings = BuildFindings(components, advisories, kev)
		}
	}

	vex := NewVEXDocument("crabundlebaran")
	files, err := WriteEvidence(dir, sbom, findings, vex,
		EvidenceInfo{Product: name, Version: *release, Sources: sources})
	if err != nil {
		fmt.Fprintln(os.Stderr, "crabundlebaran:", err)
		return 2
	}

	kevHits := 0
	for _, item := range findings {
		if item.InKEV {
			kevHits++
		}
	}
	fmt.Printf("crabundlebaran %s - %s %s\n", versionNumber, name, *release)
	fmt.Printf("lockfiles read: %d · components: %d\n", len(sources), len(components))
	fmt.Printf("vulnerabilities: %d · CISA KEV matches: %d\n", len(findings), kevHits)
	if kevHits > 0 {
		fmt.Printf("24h early-warning deadline: %s\n",
			time.Now().Add(24*time.Hour).UTC().Format(time.RFC3339))
	}
	fmt.Printf("evidence: %s (%d files)\n", dir, len(files))
	if kevHits > 0 {
		return 1
	}
	return 0
}

func runKEVWatch(args []string) int {
	fs := flag.NewFlagSet("kev-watch", flag.ContinueOnError)
	dir := fs.String("dir", "cra-evidence", "evidence folder")
	offline := fs.Bool("offline", false, "use the cached KEV only")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	var kev map[string]bool
	client := NewClient()
	if *offline {
		if data := client.cached("kev.json", 365*24*time.Hour); data != nil {
			kev, _ = KEVSet(data)
		}
	} else if set, err := client.KEV(); err == nil {
		kev = set
	} else {
		fmt.Fprintln(os.Stderr, "KEV:", err)
	}

	hits := 0
	_ = filepath.Walk(*dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || info.Name() != "vulnerabilities.json" {
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		var findings []Finding
		if json.Unmarshal(data, &findings) != nil {
			return nil
		}
		count := 0
		for _, item := range findings {
			inKEV := item.InKEV
			if kev != nil && item.CVE != "" {
				inKEV = kev[item.CVE]
			}
			if inKEV {
				count++
			}
		}
		hits += count
		fmt.Printf("%-60s %d KEV match(es)\n", path, count)
		return nil
	})
	if kev == nil {
		fmt.Println("note: no KEV data (offline and no cache) - showing the recorded verdicts")
	}
	if hits > 0 {
		fmt.Printf("24h early-warning deadline: %s\n",
			time.Now().Add(24*time.Hour).UTC().Format(time.RFC3339))
		return 1
	}
	return 0
}

func newestEvidence(root string) string {
	entries, err := os.ReadDir(root)
	if err != nil {
		return ""
	}
	newest := ""
	var newestTime time.Time
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if newest == "" || info.ModTime().After(newestTime) {
			newest, newestTime = filepath.Join(root, entry.Name()), info.ModTime()
		}
	}
	return newest
}

func defaultProduct(dir string) string {
	data, err := os.ReadFile(filepath.Join(dir, "sbom.cdx.json"))
	if err != nil {
		return ""
	}
	var sbom SBOM
	if json.Unmarshal(data, &sbom) != nil || len(sbom.Components) == 0 {
		return ""
	}
	return sbom.Components[0].Purl
}

func runVEX(args []string) int {
	if len(args) == 0 || args[0] != "add" {
		fmt.Fprintln(os.Stderr, "usage: vex add --cve CVE --product PURL --status not_affected")
		return 2
	}
	fs := flag.NewFlagSet("vex add", flag.ContinueOnError)
	cve := fs.String("cve", "", "CVE id")
	status := fs.String("status", "not_affected", "not_affected|affected|fixed|under_investigation")
	product := fs.String("product", "", "product purl (default: first SBOM component)")
	justification := fs.String("justification", "", "OpenVEX justification")
	dir := fs.String("dir", "", "evidence folder (default: newest under cra-evidence)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	target := *dir
	if target == "" {
		target = newestEvidence("cra-evidence")
	}
	if target == "" {
		fmt.Fprintln(os.Stderr, "no evidence folder found - run release first")
		return 2
	}
	if *cve == "" {
		fmt.Fprintln(os.Stderr, "--cve is required")
		return 2
	}
	chosenProduct := *product
	if chosenProduct == "" {
		chosenProduct = defaultProduct(target)
	}
	if chosenProduct == "" {
		fmt.Fprintln(os.Stderr, "--product is required (no SBOM component found)")
		return 2
	}
	path := filepath.Join(target, "openvex.json")
	document, _ := LoadVEX(path)
	updated, err := AddStatement(document, *cve, chosenProduct, *status, *justification)
	if err != nil {
		fmt.Fprintln(os.Stderr, "crabundlebaran:", err)
		return 2
	}
	updated.Version++
	updated.Timestamp = time.Now().UTC().Format(time.RFC3339)
	if err := SaveVEX(path, updated); err != nil {
		fmt.Fprintln(os.Stderr, "crabundlebaran:", err)
		return 2
	}
	if _, err := WriteManifest(target); err != nil {
		fmt.Fprintln(os.Stderr, "manifest:", err)
	}
	fmt.Printf("vex: %s %s -> %s (%d statement(s))\n", *cve, *status, path,
		len(updated.Statements))
	return 0
}

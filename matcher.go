package main

// OSV query construction and KEV matching (pure logic; the network lives in main.go).

import (
	"encoding/json"
	"strings"
)

const (
	ecosystemNpm    = "npm"
	ecosystemCargo  = "crates.io"
	ecosystemPyPI   = "PyPI"
	ecosystemGolang = "Go"
)

// OSVQuery is one entry of the /v1/querybatch call.
type OSVQuery struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Version string `json:"version"`
}

// OSVVuln is the subset of an OSV advisory we use.
type OSVVuln struct {
	ID      string   `json:"id"`
	Aliases []string `json:"aliases"`
	Summary string   `json:"summary"`
}

// SplitPurl returns the purl type, name and version.
func SplitPurl(purl string) (string, string, string) {
	rest := strings.TrimPrefix(purl, "pkg:")
	slash := strings.Index(rest, "/")
	if slash < 0 {
		return "", "", ""
	}
	purlType := rest[:slash]
	remainder := rest[slash+1:]
	at := strings.LastIndex(remainder, "@")
	if at < 0 {
		return purlType, remainder, ""
	}
	return purlType, remainder[:at], remainder[at+1:]
}

func ecosystemOf(purlType string) string {
	switch purlType {
	case "npm":
		return ecosystemNpm
	case "cargo":
		return ecosystemCargo
	case "pypi":
		return ecosystemPyPI
	case "golang":
		return ecosystemGolang
	}
	return ""
}

// OSVQueries builds the batch queries, skipping components with no ecosystem.
func OSVQueries(components []Component) []OSVQuery {
	var queries []OSVQuery
	for _, item := range components {
		purlType, name, version := SplitPurl(item.Purl)
		ecosystem := ecosystemOf(purlType)
		if ecosystem == "" || name == "" || version == "" {
			continue
		}
		var query OSVQuery
		query.Package.Name = name
		query.Package.Ecosystem = ecosystem
		query.Version = strings.TrimPrefix(version, "v")
		queries = append(queries, query)
	}
	return queries
}

// CVEs lists the CVE identifiers of an advisory (its id and its aliases).
func CVEs(vuln OSVVuln) []string {
	var out []string
	seen := map[string]bool{}
	for _, candidate := range append([]string{vuln.ID}, vuln.Aliases...) {
		if strings.HasPrefix(candidate, "CVE-") && !seen[candidate] {
			seen[candidate] = true
			out = append(out, candidate)
		}
	}
	return out
}

// Finding is one vulnerable package with the KEV verdict.
type Finding struct {
	Purl    string   `json:"purl"`
	Package string   `json:"package"`
	Version string   `json:"version"`
	VulnID  string   `json:"vuln_id"`
	Aliases []string `json:"aliases,omitempty"`
	CVE     string   `json:"cve,omitempty"`
	InKEV   bool     `json:"in_kev"`
	Summary string   `json:"summary,omitempty"`
}

// BuildFindings joins the per-purl advisories with the KEV set.
func BuildFindings(components []Component, advisories map[string][]OSVVuln,
	kev map[string]bool) []Finding {
	var findings []Finding
	for _, item := range components {
		for _, vuln := range advisories[item.Purl] {
			cves := CVEs(vuln)
			cve := ""
			inKEV := false
			for _, candidate := range cves {
				if kev[candidate] {
					inKEV, cve = true, candidate
					break
				}
			}
			if cve == "" && len(cves) > 0 {
				cve = cves[0]
			}
			findings = append(findings, Finding{
				Purl: item.Purl, Package: item.Name, Version: item.Version,
				VulnID: vuln.ID, Aliases: vuln.Aliases, CVE: cve, InKEV: inKEV,
				Summary: vuln.Summary,
			})
		}
	}
	sortFindings(findings)
	return findings
}

func sortFindings(findings []Finding) {
	for i := 1; i < len(findings); i++ {
		for j := i; j > 0 && findings[j-1].Purl > findings[j].Purl; j-- {
			findings[j-1], findings[j] = findings[j], findings[j-1]
		}
	}
}

// KEVSet parses the CISA KEV JSON catalog.
func KEVSet(data []byte) (map[string]bool, error) {
	var catalog struct {
		Vulnerabilities []struct {
			CVE string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(data, &catalog); err != nil {
		return nil, err
	}
	set := map[string]bool{}
	for _, item := range catalog.Vulnerabilities {
		if item.CVE != "" {
			set[item.CVE] = true
		}
	}
	return set, nil
}

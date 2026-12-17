package main

// Evidence bundle: one folder per release, hashed, ready for ten years of retention.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

type EvidenceInfo struct {
	Product string
	Version string
	Sources []string
}

const reportDeadlineHours = 24

// KEVReport is the early-warning template the CRA 24-hour clock feeds.
func KEVReport(findings []Finding, now time.Time) string {
	deadline := now.Add(reportDeadlineHours * time.Hour).UTC().Format(time.RFC3339)
	text := "# CRA 24-hour early warning\n\n"
	text += "Generated: " + now.UTC().Format(time.RFC3339) + "\n\n"
	text += "Article 14 requires an early warning within 24 hours of becoming aware of an\n"
	text += "actively exploited vulnerability. This run's deadline: **" + deadline + "**.\n\n"
	index := 0
	for _, finding := range findings {
		if !finding.InKEV {
			continue
		}
		index++
		text += fmt.Sprintf("%d. `%s` %s - %s (KEV)\n", index, finding.Package,
			finding.Version, finding.CVE)
	}
	if index == 0 {
		text += "No CISA KEV match in this SBOM.\n"
	}
	text += "\n## Template\n\n"
	text += "- Product: <name and version>\n- Vulnerability: <CVE, KEV entry>\n"
	text += "- Impact observed: <yes/no/unknown>\n- Mitigations in place: <...>\n"
	text += "- Contact and report channel: <...>\n"
	return text
}

func sha256File(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// WriteManifest hashes every file in dir and writes MANIFEST.sha256.
func WriteManifest(dir string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	var names []string
	for _, entry := range entries {
		if !entry.IsDir() && entry.Name() != "MANIFEST.sha256" {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	lines := ""
	for _, name := range names {
		digest, err := sha256File(filepath.Join(dir, name))
		if err != nil {
			return "", err
		}
		lines += digest + "  " + name + "\n"
	}
	path := filepath.Join(dir, "MANIFEST.sha256")
	return path, os.WriteFile(path, []byte(lines), 0o644)
}

// WriteEvidence builds the bundle and returns the files written.
func WriteEvidence(dir string, sbom SBOM, findings []Finding, vex VEXDocument,
	info EvidenceInfo) ([]string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	var files []string
	write := func(name string, data []byte) error {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o644); err != nil {
			return err
		}
		files = append(files, path)
		return nil
	}
	encoded, err := json.MarshalIndent(sbom, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := write("sbom.cdx.json", append(encoded, '\n')); err != nil {
		return nil, err
	}
	encoded, err = json.MarshalIndent(findings, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := write("vulnerabilities.json", append(encoded, '\n')); err != nil {
		return nil, err
	}
	if err := write("kev-report.md", []byte(KEVReport(findings, time.Now()))); err != nil {
		return nil, err
	}
	encoded, err = json.MarshalIndent(vex, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := write("openvex.json", append(encoded, '\n')); err != nil {
		return nil, err
	}
	readme := fmt.Sprintf("# CRA evidence - %s %s\n\nGenerated %s.\n\n"+
		"Lockfiles read:\n", info.Product, info.Version,
		time.Now().UTC().Format(time.RFC3339))
	for _, source := range info.Sources {
		readme += "- " + source + "\n"
	}
	readme += "\nKeep this folder for ten years (Article 13/14 evidence).\n" +
		"MANIFEST.sha256 proves the files were not altered afterwards.\n"
	if err := write("README.md", []byte(readme)); err != nil {
		return nil, err
	}
	manifest, err := WriteManifest(dir)
	if err != nil {
		return nil, err
	}
	files = append(files, manifest)
	return files, nil
}

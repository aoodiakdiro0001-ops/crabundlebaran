package main

// CycloneDX 1.6 SBOM generation from the lockfiles a project already has.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type Component struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Purl    string `json:"purl"`
}

type SBOM struct {
	BOMFormat   string         `json:"bomFormat"`
	SpecVersion string         `json:"specVersion"`
	Version     int            `json:"version"`
	Metadata    map[string]any `json:"metadata"`
	Components  []Component    `json:"components"`
}

const (
	metadataTimestamp = "$timestamp" // replaced by NewSBOM
)

var supportedLockfiles = []string{
	"package-lock.json", "pnpm-lock.yaml", "Cargo.lock", "go.sum", "uv.lock",
}

func component(purlType, name, version string) Component {
	return Component{Type: "library", Name: name, Version: version,
		Purl: fmt.Sprintf("pkg:%s/%s@%s", purlType, name, version)}
}

func dedupe(components []Component) []Component {
	seen := map[string]bool{}
	var out []Component
	for _, item := range components {
		if item.Name == "" || item.Version == "" || seen[item.Purl] {
			continue
		}
		seen[item.Purl] = true
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Purl < out[j].Purl })
	return out
}

func parsePackageLock(data []byte) ([]Component, error) {
	var lock struct {
		Packages map[string]struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages"`
		Dependencies map[string]struct {
			Version string `json:"version"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, err
	}
	var out []Component
	for key, meta := range lock.Packages {
		if key == "" || meta.Version == "" {
			continue
		}
		name := meta.Name
		if name == "" {
			parts := strings.Split(key, "node_modules/")
			name = parts[len(parts)-1]
		}
		out = append(out, component("npm", name, meta.Version))
	}
	for name, meta := range lock.Dependencies {
		if meta.Version != "" {
			out = append(out, component("npm", name, meta.Version))
		}
	}
	return dedupe(out), nil
}

func parseTomlPackages(data []byte, purlType string) []Component {
	var out []Component
	var name, version string
	flush := func() {
		if name != "" && version != "" {
			out = append(out, component(purlType, name, version))
		}
		name, version = "", ""
	}
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case line == "[[package]]":
			flush()
		case strings.HasPrefix(line, "name = "):
			name = strings.Trim(strings.TrimPrefix(line, "name = "), "\"")
		case strings.HasPrefix(line, "version = "):
			version = strings.Trim(strings.TrimPrefix(line, "version = "), "\"")
		}
	}
	flush()
	return dedupe(out)
}

func parseGoSum(data []byte) []Component {
	var out []Component
	for _, raw := range strings.Split(string(data), "\n") {
		fields := strings.Fields(raw)
		if len(fields) < 2 || strings.HasSuffix(fields[1], "/go.mod") {
			continue
		}
		out = append(out, component("golang", fields[0], fields[1]))
	}
	return dedupe(out)
}

func parsePnpmLock(data []byte) []Component {
	var out []Component
	inPackages := false
	for _, raw := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(raw, "packages:") {
			inPackages = true
			continue
		}
		if inPackages && raw != "" && !strings.HasPrefix(raw, " ") {
			inPackages = false
		}
		if !inPackages {
			continue
		}
		entry := strings.TrimSpace(raw)
		if !strings.HasSuffix(entry, ":") {
			continue
		}
		entry = strings.Trim(strings.TrimSuffix(entry, ":"), "'\"")
		entry = strings.SplitN(entry, "(", 2)[0]
		entry = strings.TrimPrefix(entry, "/")
		at := strings.LastIndex(entry, "@")
		if at <= 0 || at == len(entry)-1 {
			continue
		}
		name, version := entry[:at], entry[at+1:]
		if version == "" || version[0] < '0' || version[0] > '9' {
			continue
		}
		out = append(out, component("npm", name, version))
	}
	return dedupe(out)
}

// ParseLockfile dispatches on the file name.
func ParseLockfile(path string) ([]Component, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	switch filepath.Base(path) {
	case "package-lock.json":
		return parsePackageLock(data)
	case "pnpm-lock.yaml":
		return parsePnpmLock(data), nil
	case "Cargo.lock":
		return parseTomlPackages(data, "cargo"), nil
	case "uv.lock":
		return parseTomlPackages(data, "pypi"), nil
	case "go.sum":
		return parseGoSum(data), nil
	}
	return nil, fmt.Errorf("unsupported lockfile: %s", path)
}

// ScanLockfiles walks root (skipping .git, node_modules, vendor, target) and
// returns the merged component list plus the files it read.
func ScanLockfiles(root string) ([]Component, []string, error) {
	var components []Component
	var sources []string
	err := filepath.Walk(root, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if info.IsDir() {
			switch info.Name() {
			case ".git", "node_modules", "vendor", "target", "dist", "build":
				return filepath.SkipDir
			}
			return nil
		}
		for _, name := range supportedLockfiles {
			if info.Name() == name {
				parsed, err := ParseLockfile(path)
				if err == nil {
					components = append(components, parsed...)
					sources = append(sources, path)
				}
				break
			}
		}
		return nil
	})
	sort.Strings(sources)
	return dedupe(components), sources, err
}

func NewSBOM(product, version string, components []Component) SBOM {
	return SBOM{
		BOMFormat: "CycloneDX", SpecVersion: "1.6", Version: 1,
		Metadata: map[string]any{
			"timestamp": time.Now().UTC().Format(time.RFC3339),
			"component": map[string]any{"type": "application", "name": product,
				"version": version},
			"tools": []map[string]any{{"vendor": "Baran Avisat",
				"name": "crabundlebaran", "version": versionNumber}},
		},
		Components: components,
	}
}

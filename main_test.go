package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestParsePackageLock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "package-lock.json")
	writeFile(t, path, `{"packages":{"":{"name":"demo"},
		"node_modules/lodash":{"version":"4.17.21"},
		"node_modules/a/node_modules/@scope/pkg":{"version":"1.0.0"}},
		"dependencies":{"old":{"version":"0.1.0"}}}`)
	components, err := ParseLockfile(path)
	if err != nil {
		t.Fatal(err)
	}
	purls := map[string]bool{}
	for _, item := range components {
		purls[item.Purl] = true
	}
	for _, want := range []string{"pkg:npm/lodash@4.17.21", "pkg:npm/@scope/pkg@1.0.0",
		"pkg:npm/old@0.1.0"} {
		if !purls[want] {
			t.Fatalf("missing %s in %v", want, purls)
		}
	}
}

func TestParseCargoLock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "Cargo.lock")
	writeFile(t, path, `[[package]]
name = "serde"
version = "1.0.200"

[[package]]
name = "anyhow"
version = "1.0.80"
`)
	components, err := ParseLockfile(path)
	if err != nil || len(components) != 2 {
		t.Fatalf("%v %v", components, err)
	}
	if components[0].Purl != "pkg:cargo/anyhow@1.0.80" {
		t.Fatalf("%v", components[0])
	}
}

func TestParseGoSum(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "go.sum")
	writeFile(t, path, "github.com/x/y v1.2.3 h1:aaa\n"+
		"github.com/x/y v1.2.3/go.mod h1:bbb\n"+
		"github.com/x/y v1.2.3 h1:ccc\n")
	components, err := ParseLockfile(path)
	if err != nil || len(components) != 1 {
		t.Fatalf("%v %v", components, err)
	}
	if components[0].Purl != "pkg:golang/github.com/x/y@v1.2.3" {
		t.Fatalf("%v", components[0])
	}
}

func TestParsePnpmLock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pnpm-lock.yaml")
	writeFile(t, path, `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      react:
        specifier: ^19.0.0
        version: 19.0.0
packages:
  react@19.0.0:
    resolution: {integrity: sha512-x}
  '@scope/ui@2.1.0(react@19.0.0)':
    resolution: {integrity: sha512-y}
`)
	components, err := ParseLockfile(path)
	if err != nil || len(components) != 2 {
		t.Fatalf("%v %v", components, err)
	}
	purls := []string{components[0].Purl, components[1].Purl}
	joined := strings.Join(purls, " ")
	if !strings.Contains(joined, "pkg:npm/react@19.0.0") ||
		!strings.Contains(joined, "pkg:npm/@scope/ui@2.1.0") {
		t.Fatalf("purls = %v", purls)
	}
}

func TestParseUvLock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "uv.lock")
	writeFile(t, path, "[[package]]\nname = \"requests\"\nversion = \"2.32.0\"\n")
	components, _ := ParseLockfile(path)
	if len(components) != 1 || components[0].Purl != "pkg:pypi/requests@2.32.0" {
		t.Fatalf("%v", components)
	}
}

func TestParseUnsupported(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pom.xml")
	writeFile(t, path, "<project/>")
	if _, err := ParseLockfile(path); err == nil {
		t.Fatal("expected an error")
	}
}

func TestScanLockfilesSkipsNodeModules(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "package-lock.json"), `{"packages":{"node_modules/a":{"version":"1.0.0"}}}`)
	writeFile(t, filepath.Join(root, "node_modules", "x", "package-lock.json"),
		`{"packages":{"node_modules/b":{"version":"2.0.0"}}}`)
	components, sources, err := ScanLockfiles(root)
	if err != nil || len(sources) != 1 || len(components) != 1 {
		t.Fatalf("%v %v %v", components, sources, err)
	}
}

func TestNewSBOM(t *testing.T) {
	sbom := NewSBOM("demo", "v1.0.0", []Component{{Name: "a", Version: "1", Purl: "pkg:npm/a@1"}})
	if sbom.BOMFormat != "CycloneDX" || sbom.SpecVersion != "1.6" {
		t.Fatalf("%+v", sbom)
	}
	metadata := sbom.Metadata
	if metadata["component"].(map[string]any)["name"] != "demo" {
		t.Fatalf("%v", metadata)
	}
}

func TestSplitPurlAndQueries(t *testing.T) {
	purlType, name, version := SplitPurl("pkg:npm/@scope/pkg@1.2.3")
	if purlType != "npm" || name != "@scope/pkg" || version != "1.2.3" {
		t.Fatalf("%s %s %s", purlType, name, version)
	}
	queries := OSVQueries([]Component{
		{Purl: "pkg:npm/a@1.0.0"}, {Purl: "pkg:golang/x/y@v1.2.3"},
		{Purl: "pkg:unknown/z@1"},
	})
	if len(queries) != 2 {
		t.Fatalf("queries = %v", queries)
	}
	if queries[1].Package.Ecosystem != "Go" || queries[1].Version != "1.2.3" {
		t.Fatalf("go query = %+v", queries[1])
	}
}

func TestCVEsAndKEV(t *testing.T) {
	cves := CVEs(OSVVuln{ID: "GHSA-1", Aliases: []string{"CVE-2026-2", "CVE-2026-1", "X"}})
	if strings.Join(cves, ",") != "CVE-2026-2,CVE-2026-1" {
		t.Fatalf("cves = %v", cves)
	}
	set, err := KEVSet([]byte(`{"vulnerabilities":[{"cveID":"CVE-2026-1"},{"cveID":""}]}`))
	if err != nil || !set["CVE-2026-1"] || len(set) != 1 {
		t.Fatalf("%v %v", set, err)
	}
}

func TestBuildFindings(t *testing.T) {
	components := []Component{{Name: "a", Version: "1", Purl: "pkg:npm/a@1"},
		{Name: "b", Version: "2", Purl: "pkg:npm/b@2"}}
	advisories := map[string][]OSVVuln{
		"pkg:npm/b@2": {{ID: "GHSA-2", Aliases: []string{"CVE-2026-2"}, Summary: "boom"}},
		"pkg:npm/a@1": {{ID: "GHSA-1", Aliases: []string{"CVE-2026-1"}}},
	}
	findings := BuildFindings(components, advisories, map[string]bool{"CVE-2026-2": true})
	if len(findings) != 2 {
		t.Fatalf("%v", findings)
	}
	if findings[0].Purl != "pkg:npm/a@1" || findings[1].Purl != "pkg:npm/b@2" {
		t.Fatalf("not sorted: %v", findings)
	}
	if findings[1].InKEV != true || findings[1].CVE != "CVE-2026-2" {
		t.Fatalf("%+v", findings[1])
	}
	if findings[0].InKEV {
		t.Fatalf("%+v", findings[0])
	}
}

func TestVEXUpsert(t *testing.T) {
	document := NewVEXDocument("test")
	updated, err := AddStatement(document, "CVE-1", "pkg:npm/a@1", "not_affected", "")
	if err != nil {
		t.Fatal(err)
	}
	if updated.Statements[0].Justification != "vulnerable_code_not_present" {
		t.Fatalf("%+v", updated.Statements[0])
	}
	again, err := AddStatement(updated, "CVE-1", "pkg:npm/a@1", "fixed", "patched")
	if err != nil || len(again.Statements) != 1 || again.Statements[0].Status != "fixed" {
		t.Fatalf("%+v %v", again.Statements, err)
	}
	if _, err := AddStatement(document, "CVE-1", "pkg:npm/a@1", "bogus", ""); err == nil {
		t.Fatal("expected an invalid status error")
	}
}

func TestVEXRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "openvex.json")
	document, _ := AddStatement(NewVEXDocument("test"), "CVE-1", "pkg:npm/a@1", "affected", "")
	if err := SaveVEX(path, document); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadVEX(path)
	if err != nil || len(loaded.Statements) != 1 {
		t.Fatalf("%+v %v", loaded, err)
	}
}

func TestWriteEvidenceAndManifest(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "v1")
	sbom := NewSBOM("demo", "v1", []Component{{Name: "a", Version: "1", Purl: "pkg:npm/a@1"}})
	findings := []Finding{{Purl: "pkg:npm/a@1", Package: "a", Version: "1",
		VulnID: "GHSA-1", CVE: "CVE-2026-1", InKEV: true}}
	files, err := WriteEvidence(dir, sbom, findings, NewVEXDocument("test"),
		EvidenceInfo{Product: "demo", Version: "v1", Sources: []string{"package-lock.json"}})
	if err != nil || len(files) != 6 {
		t.Fatalf("%d %v", len(files), err)
	}
	manifest, err := os.ReadFile(filepath.Join(dir, "MANIFEST.sha256"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(manifest)), "\n")
	if len(lines) != 5 || !strings.Contains(strings.Join(lines, " "), "sbom.cdx.json") {
		t.Fatalf("manifest = %q", manifest)
	}
	digest, err := sha256File(filepath.Join(dir, "sbom.cdx.json"))
	if err != nil || !strings.Contains(string(manifest), digest) {
		t.Fatalf("digest mismatch: %s %v", digest, err)
	}
	report, _ := os.ReadFile(filepath.Join(dir, "kev-report.md"))
	if !strings.Contains(string(report), "CVE-2026-1") ||
		!strings.Contains(string(report), "24-hour") {
		t.Fatalf("report = %s", report)
	}
}

func TestClientKEVCache(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"vulnerabilities":[{"cveID":"CVE-2026-1"}]}`)
	}))
	old := kevURL
	kevURL = server.URL
	defer func() { kevURL = old }()
	client := Client{HTTP: server.Client(), CacheDir: t.TempDir(), Now: time.Now()}
	set, err := client.KEV()
	if err != nil || !set["CVE-2026-1"] {
		t.Fatalf("%v %v", set, err)
	}
	server.Close() // the second read must come from the cache
	set, err = client.KEV()
	if err != nil || !set["CVE-2026-1"] {
		t.Fatalf("cache miss: %v %v", set, err)
	}
}

func TestClientAdvisoryFindings(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/querybatch":
			io.WriteString(w, `{"results":[{"vulns":[{"id":"GHSA-1"}]},{"vulns":[]}]}`)
		case r.URL.Path == "/v1/vulns/GHSA-1":
			io.WriteString(w, `{"id":"GHSA-1","aliases":["CVE-2026-1"],"summary":"x"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	oldBatch, oldVuln := osvBatchURL, osvVulnURL
	osvBatchURL, osvVulnURL = server.URL+"/v1/querybatch", server.URL+"/v1/vulns/"
	defer func() { osvBatchURL, osvVulnURL = oldBatch, oldVuln }()

	client := Client{HTTP: server.Client(), CacheDir: t.TempDir(), Now: time.Now()}
	components := []Component{{Purl: "pkg:npm/a@1"}, {Purl: "pkg:npm/b@2"}}
	found, err := client.AdvisoryFindings(components)
	if err != nil {
		t.Fatal(err)
	}
	if len(found["pkg:npm/a@1"]) != 1 || found["pkg:npm/a@1"][0].Aliases[0] != "CVE-2026-1" {
		t.Fatalf("%v", found)
	}
	if len(found["pkg:npm/b@2"]) != 0 {
		t.Fatalf("%v", found)
	}
}

func TestRunReleaseOffline(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "package-lock.json"),
		`{"packages":{"":{"name":"demo"},"node_modules/lodash":{"version":"4.17.21"}}}`)
	out := filepath.Join(t.TempDir(), "v1")
	if code := runRelease([]string{"--version", "v1.0.0", "--root", root,
		"--out", out, "--offline"}); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	for _, name := range []string{"sbom.cdx.json", "vulnerabilities.json", "kev-report.md",
		"openvex.json", "MANIFEST.sha256", "README.md"} {
		if _, err := os.Stat(filepath.Join(out, name)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestRunReleaseWithoutLockfile(t *testing.T) {
	if code := runRelease([]string{"--version", "v1", "--root", t.TempDir(),
		"--offline"}); code != 2 {
		t.Fatalf("exit = %d", code)
	}
}

func TestRunVEXAdd(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "package-lock.json"),
		`{"packages":{"node_modules/lodash":{"version":"4.17.21"}}}`)
	out := filepath.Join(t.TempDir(), "v1")
	if code := runRelease([]string{"--version", "v1.0.0", "--root", root,
		"--out", out, "--offline"}); code != 0 {
		t.Fatalf("release exit = %d", code)
	}
	if code := runVEX([]string{"add", "--cve", "CVE-2026-1234", "--status", "not_affected",
		"--dir", out, "--product", "pkg:npm/lodash@4.17.21"}); code != 0 {
		t.Fatalf("vex exit = %d", code)
	}
	document, err := LoadVEX(filepath.Join(out, "openvex.json"))
	if err != nil || len(document.Statements) != 1 {
		t.Fatalf("%+v %v", document, err)
	}
	if document.Statements[0].Justification != "vulnerable_code_not_present" {
		t.Fatalf("%+v", document.Statements[0])
	}
	manifest, _ := os.ReadFile(filepath.Join(out, "MANIFEST.sha256"))
	digest, _ := sha256File(filepath.Join(out, "openvex.json"))
	if !strings.Contains(string(manifest), digest) {
		t.Fatal("manifest was not re-hashed after the VEX update")
	}
}

func TestRunKEVWatchOfflineUsesRecordedVerdicts(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	root := t.TempDir()
	dir := filepath.Join(root, "v1")
	writeFile(t, filepath.Join(dir, "vulnerabilities.json"),
		`[{"cve":"CVE-2026-1","in_kev":true}]`)
	if code := runKEVWatch([]string{"--dir", root, "--offline"}); code != 1 {
		t.Fatalf("exit = %d", code)
	}
}

func TestKEVReportClean(t *testing.T) {
	report := KEVReport([]Finding{{Purl: "pkg:npm/a@1"}}, time.Unix(0, 0))
	if !strings.Contains(report, "No CISA KEV match") {
		t.Fatalf("%s", report)
	}
}

func TestJSONHelpers(t *testing.T) {
	data, _ := json.Marshal(Finding{Purl: "pkg:npm/a@1", InKEV: true})
	if !strings.Contains(string(data), `"in_kev":true`) {
		t.Fatalf("%s", data)
	}
}

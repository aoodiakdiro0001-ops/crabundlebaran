package main

// OpenVEX documents: the machine-readable proof of an impact decision.

import (
	"encoding/json"
	"fmt"
	"os"
	"time"
)

const vexContext = "https://openvex.dev/ns/v0.2.0"

type VEXProduct struct {
	ID string `json:"@id"`
}

type VEXStatement struct {
	Vulnerability struct {
		Name string `json:"name"`
	} `json:"vulnerability"`
	Products      []VEXProduct `json:"products"`
	Status        string       `json:"status"`
	Justification string       `json:"justification,omitempty"`
}

type VEXDocument struct {
	Context    string         `json:"@context"`
	ID         string         `json:"@id"`
	Author     string         `json:"author"`
	Timestamp  string         `json:"timestamp"`
	Version    int            `json:"version"`
	Statements []VEXStatement `json:"statements"`
}

var vexStatuses = map[string]bool{
	"not_affected": true, "affected": true, "fixed": true, "under_investigation": true,
}

func NewVEXDocument(author string) VEXDocument {
	return VEXDocument{
		Context: vexContext,
		ID:      fmt.Sprintf("https://openvex.dev/docs/public/vex-%d", time.Now().Unix()),
		Author:  author,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Version: 1,
	}
}

// AddStatement upserts by (CVE, product) so re-running is idempotent.
func AddStatement(document VEXDocument, cve, product, status, justification string) (VEXDocument, error) {
	if !vexStatuses[status] {
		return document, fmt.Errorf("invalid status %q (use not_affected, affected, fixed or under_investigation)", status)
	}
	if status == "not_affected" && justification == "" {
		justification = "vulnerable_code_not_present"
	}
	if product == "" {
		return document, fmt.Errorf("a product purl is required")
	}
	for index, statement := range document.Statements {
		if statement.Vulnerability.Name == cve && len(statement.Products) == 1 &&
			statement.Products[0].ID == product {
			document.Statements[index].Status = status
			document.Statements[index].Justification = justification
			return document, nil
		}
	}
	var statement VEXStatement
	statement.Vulnerability.Name = cve
	statement.Products = []VEXProduct{{ID: product}}
	statement.Status = status
	statement.Justification = justification
	document.Statements = append(document.Statements, statement)
	return document, nil
}

func LoadVEX(path string) (VEXDocument, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return NewVEXDocument("crabundlebaran"), err
	}
	var document VEXDocument
	if err := json.Unmarshal(data, &document); err != nil {
		return NewVEXDocument("crabundlebaran"), err
	}
	return document, nil
}

func SaveVEX(path string, document VEXDocument) error {
	data, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

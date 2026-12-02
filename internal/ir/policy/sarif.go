package policy

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// SARIFLog represents a SARIF 2.1.0 report document for CI/CD and code-scanning ingestion.
type SARIFLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []SARIFRun `json:"runs"`
}

type SARIFRun struct {
	Tool    SARIFTool     `json:"tool"`
	Results []SARIFResult `json:"results"`
}

type SARIFTool struct {
	Driver SARIFDriver `json:"driver"`
}

type SARIFDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []SARIFRule `json:"rules,omitempty"`
}

type SARIFRule struct {
	ID               string            `json:"id"`
	Name             string            `json:"name,omitempty"`
	ShortDescription SARIFMessage      `json:"shortDescription"`
	Help             *SARIFMessage     `json:"help,omitempty"`
	Properties       map[string]any    `json:"properties,omitempty"`
}

type SARIFResult struct {
	RuleID       string              `json:"ruleId"`
	Level        string              `json:"level"`
	Message      SARIFMessage        `json:"message"`
	Locations    []SARIFLocation     `json:"locations,omitempty"`
	Suppressions []SARIFSuppression  `json:"suppressions,omitempty"`
	Properties   map[string]any      `json:"properties,omitempty"`
}

type SARIFMessage struct {
	Text string `json:"text"`
}

type SARIFLocation struct {
	PhysicalLocation *SARIFPhysicalLocation `json:"physicalLocation,omitempty"`
	LogicalLocations []SARIFLogicalLocation `json:"logicalLocations,omitempty"`
}

type SARIFPhysicalLocation struct {
	ArtifactLocation SARIFArtifactLocation `json:"artifactLocation"`
}

type SARIFArtifactLocation struct {
	URI string `json:"uri"`
}

type SARIFLogicalLocation struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName,omitempty"`
	Kind               string `json:"kind,omitempty"`
}

type SARIFSuppression struct {
	Kind          string `json:"kind"`
	Justification string `json:"justification,omitempty"`
}

// SARIFInputFinding is a decoupled finding view for SARIF 2.1.0 serialization.
type SARIFInputFinding struct {
	RuleID        string
	Severity      string
	Confidence    string
	Category      string
	MITRE         string
	Frameworks    map[string][]string
	Cluster       string
	Kind          string
	Namespace     string
	Name          string
	Title         string
	Evidence      string
	Remediation   string
	Suppressed    bool
	ExceptionName string
}

// RenderSARIF serializes findings and optional rule definitions into SARIF 2.1.0 JSON.
func RenderSARIF(toolVersion string, rules []*SecurityRule, findings []SARIFInputFinding) ([]byte, error) {
	if toolVersion == "" {
		toolVersion = "dev"
	}
	ruleMap := make(map[string]SARIFRule)
	for _, r := range rules {
		ruleMap[r.Metadata.ID] = SARIFRule{
			ID:               r.Metadata.ID,
			Name:             r.Metadata.Name,
			ShortDescription: SARIFMessage{Text: r.Metadata.Title},
			Help:             &SARIFMessage{Text: r.Spec.Remediation},
			Properties: map[string]any{
				"category":        r.Metadata.Category,
				"severity":        r.Metadata.Severity,
				"frameworks":      r.Metadata.Frameworks,
				"nonSuppressible": r.Metadata.NonSuppressible,
			},
		}
	}

	results := make([]SARIFResult, 0, len(findings))
	for _, f := range findings {
		rid := f.RuleID
		if rid == "" {
			rid = "K6S-IR-" + strings.ToUpper(strings.ReplaceAll(f.Category, " ", "_"))
		}
		if _, ok := ruleMap[rid]; !ok {
			ruleMap[rid] = SARIFRule{
				ID:               rid,
				ShortDescription: SARIFMessage{Text: f.Title},
				Help:             &SARIFMessage{Text: f.Remediation},
				Properties: map[string]any{
					"category":   f.Category,
					"severity":   f.Severity,
					"mitre":      f.MITRE,
					"frameworks": f.Frameworks,
				},
			}
		}

		nsPart := f.Namespace
		if nsPart == "" {
			nsPart = "_cluster"
		}
		clusterPart := f.Cluster
		if clusterPart == "" {
			clusterPart = "default"
		}
		uri := fmt.Sprintf("k8s://%s/%s/%s/%s", clusterPart, nsPart, f.Kind, f.Name)
		fqn := f.Name
		if f.Namespace != "" {
			fqn = f.Namespace + "/" + f.Name
		}

		msg := f.Title
		if f.Evidence != "" {
			msg = f.Title + ": " + f.Evidence
		}

		res := SARIFResult{
			RuleID:  rid,
			Level:   sarifLevel(f.Severity),
			Message: SARIFMessage{Text: msg},
			Locations: []SARIFLocation{
				{
					PhysicalLocation: &SARIFPhysicalLocation{
						ArtifactLocation: SARIFArtifactLocation{URI: uri},
					},
					LogicalLocations: []SARIFLogicalLocation{
						{
							Name:               f.Name,
							FullyQualifiedName: clusterPart + "/" + fqn,
							Kind:               f.Kind,
						},
					},
				},
			},
			Properties: map[string]any{
				"cluster":     f.Cluster,
				"category":    f.Category,
				"severity":    f.Severity,
				"confidence":  f.Confidence,
				"mitre":       f.MITRE,
				"frameworks":  f.Frameworks,
				"remediation": f.Remediation,
			},
		}
		if f.Suppressed {
			res.Suppressions = []SARIFSuppression{
				{
					Kind:          "external",
					Justification: fmt.Sprintf("Suppressed by ExceptionPolicy %q", f.ExceptionName),
				},
			}
		}
		results = append(results, res)
	}

	ruleIDs := make([]string, 0, len(ruleMap))
	for id := range ruleMap {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)
	sarifRules := make([]SARIFRule, 0, len(ruleIDs))
	for _, id := range ruleIDs {
		sarifRules = append(sarifRules, ruleMap[id])
	}

	doc := SARIFLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []SARIFRun{
			{
				Tool: SARIFTool{
					Driver: SARIFDriver{
						Name:           "k666s",
						Version:        toolVersion,
						InformationURI: "https://github.com/Sunmedalia/k666s",
						Rules:          sarifRules,
					},
				},
				Results: results,
			},
		},
	}
	return json.MarshalIndent(doc, "", "  ")
}

func sarifLevel(sev string) string {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "CRITICAL", "HIGH":
		return "error"
	case "MEDIUM":
		return "warning"
	default:
		return "note"
	}
}

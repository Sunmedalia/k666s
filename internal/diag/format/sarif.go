package format

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"

	"k666s/internal/diag"
)

// SARIFFormatter outputs a SARIF v2.1.0 document compatible with GitHub Code Scanning & GitLab SAST.
type SARIFFormatter struct{}

func (f *SARIFFormatter) Name() string      { return "sarif" }
func (f *SARIFFormatter) Extension() string { return "sarif" }

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool       sarifTool      `json:"tool"`
	Results    []sarifResult  `json:"results"`
	Properties map[string]any `json:"properties,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string            `json:"id"`
	Name                 string            `json:"name,omitempty"`
	ShortDescription     sarifMessage      `json:"shortDescription"`
	FullDescription      *sarifMessage     `json:"fullDescription,omitempty"`
	Help                 *sarifMessage     `json:"help,omitempty"`
	DefaultConfiguration sarifRuleConfig   `json:"defaultConfiguration"`
	Properties           map[string]any    `json:"properties,omitempty"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifLogicalLocation struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind"`
}

func sarifLevel(sev diag.Severity) string {
	switch sev {
	case diag.SeverityCritical:
		return "error"
	case diag.SeverityWarning:
		return "warning"
	default:
		return "note"
	}
}

func (f *SARIFFormatter) Format(w io.Writer, rep *diag.MultiDiagReport, opts FormatOptions) error {
	if rep == nil {
		rep = diag.WrapSingleReport(nil)
	}

	ruleMap := make(map[string]sarifRule)
	for _, rm := range rep.ActiveRules {
		ruleMap[rm.ID] = sarifRule{
			ID:               rm.ID,
			Name:             rm.Name,
			ShortDescription: sarifMessage{Text: rm.Name},
			FullDescription:  &sarifMessage{Text: rm.Description},
			Help:             &sarifMessage{Text: rm.Remediation},
			DefaultConfiguration: sarifRuleConfig{
				Level: sarifLevel(rm.DefaultSeverity),
			},
			Properties: map[string]any{
				"pillar":     string(rm.Pillar),
				"minProfile": string(rm.MinProfile),
				"weight":     rm.DefaultWeight,
				"tags":       []string{"kubernetes", string(rm.Pillar), rm.ID},
			},
		}
	}

	results := make([]sarifResult, 0, len(rep.Findings))
	for _, item := range rep.Findings {
		if _, ok := ruleMap[item.RuleID]; !ok && item.RuleID != "" {
			ruleMap[item.RuleID] = sarifRule{
				ID:               item.RuleID,
				Name:             item.Category,
				ShortDescription: sarifMessage{Text: item.Category},
				Help:             &sarifMessage{Text: item.Suggestion},
				DefaultConfiguration: sarifRuleConfig{
					Level: sarifLevel(item.Severity),
				},
			}
		}
		fqn := fmt.Sprintf("%s/%s/%s", item.Cluster, item.Kind, item.TargetID())
		if item.Cluster == "" {
			fqn = fmt.Sprintf("%s/%s", item.Kind, item.TargetID())
		}
		msg := fmt.Sprintf("%s — %s. Remediation: %s", item.Title, item.RootCause, item.Suggestion)
		props := map[string]any{
			"pillar":     string(item.Pillar),
			"category":   item.Category,
			"cluster":    item.Cluster,
			"namespace":  item.Namespace,
			"resource":   item.Name,
			"kind":       string(item.Kind),
			"suggestion": item.Suggestion,
		}
		if item.Container != "" {
			props["container"] = item.Container
		}
		if len(item.Evidence) > 0 {
			props["evidence"] = item.Evidence
		}
		if len(item.Related) > 0 {
			props["related"] = item.Related
		}
		fpHash := sha256.Sum256([]byte(item.RuleID + "|" + fqn + "|" + item.Container + "|" + item.Title))
		results = append(results, sarifResult{
			RuleID:  item.RuleID,
			Level:   sarifLevel(item.Severity),
			Message: sarifMessage{Text: msg},
			Locations: []sarifLocation{
				{
					PhysicalLocation: &sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{
							URI: "k8s/" + fqn,
						},
					},
					LogicalLocations: []sarifLogicalLocation{
						{
							Name:               item.TargetID(),
							FullyQualifiedName: fqn,
							Kind:               string(item.Kind),
						},
					},
				},
			},
			PartialFingerprints: map[string]string{
				"primaryLocationLineHash": hex.EncodeToString(fpHash[:16]),
			},
			Properties: props,
		})
	}

	rules := make([]sarifRule, 0, len(ruleMap))
	for _, r := range ruleMap {
		rules = append(rules, r)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })

	ver := opts.ToolVersion
	if ver == "" {
		ver = "dev"
	}

	doc := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "k666s",
						Version:        ver,
						InformationURI: "https://github.com/k666s/k666s",
						Rules:          rules,
					},
				},
				Results: results,
				Properties: map[string]any{
					"profile":  string(rep.Profile),
					"score":    rep.Scorecard.Overall,
					"grade":    rep.Scorecard.Grade,
					"critical": rep.CriticalCount,
					"warning":  rep.WarningCount,
					"info":     rep.InfoCount,
				},
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

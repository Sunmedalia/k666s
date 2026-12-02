package format

import (
	"encoding/xml"
	"fmt"
	"io"
	"strings"

	"k666s/internal/diag"
)

// JUnitFormatter renders diagnostics as JUnit XML for Jenkins, GitLab CI, and Azure DevOps.
type JUnitFormatter struct{}

func (f *JUnitFormatter) Name() string      { return "junit" }
func (f *JUnitFormatter) Extension() string { return "xml" }

type junitTestSuites struct {
	XMLName  xml.Name         `xml:"testsuites"`
	Name     string           `xml:"name,attr"`
	Tests    int              `xml:"tests,attr"`
	Failures int              `xml:"failures,attr"`
	Skipped  int              `xml:"skipped,attr"`
	Suites   []junitTestSuite `xml:"testsuite"`
}

type junitTestSuite struct {
	Name      string          `xml:"name,attr"`
	Tests     int             `xml:"tests,attr"`
	Failures  int             `xml:"failures,attr"`
	Skipped   int             `xml:"skipped,attr"`
	TestCases []junitTestCase `xml:"testcase"`
}

type junitTestCase struct {
	ClassName string        `xml:"classname,attr"`
	Name      string        `xml:"name,attr"`
	Failure   *junitFailure `xml:"failure,omitempty"`
	Skipped   *junitSkipped `xml:"skipped,omitempty"`
	SystemOut string        `xml:"system-out,omitempty"`
}

type junitFailure struct {
	Type    string `xml:"type,attr"`
	Message string `xml:"message,attr"`
	Body    string `xml:",chardata"`
}

type junitSkipped struct {
	Message string `xml:"message,attr"`
}

func (f *JUnitFormatter) Format(w io.Writer, rep *diag.MultiDiagReport, _ FormatOptions) error {
	if rep == nil {
		rep = diag.WrapSingleReport(nil)
	}

	byPillarActive := make(map[diag.Pillar][]diag.Finding)
	byPillarSupp := make(map[diag.Pillar][]diag.Finding)
	for _, item := range rep.Findings {
		byPillarActive[item.Pillar] = append(byPillarActive[item.Pillar], item)
	}
	for _, item := range rep.SuppressedFindings {
		byPillarSupp[item.Pillar] = append(byPillarSupp[item.Pillar], item)
	}

	root := junitTestSuites{
		Name: fmt.Sprintf("k666s-doctor (profile=%s, grade=%s, score=%d)", rep.Profile, rep.Scorecard.Grade, rep.Scorecard.Overall),
	}

	for _, ps := range rep.Scorecard.Pillars {
		actives := byPillarActive[ps.Pillar]
		supps := byPillarSupp[ps.Pillar]
		if !ps.Available && len(actives) == 0 && len(supps) == 0 {
			continue
		}
		suite := junitTestSuite{
			Name: string(ps.Pillar),
		}
		for _, item := range actives {
			var detail strings.Builder
			detail.WriteString("Rule: " + item.RuleID + "\n")
			detail.WriteString("Target: " + string(item.Kind) + "/" + item.TargetID() + "\n")
			if item.Cluster != "" {
				detail.WriteString("Cluster: " + item.Cluster + "\n")
			}
			detail.WriteString("Root Cause: " + item.RootCause + "\n")
			if len(item.Evidence) > 0 {
				detail.WriteString("Evidence: " + strings.Join(item.Evidence, "; ") + "\n")
			}
			detail.WriteString("Remediation: " + item.Suggestion + "\n")

			tc := junitTestCase{
				ClassName: fmt.Sprintf("k666s.%s.%s", ps.Pillar, item.RuleID),
				Name:      fmt.Sprintf("%s %s", item.TargetID(), item.Title),
			}
			// Only emit <failure> for Critical/Warning; keep Info advisories in <system-out> so CI builds aren't broken by informational hints.
			if item.Severity == diag.SeverityCritical || item.Severity == diag.SeverityWarning {
				tc.Failure = &junitFailure{
					Type:    item.Severity.String(),
					Message: item.Title,
					Body:    detail.String(),
				}
				suite.Failures++
			} else {
				tc.SystemOut = detail.String()
			}
			suite.TestCases = append(suite.TestCases, tc)
		}
		for _, sf := range supps {
			msg := "Suppressed"
			if sf.Suppressed != nil {
				msg = fmt.Sprintf("Suppressed (%s:%s): %s", sf.Suppressed.Source, sf.Suppressed.RuleName, sf.Suppressed.Reason)
			}
			suite.TestCases = append(suite.TestCases, junitTestCase{
				ClassName: fmt.Sprintf("k666s.%s.%s", ps.Pillar, sf.RuleID),
				Name:      fmt.Sprintf("%s %s", sf.TargetID(), sf.Title),
				Skipped:   &junitSkipped{Message: msg},
			})
			suite.Skipped++
		}
		if len(actives) == 0 {
			suite.TestCases = append(suite.TestCases, junitTestCase{
				ClassName: fmt.Sprintf("k666s.%s", ps.Pillar),
				Name:      fmt.Sprintf("Pillar %s healthy (score=%d/100, evaluated=%d)", ps.Pillar, ps.Score, ps.Evaluated),
			})
		}
		suite.Tests = len(suite.TestCases)
		root.Suites = append(root.Suites, suite)
		root.Tests += suite.Tests
		root.Failures += suite.Failures
		root.Skipped += suite.Skipped
	}

	if _, err := io.WriteString(w, xml.Header); err != nil {
		return err
	}
	enc := xml.NewEncoder(w)
	enc.Indent("", "  ")
	if err := enc.Encode(root); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\n")
	return err
}

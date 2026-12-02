package diag

import (
	"fmt"
	"math"
	"sort"

	"k666s/internal/k8s"
)

// DefaultPillarWeights returns the default percentage weights across the five health pillars.
func DefaultPillarWeights() map[Pillar]int {
	return map[Pillar]int{
		PillarAvailability: 35,
		PillarReliability:  20,
		PillarSecurity:     20,
		PillarNetwork:      15,
		PillarEfficiency:   10,
	}
}

// GradeForScore maps a 0-100 health score to Popeye-style A-F grades.
func GradeForScore(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 70:
		return "C"
	case score >= 60:
		return "D"
	default:
		return "F"
	}
}

func severityPenaltyFactor(sev Severity) float64 {
	switch sev {
	case SeverityCritical:
		return 1.0
	case SeverityWarning:
		return 0.5
	case SeverityInfo:
		return 0.15
	default:
		return 0.0
	}
}

// ComputeScorecard calculates weighted pass-ratio scores (0-100) and A-F grades
// per pillar, per resource kind, and overall with critical-availability hard caps.
func ComputeScorecard(findings []Finding, suppressed []Finding, stats []CheckStat, pillarWeights map[Pillar]int) Scorecard {
	weights := DefaultPillarWeights()
	for p, w := range pillarWeights {
		if w >= 0 {
			weights[p] = w
		}
	}

	type acc struct {
		evaluated  int
		denom      float64
		penalty    float64
		critical   int
		warning    int
		info       int
		suppressed int
	}

	pAcc := make(map[Pillar]*acc, 5)
	for _, p := range AllPillars() {
		pAcc[p] = &acc{}
	}
	kAcc := make(map[k8s.ResourceKind]*acc)
	getKindAcc := func(k k8s.ResourceKind) *acc {
		if a, ok := kAcc[k]; ok {
			return a
		}
		a := &acc{}
		kAcc[k] = a
		return a
	}

	totalEvaluated := 0
	for _, st := range stats {
		if st.Evaluated <= 0 {
			continue
		}
		w := st.Weight
		if w <= 0 {
			w = 5
		}
		totalEvaluated += st.Evaluated
		if pa, ok := pAcc[st.Pillar]; ok {
			pa.evaluated += st.Evaluated
			pa.denom += float64(st.Evaluated * w)
		}
		if st.Kind != "" {
			ka := getKindAcc(st.Kind)
			ka.evaluated += st.Evaluated
			ka.denom += float64(st.Evaluated * w)
		}
	}

	// Track independent critical availability failures for the hard cap.
	independentAvailCrit := make(map[string]bool)

	for _, f := range findings {
		w := f.Weight
		if w <= 0 {
			w = 5
		}
		pen := float64(w) * severityPenaltyFactor(f.Severity)

		pa, ok := pAcc[f.Pillar]
		if !ok {
			pa = &acc{}
			pAcc[f.Pillar] = pa
		}
		pa.penalty += pen
		switch f.Severity {
		case SeverityCritical:
			pa.critical++
		case SeverityWarning:
			pa.warning++
		case SeverityInfo:
			pa.info++
		}

		if f.Kind != "" {
			ka := getKindAcc(f.Kind)
			ka.penalty += pen
			switch f.Severity {
			case SeverityCritical:
				ka.critical++
			case SeverityWarning:
				ka.warning++
			case SeverityInfo:
				ka.info++
			}
		}

		if f.Pillar == PillarAvailability && f.Severity == SeverityCritical {
			key := f.GroupKey
			if key == "" {
				key = f.RuleID + "|" + string(f.Kind) + "|" + f.TargetID() + "|" + f.Container
			}
			if f.Cluster != "" {
				key = f.Cluster + "|" + key
			}
			independentAvailCrit[key] = true
		}
	}

	// Suppressed findings do not deduct score, but are counted for audit transparency.
	for _, f := range suppressed {
		if pa, ok := pAcc[f.Pillar]; ok {
			pa.suppressed++
		}
		if f.Kind != "" {
			getKindAcc(f.Kind).suppressed++
		}
	}

	scoreFromAcc := func(a *acc) (score int, available bool) {
		hasItems := a.evaluated > 0 || a.critical+a.warning+a.info > 0
		if !hasItems {
			return 100, false
		}
		denom := a.denom
		if denom < a.penalty {
			// Guard against analyzers reporting findings without matching CheckStat denominator.
			denom = a.penalty
		}
		if denom <= 0 {
			return 100, true
		}
		raw := 100.0 * (1.0 - a.penalty/denom)
		if raw < 0 {
			raw = 0
		}
		if raw > 100 {
			raw = 100
		}
		return int(math.Round(raw)), true
	}

	pillars := make([]PillarScore, 0, len(AllPillars()))
	var weightedSum, weightTotal float64
	var compSum, compWeight float64
	runtimeScore := 100

	for _, p := range AllPillars() {
		a := pAcc[p]
		sc, avail := scoreFromAcc(a)
		w := weights[p]
		ps := PillarScore{
			Pillar:     p,
			Score:      sc,
			Grade:      GradeForScore(sc),
			Available:  avail,
			Weight:     w,
			Evaluated:  a.evaluated,
			Critical:   a.critical,
			Warning:    a.warning,
			Info:       a.info,
			Suppressed: a.suppressed,
		}
		pillars = append(pillars, ps)
		if avail && w > 0 {
			weightedSum += float64(sc * w)
			weightTotal += float64(w)
			if p == PillarAvailability {
				runtimeScore = sc
			} else {
				compSum += float64(sc * w)
				compWeight += float64(w)
			}
		}
	}

	overall := 100
	if weightTotal > 0 {
		overall = int(math.Round(weightedSum / weightTotal))
	}
	complianceScore := 100
	if compWeight > 0 {
		complianceScore = int(math.Round(compSum / compWeight))
	}

	// Hard cap to prevent large-cluster dilution from hiding severe live availability outages.
	capped := false
	capReason := ""
	availCritCount := len(independentAvailCrit)
	if availCritCount >= 5 && overall > 59 {
		overall = 59
		capped = true
		capReason = fmt.Sprintf("Score capped at 59 (F): %d critical availability failure(s)", availCritCount)
	} else if availCritCount >= 1 && overall > 79 {
		overall = 79
		capped = true
		capReason = fmt.Sprintf("Score capped at 79 (C): %d critical availability failure(s)", availCritCount)
	}

	kinds := make([]KindScore, 0, len(kAcc))
	for k, a := range kAcc {
		sc, avail := scoreFromAcc(a)
		if !avail {
			continue
		}
		kinds = append(kinds, KindScore{
			Kind:       k,
			Score:      sc,
			Grade:      GradeForScore(sc),
			Evaluated:  a.evaluated,
			Critical:   a.critical,
			Warning:    a.warning,
			Info:       a.info,
			Suppressed: a.suppressed,
		})
	}
	sort.Slice(kinds, func(i, j int) bool {
		if kinds[i].Score != kinds[j].Score {
			return kinds[i].Score < kinds[j].Score
		}
		return kinds[i].Kind < kinds[j].Kind
	})

	return Scorecard{
		Overall:         overall,
		Grade:           GradeForScore(overall),
		Capped:          capped,
		CapReason:       capReason,
		RuntimeScore:    runtimeScore,
		ComplianceScore: complianceScore,
		TotalEvaluated:  totalEvaluated,
		Pillars:         pillars,
		Kinds:           kinds,
	}
}

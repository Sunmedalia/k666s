package diag

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

type patternMatcher struct {
	exact string
	re    *regexp.Regexp
}

func compilePatterns(raw []string) ([]patternMatcher, bool) {
	if len(raw) == 0 {
		return nil, true
	}
	out := make([]patternMatcher, 0, len(raw))
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if strings.HasPrefix(s, "rx:") {
			re, err := regexp.Compile(strings.TrimPrefix(s, "rx:"))
			if err != nil {
				// Fail-closed: invalid regex invalidates the rule rather than silently widening it.
				return nil, false
			}
			out = append(out, patternMatcher{re: re})
			continue
		}
		out = append(out, patternMatcher{exact: s})
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}

func matchAnyPattern(ms []patternMatcher, value string) bool {
	for _, m := range ms {
		if m.re != nil {
			if m.re.MatchString(value) {
				return true
			}
		} else if m.exact == "*" || m.exact == value {
			return true
		}
	}
	return false
}

type compiledExclude struct {
	source        string // "config" | "session"
	name          string
	reason        string
	invalid       bool // Fail-closed: never matches when any pattern/pillar/expiry is malformed
	expiresAtRaw  string
	expiresAt     time.Time
	hasExpiry     bool
	expired       bool
	namespaces    []patternMatcher
	names         []patternMatcher
	kinds         map[string]bool
	rules         map[string]bool
	allRules      bool
	pillars       map[Pillar]bool
	labelSelector map[string]string
}

// Suppressor evaluates Spinach-style config exclusions, session mutes, and in-place resource annotations.
type Suppressor struct {
	excludes          []compiledExclude
	annotationsEnable bool
	annotationKey     string
	now               time.Time
}

// NewSuppressor compiles config and session exclusion rules.
func NewSuppressor(cfg *DiagConfig, sessionExcludes []ExcludeRule, now time.Time) *Suppressor {
	if now.IsZero() {
		now = time.Now()
	}
	s := &Suppressor{
		annotationsEnable: false,
		annotationKey:     "k666s.io/ignore-rules",
		now:               now,
	}
	if cfg != nil {
		s.annotationsEnable = cfg.AnnotationsEnabled()
		s.annotationKey = cfg.AnnotationIgnoreKey()
		for _, ex := range cfg.Excludes {
			s.excludes = append(s.excludes, compileExcludeRule(ex, "config", now))
		}
	}
	for _, ex := range sessionExcludes {
		s.excludes = append(s.excludes, compileExcludeRule(ex, "session", now))
	}
	return s
}

func compileExcludeRule(ex ExcludeRule, source string, now time.Time) compiledExclude {
	nsPats, nsOK := compilePatterns(ex.Namespaces)
	namePats, nameOK := compilePatterns(ex.Names)
	ce := compiledExclude{
		source:        source,
		name:          ex.Name,
		reason:        ex.Reason,
		invalid:       !nsOK || !nameOK,
		expiresAtRaw:  strings.TrimSpace(ex.ExpiresAt),
		namespaces:    nsPats,
		names:         namePats,
		labelSelector: ex.LabelSelector,
	}
	if ce.expiresAtRaw != "" {
		if t, err := parseExpiryTime(ce.expiresAtRaw); err == nil {
			ce.hasExpiry = true
			ce.expiresAt = t
			ce.expired = now.After(t)
		} else {
			// Fail-closed: malformed expiresAt must never become a permanent exemption.
			ce.invalid = true
		}
	}
	if len(ex.Kinds) > 0 {
		ce.kinds = make(map[string]bool, len(ex.Kinds))
		for _, k := range ex.Kinds {
			if norm := normalizeKindToken(k); norm != "" {
				ce.kinds[norm] = true
			}
		}
		if len(ce.kinds) == 0 {
			ce.invalid = true
		}
	}
	if len(ex.Rules) > 0 {
		ce.rules = make(map[string]bool, len(ex.Rules))
		for _, r := range ex.Rules {
			norm := strings.ToUpper(strings.TrimSpace(r))
			if norm == "*" || norm == "ALL" {
				ce.allRules = true
			} else if norm != "" {
				ce.rules[norm] = true
			}
		}
		if !ce.allRules && len(ce.rules) == 0 {
			ce.invalid = true
		}
	}
	if len(ex.Pillars) > 0 {
		ce.pillars = make(map[Pillar]bool, len(ex.Pillars))
		for _, p := range ex.Pillars {
			if parsed, ok := ParsePillar(p); ok {
				ce.pillars[parsed] = true
			} else {
				ce.invalid = true
			}
		}
		if len(ce.pillars) == 0 {
			ce.invalid = true
		}
	}
	return ce
}

func normalizeKindToken(k string) string {
	s := strings.ToLower(strings.TrimSpace(k))
	return strings.TrimSuffix(s, "s")
}

func (ce *compiledExclude) matches(f *Finding) bool {
	if ce.invalid {
		return false
	}
	// Require at least one matcher criterion to avoid accidental blanket suppression.
	hasCriteria := len(ce.namespaces) > 0 || len(ce.names) > 0 || len(ce.kinds) > 0 ||
		len(ce.rules) > 0 || ce.allRules || len(ce.pillars) > 0 || len(ce.labelSelector) > 0
	if !hasCriteria {
		return false
	}
	if len(ce.namespaces) > 0 && !matchAnyPattern(ce.namespaces, f.Namespace) {
		return false
	}
	if len(ce.names) > 0 {
		if !matchAnyPattern(ce.names, f.Name) && !matchAnyPattern(ce.names, f.TargetID()) {
			return false
		}
	}
	if len(ce.kinds) > 0 {
		if !ce.kinds[normalizeKindToken(string(f.Kind))] && !ce.kinds[normalizeKindToken(f.Kind.DisplayName())] {
			return false
		}
	}
	if len(ce.rules) > 0 || ce.allRules {
		if !ce.allRules && !ce.rules[strings.ToUpper(strings.TrimSpace(f.RuleID))] {
			return false
		}
	}
	if len(ce.pillars) > 0 && !ce.pillars[f.Pillar] {
		return false
	}
	if len(ce.labelSelector) > 0 {
		if len(f.Labels) == 0 {
			return false
		}
		for k, v := range ce.labelSelector {
			if f.Labels[k] != v {
				return false
			}
		}
	}
	return true
}

// Filter partitions findings into active and suppressed lists, also surfacing expired-rule warnings.
func (s *Suppressor) Filter(findings []Finding) (active []Finding, suppressed []Finding, warnings []string) {
	if s == nil || len(findings) == 0 {
		return findings, nil, nil
	}
	warnedExpired := make(map[string]bool)

	for _, f := range findings {
		// 1. Check in-place resource annotation exemption first.
		// Security: never allow untrusted workload annotations to suppress Security pillar or Critical findings.
		if s.annotationsEnable && len(f.Annotations) > 0 && f.Pillar != PillarSecurity && f.Severity != SeverityCritical {
			if raw, ok := f.Annotations[s.annotationKey]; ok && annotationIgnoresRule(raw, f.RuleID) {
				f.Suppressed = &SuppressionMatch{
					Source:   "annotation",
					RuleName: s.annotationKey,
					Reason:   "Exempted via resource annotation " + s.annotationKey,
				}
				suppressed = append(suppressed, f)
				continue
			}
		}

		// 2. Check Spinach config / session exclusion rules.
		var matchedExpired *compiledExclude
		isSuppressed := false
		for i := range s.excludes {
			ce := &s.excludes[i]
			if !ce.matches(&f) {
				continue
			}
			if ce.expired {
				matchedExpired = ce
				continue
			}
			f.Suppressed = &SuppressionMatch{
				Source:    ce.source,
				RuleName:  ce.name,
				Reason:    ce.reason,
				ExpiresAt: ce.expiresAtRaw,
				Expired:   false,
			}
			suppressed = append(suppressed, f)
			isSuppressed = true
			break
		}
		if isSuppressed {
			continue
		}
		if matchedExpired != nil {
			f.Suppressed = &SuppressionMatch{
				Source:    matchedExpired.source,
				RuleName:  matchedExpired.name,
				Reason:    matchedExpired.reason,
				ExpiresAt: matchedExpired.expiresAtRaw,
				Expired:   true,
			}
			key := matchedExpired.name + "|" + matchedExpired.expiresAtRaw
			if !warnedExpired[key] {
				warnedExpired[key] = true
				warnings = append(warnings, fmt.Sprintf("exclusion rule %q expired on %s and is no longer suppressing findings", matchedExpired.name, matchedExpired.expiresAtRaw))
			}
		}
		active = append(active, f)
	}
	return active, suppressed, warnings
}

func annotationIgnoresRule(raw, ruleID string) bool {
	target := strings.ToUpper(strings.TrimSpace(ruleID))
	if target == "" {
		return false
	}
	for _, tok := range strings.Split(raw, ",") {
		t := strings.ToUpper(strings.TrimSpace(tok))
		if t == "" || t == "*" || t == "ALL" {
			continue
		}
		if t == target {
			return true
		}
	}
	return false
}

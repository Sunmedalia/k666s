package explain

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"k666s/internal/diag"
	"k666s/internal/k8s"
)

var (
	rePEMKey     = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	reJWT        = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}`)
	reBearer     = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{6,}`)
	reBasicAuth  = regexp.MustCompile(`(?i)\bBasic\s+[A-Za-z0-9+/=]{8,}`)
	reCloudToken = regexp.MustCompile(`\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{10,})\b`)
	reCredKV     = regexp.MustCompile(`(?i)(["']?)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)\b(["']?)\s*([:=])\s*(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s,;'"}\]]+))`)
	reURL        = regexp.MustCompile(`(?i)\b(?:https?|postgres(?:ql)?|mysql|rediss?|mongodb(?:\+srv)?|amqps?|s3|gs|ftps?|ldaps?|nats)://[^\s'"<>)}\]]+`)
	reIPCIDR     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b`)
	reIPv6       = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}(?:/\d{1,3})?\b|\b(?:[0-9a-f]{1,4}:){1,6}:(?:[0-9a-f]{1,4})?(?::[0-9a-f]{1,4}){0,5}(?:/\d{1,3})?\b|::(?:[0-9a-f]{1,4}:){0,5}[0-9a-f]{1,4}(?:/\d{1,3})?\b`)
	reDomainHost = regexp.MustCompile(`\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,12}\b`)
)

var nonHostExtensions = map[string]bool{
	"yaml": true, "yml": true, "json": true, "toml": true, "xml": true,
	"crt": true, "cer": true, "pem": true, "key": true, "pub": true, "csr": true,
	"log": true, "txt": true, "md": true, "csv": true, "conf": true, "cfg": true, "ini": true, "env": true,
	"go": true, "py": true, "js": true, "ts": true, "sh": true, "bash": true, "rb": true, "rs": true, "java": true,
	"so": true, "bin": true, "exe": true, "gz": true, "tar": true, "zip": true, "tgz": true,
	"html": true, "htm": true, "css": true, "svg": true, "png": true, "jpg": true, "pdf": true, "sock": true,
}

// PromptPayload is the structured finding payload prepared for an LLM prompt.
type PromptPayload struct {
	RuleID     string   `json:"ruleId"`
	Severity   string   `json:"severity"`
	Pillar     string   `json:"pillar"`
	Category   string   `json:"category"`
	Kind       string   `json:"kind"`
	Cluster    string   `json:"cluster,omitempty"`
	Namespace  string   `json:"namespace,omitempty"`
	Name       string   `json:"name"`
	Container  string   `json:"container,omitempty"`
	Title      string   `json:"title"`
	RootCause  string   `json:"rootCause"`
	Evidence   []string `json:"evidence,omitempty"`
	Related    []string `json:"related,omitempty"`
	Suggestion string   `json:"suggestion"`
}

// Anonymizer deterministically replaces sensitive topology identifiers, IPs, domains, URLs,
// and credentials with reversible placeholders (topology tokens are restored on Deanonymize,
// while credential/JWT tokens remain permanently redacted).
type Anonymizer struct {
	origToToken map[string]string
	tokenToOrig map[string]string
	counters    map[string]int
	redacted    map[string]bool // tokens that must NEVER be unmasked back to plaintext
}

// NewAnonymizer creates a fresh deterministic Anonymizer session.
func NewAnonymizer() *Anonymizer {
	return &Anonymizer{
		origToToken: make(map[string]string),
		tokenToOrig: make(map[string]string),
		counters:    make(map[string]int),
		redacted:    make(map[string]bool),
	}
}

func (a *Anonymizer) register(prefix, original string, allowRestore bool) string {
	orig := strings.TrimSpace(original)
	if orig == "" {
		return ""
	}
	if tok, ok := a.origToToken[orig]; ok {
		return tok
	}
	a.counters[prefix]++
	tok := fmt.Sprintf("<%s_%d>", prefix, a.counters[prefix])
	a.origToToken[orig] = tok
	if allowRestore {
		a.tokenToOrig[tok] = orig
	} else {
		a.redacted[tok] = true
	}
	return tok
}

func kindPrefix(kind k8s.ResourceKind) string {
	switch kind {
	case k8s.KindPods:
		return "POD"
	case k8s.KindNodes:
		return "NODE"
	case k8s.KindServices:
		return "SVC"
	case k8s.KindDeployments:
		return "DEPLOY"
	case k8s.KindStatefulSets:
		return "STS"
	case k8s.KindDaemonSets:
		return "DS"
	case k8s.KindIngresses:
		return "ING"
	case k8s.KindPVCs:
		return "PVC"
	case k8s.KindPVs:
		return "PV"
	case k8s.KindSecrets:
		return "SECRET"
	case k8s.KindConfigMaps:
		return "CM"
	case k8s.KindNamespaces:
		return "NS"
	default:
		return "RES"
	}
}

// AnonymizeFinding builds an anonymized PromptPayload for f and records all token mappings.
func (a *Anonymizer) AnonymizeFinding(f diag.Finding) PromptPayload {
	// Pre-register known identifiers so exact string matches inside free-text messages get scrubbed first.
	clTok := a.register("CLUSTER", f.Cluster, true)
	nsTok := a.register("NS", f.Namespace, true)
	nameTok := a.register(kindPrefix(f.Kind), f.Name, true)
	contTok := a.register("CONTAINER", f.Container, true)

	for _, r := range f.Related {
		if r.Namespace != "" {
			a.register("NS", r.Namespace, true)
		}
		if r.Name != "" {
			a.register(kindPrefix(r.Kind), r.Name, true)
		}
	}

	evOut := make([]string, 0, len(f.Evidence))
	for _, e := range f.Evidence {
		evOut = append(evOut, a.ScrubText(e))
	}

	relOut := make([]string, 0, len(f.Related))
	for _, r := range f.Related {
		rn := a.register(kindPrefix(r.Kind), r.Name, true)
		target := rn
		if r.Namespace != "" {
			target = a.register("NS", r.Namespace, true) + "/" + rn
		}
		line := fmt.Sprintf("%s %s/%s", r.Relation, r.Kind, target)
		if r.Status != "" {
			line += " [" + a.ScrubText(r.Status) + "]"
		}
		relOut = append(relOut, line)
	}

	return PromptPayload{
		RuleID:     f.RuleID,
		Severity:   f.Severity.String(),
		Pillar:     string(f.Pillar),
		Category:   f.Category,
		Kind:       string(f.Kind),
		Cluster:    clTok,
		Namespace:  nsTok,
		Name:       nameTok,
		Container:  contTok,
		Title:      a.ScrubText(f.Title),
		RootCause:  a.ScrubText(f.RootCause),
		Evidence:   evOut,
		Related:    relOut,
		Suggestion: a.ScrubText(f.Suggestion),
	}
}

// RawPayload builds an un-anonymized PromptPayload when anonymize=false is explicitly requested.
func RawPayload(f diag.Finding) PromptPayload {
	relOut := make([]string, 0, len(f.Related))
	for _, r := range f.Related {
		target := r.Name
		if r.Namespace != "" {
			target = r.Namespace + "/" + r.Name
		}
		line := fmt.Sprintf("%s %s/%s", r.Relation, r.Kind, target)
		if r.Status != "" {
			line += " [" + r.Status + "]"
		}
		relOut = append(relOut, line)
	}
	return PromptPayload{
		RuleID:     f.RuleID,
		Severity:   f.Severity.String(),
		Pillar:     string(f.Pillar),
		Category:   f.Category,
		Kind:       string(f.Kind),
		Cluster:    f.Cluster,
		Namespace:  f.Namespace,
		Name:       f.Name,
		Container:  f.Container,
		Title:      f.Title,
		RootCause:  f.RootCause,
		Evidence:   append([]string(nil), f.Evidence...),
		Related:    relOut,
		Suggestion: f.Suggestion,
	}
}

// ScrubText replaces registered identifiers, secrets, JWTs, URLs, IPs/CIDRs, and hostnames in text.
func (a *Anonymizer) ScrubText(text string) string {
	if text == "" {
		return ""
	}
	out := text

	// 1. Always scrub credentials / PEM keys / JWT / Bearer / Basic / cloud tokens first (non-restorable).
	out = rePEMKey.ReplaceAllStringFunc(out, func(m string) string {
		return a.register("PEM_KEY", m, false)
	})
	out = reJWT.ReplaceAllStringFunc(out, func(m string) string {
		return a.register("TOKEN", m, false)
	})
	out = reBearer.ReplaceAllStringFunc(out, func(m string) string {
		parts := strings.Fields(m)
		if len(parts) == 2 {
			return "Bearer " + a.register("SECRET", parts[1], false)
		}
		return a.register("SECRET", m, false)
	})
	out = reBasicAuth.ReplaceAllStringFunc(out, func(m string) string {
		parts := strings.Fields(m)
		if len(parts) == 2 {
			return "Basic " + a.register("SECRET", parts[1], false)
		}
		return a.register("SECRET", m, false)
	})
	out = reCloudToken.ReplaceAllStringFunc(out, func(m string) string {
		return a.register("TOKEN", m, false)
	})
	out = reCredKV.ReplaceAllStringFunc(out, func(m string) string {
		sub := reCredKV.FindStringSubmatch(m)
		if len(sub) == 8 {
			q1, key, q2, sep := sub[1], sub[2], sub[3], sub[4]
			switch {
			case sub[5] != "":
				return q1 + key + q2 + sep + `"` + a.register("SECRET", sub[5], false) + `"`
			case sub[6] != "":
				return q1 + key + q2 + sep + `'` + a.register("SECRET", sub[6], false) + `'`
			case sub[7] != "":
				return q1 + key + q2 + sep + a.register("SECRET", sub[7], false)
			}
		}
		return a.register("SECRET", m, false)
	})

	// 2. Scrub URLs (HTTP(S) + DB/storage/queue schemes) before hostnames/IPs.
	// URLs containing embedded userinfo (@), query parameters (?), or non-HTTP schemes are never restored.
	out = reURL.ReplaceAllStringFunc(out, func(m string) string {
		lower := strings.ToLower(m)
		isHTTP := strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
		hasSensitive := strings.Contains(m, "@") || strings.Contains(m, "?")
		allowRestore := isHTTP && !hasSensitive
		return a.register("URL", m, allowRestore)
	})

	// 3. Replace registered Kubernetes identifiers longest-first on ASCII identifier boundaries.
	keys := make([]string, 0, len(a.origToToken))
	for orig := range a.origToToken {
		if len(orig) < 2 {
			continue
		}
		keys = append(keys, orig)
	}
	sort.Slice(keys, func(i, j int) bool {
		if len(keys[i]) != len(keys[j]) {
			return len(keys[i]) > len(keys[j])
		}
		return keys[i] < keys[j]
	})
	for _, orig := range keys {
		tok := a.origToToken[orig]
		out = replaceIdentifierBounded(out, orig, tok)
	}

	// 4. Scrub remaining IPv4/CIDR, IPv6, and internal/external hostnames.
	out = reIPCIDR.ReplaceAllStringFunc(out, func(m string) string {
		return a.register("IP", m, true)
	})
	out = reIPv6.ReplaceAllStringFunc(out, func(m string) string {
		// Avoid matching plain HH:MM:SS timestamps (exact 2 colons, all 2-digit decimal groups).
		if looksLikeTimestamp(m) {
			return m
		}
		return a.register("IP", m, true)
	})
	out = reDomainHost.ReplaceAllStringFunc(out, func(m string) string {
		if idx := strings.LastIndex(m, "."); idx >= 0 {
			tld := strings.ToLower(m[idx+1:])
			if nonHostExtensions[tld] {
				return m
			}
		}
		return a.register("HOST", m, true)
	})

	return out
}

func isIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
}

func replaceIdentifierBounded(text, old, repl string) string {
	if old == "" || !strings.Contains(text, old) {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	i := 0
	n := len(text)
	m := len(old)
	for i < n {
		idx := strings.Index(text[i:], old)
		if idx < 0 {
			b.WriteString(text[i:])
			break
		}
		pos := i + idx
		leftOK := pos == 0 || !isIdentChar(text[pos-1])
		rightOK := pos+m == n || !isIdentChar(text[pos+m])
		b.WriteString(text[i:pos])
		if leftOK && rightOK {
			b.WriteString(repl)
		} else {
			b.WriteString(old)
		}
		i = pos + m
	}
	return b.String()
}

func looksLikeTimestamp(s string) bool {
	if strings.Contains(s, "::") || strings.Contains(s, "/") {
		return false
	}
	parts := strings.Split(s, ":")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if len(p) != 2 {
			return false
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
		}
	}
	return true
}

// Deanonymize restores registered topology placeholders in LLM output while keeping credentials redacted.
func (a *Anonymizer) Deanonymize(text string) string {
	if a == nil || text == "" || len(a.tokenToOrig) == 0 {
		return text
	}
	tokens := make([]string, 0, len(a.tokenToOrig))
	for tok := range a.tokenToOrig {
		tokens = append(tokens, tok)
	}
	sort.Slice(tokens, func(i, j int) bool {
		if len(tokens[i]) != len(tokens[j]) {
			return len(tokens[i]) > len(tokens[j])
		}
		return tokens[i] < tokens[j]
	})
	out := text
	for _, tok := range tokens {
		out = strings.ReplaceAll(out, tok, a.tokenToOrig[tok])
	}
	return out
}

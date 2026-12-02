package policy

import (
	"bytes"
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"sigs.k8s.io/yaml"
)

//go:embed builtin/rules/*.yaml builtin/frameworks/*.yaml builtin/exceptions/*.yaml
var builtinFS embed.FS

// Bundle contains all loaded rules, compliance frameworks, exceptions, and runtime signatures.
type Bundle struct {
	Rules         []*SecurityRule
	Frameworks    []*FrameworkSpec
	Exceptions    []*ExceptionPolicy
	RuntimePack   *RuntimeSignaturePack
	LoadWarnings  []string
}

// LoadOptions configures external policy directory and exception file overlays.
type LoadOptions struct {
	PolicyDir      string
	ExceptionFiles []string
}

// LoadBundle loads embedded built-in policies and optionally overlays external YAML policies and exceptions.
func LoadBundle(opts LoadOptions) (*Bundle, error) {
	b := &Bundle{}
	ruleByID := make(map[string]*SecurityRule)
	fwByID := make(map[string]*FrameworkSpec)
	excByName := make(map[string]*ExceptionPolicy)

	addDoc := func(source string, raw []byte, exceptionsOnly bool) error {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 {
			return nil
		}
		var header struct {
			APIVersion string `json:"apiVersion"`
			Kind       string `json:"kind"`
		}
		if err := yaml.Unmarshal(trimmed, &header); err != nil {
			return fmt.Errorf("%s: invalid YAML header: %w", source, err)
		}
		if header.Kind == "" {
			return nil
		}
		if exceptionsOnly && header.Kind != "ExceptionPolicy" {
			return fmt.Errorf("%s: --exceptions file only permits kind ExceptionPolicy, got %q (cannot override rules or redlines via exceptions)", source, header.Kind)
		}
		switch header.Kind {
		case "SecurityRule":
			var r SecurityRule
			if err := yaml.Unmarshal(trimmed, &r); err != nil {
				return fmt.Errorf("%s: parse SecurityRule: %w", source, err)
			}
			if r.Metadata.ID == "" {
				return fmt.Errorf("%s: SecurityRule missing metadata.id", source)
			}
			ruleByID[r.Metadata.ID] = &r
		case "Framework":
			var fw FrameworkSpec
			if err := yaml.Unmarshal(trimmed, &fw); err != nil {
				return fmt.Errorf("%s: parse Framework: %w", source, err)
			}
			if fw.Metadata.ID == "" {
				return fmt.Errorf("%s: Framework missing metadata.id", source)
			}
			fwByID[strings.ToLower(fw.Metadata.ID)] = &fw
		case "ExceptionPolicy":
			var ex ExceptionPolicy
			if err := yaml.Unmarshal(trimmed, &ex); err != nil {
				return fmt.Errorf("%s: parse ExceptionPolicy: %w", source, err)
			}
			if ex.Metadata.Name == "" {
				return fmt.Errorf("%s: ExceptionPolicy missing metadata.name", source)
			}
			excByName[ex.Metadata.Name] = &ex
		case "RuntimeSignaturePack":
			var rp RuntimeSignaturePack
			if err := yaml.Unmarshal(trimmed, &rp); err != nil {
				return fmt.Errorf("%s: parse RuntimeSignaturePack: %w", source, err)
			}
			if b.RuntimePack == nil {
				b.RuntimePack = &rp
			} else {
				mergeRuntimePack(b.RuntimePack, &rp)
			}
		default:
			b.LoadWarnings = append(b.LoadWarnings, fmt.Sprintf("%s: ignoring unsupported policy kind %q", source, header.Kind))
		}
		return nil
	}

	parseFileBytes := func(source string, data []byte, exceptionsOnly bool) error {
		docs := splitYAMLDocuments(data)
		for i, doc := range docs {
			docSrc := source
			if len(docs) > 1 {
				docSrc = fmt.Sprintf("%s#%d", source, i+1)
			}
			if err := addDoc(docSrc, doc, exceptionsOnly); err != nil {
				return err
			}
		}
		return nil
	}

	// 1. Load embedded built-in library
	if err := fs.WalkDir(builtinFS, "builtin", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || (!strings.HasSuffix(p, ".yaml") && !strings.HasSuffix(p, ".yml")) {
			return err
		}
		data, rerr := builtinFS.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		return parseFileBytes("builtin:"+p, data, false)
	}); err != nil {
		return nil, fmt.Errorf("load builtin policy library: %w", err)
	}

	// 2. Overlay external --policy-dir (recursive .yaml/.yml)
	if strings.TrimSpace(opts.PolicyDir) != "" {
		dir := expandTilde(strings.TrimSpace(opts.PolicyDir))
		info, err := os.Stat(dir)
		if err != nil {
			return nil, fmt.Errorf("policy-dir %q: %w", dir, err)
		}
		if !info.IsDir() {
			data, rerr := os.ReadFile(dir)
			if rerr != nil {
				return nil, fmt.Errorf("read policy file %q: %w", dir, rerr)
			}
			if err := parseFileBytes(dir, data, false); err != nil {
				return nil, err
			}
		} else {
			if err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, werr error) error {
				if werr != nil || d.IsDir() {
					return werr
				}
				lower := strings.ToLower(p)
				if !strings.HasSuffix(lower, ".yaml") && !strings.HasSuffix(lower, ".yml") {
					return nil
				}
				data, rerr := os.ReadFile(p)
				if rerr != nil {
					return rerr
				}
				return parseFileBytes(p, data, false)
			}); err != nil {
				return nil, err
			}
		}
	}

	// 3. Overlay explicit --exceptions files (strictly restricted to kind: ExceptionPolicy)
	for _, ef := range opts.ExceptionFiles {
		ef = expandTilde(strings.TrimSpace(ef))
		if ef == "" {
			continue
		}
		data, err := os.ReadFile(ef)
		if err != nil {
			return nil, fmt.Errorf("read exceptions file %q: %w", ef, err)
		}
		if err := parseFileBytes(ef, data, true); err != nil {
			return nil, err
		}
	}

	// Materialize deterministically sorted slices
	ruleIDs := make([]string, 0, len(ruleByID))
	for id := range ruleByID {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)
	for _, id := range ruleIDs {
		b.Rules = append(b.Rules, ruleByID[id])
	}

	fwIDs := make([]string, 0, len(fwByID))
	for id := range fwByID {
		fwIDs = append(fwIDs, id)
	}
	sort.Strings(fwIDs)
	for _, id := range fwIDs {
		b.Frameworks = append(b.Frameworks, fwByID[id])
	}

	excNames := make([]string, 0, len(excByName))
	for name := range excByName {
		excNames = append(excNames, name)
	}
	sort.Strings(excNames)
	for _, name := range excNames {
		b.Exceptions = append(b.Exceptions, excByName[name])
	}

	return b, nil
}

// LoadBuiltinRuntimePack returns the embedded RuntimeSignaturePack (with optional external overlay).
func LoadBuiltinRuntimePack(policyDir string) (*RuntimeSignaturePack, error) {
	b, err := LoadBundle(LoadOptions{PolicyDir: policyDir})
	if err != nil {
		return nil, err
	}
	return b.RuntimePack, nil
}

// ValidateBundle loads and validates all rules (including CEL compilation), frameworks, exceptions, and runtime signatures.
func ValidateBundle(opts LoadOptions) *ValidationReport {
	rep := &ValidationReport{}
	b, err := LoadBundle(opts)
	if err != nil {
		rep.Errors = append(rep.Errors, err.Error())
		return rep
	}
	rep.Warnings = append(rep.Warnings, b.LoadWarnings...)
	rep.RuleCount = len(b.Rules)
	rep.FrameworkCount = len(b.Frameworks)
	rep.ExceptionCount = len(b.Exceptions)
	if b.RuntimePack != nil {
		rep.RuntimeSigCnt = len(b.RuntimePack.Spec.CommandSignatures)
	}

	eng, err := NewEngine(b)
	if err != nil {
		rep.Errors = append(rep.Errors, err.Error())
	} else {
		rep.Warnings = append(rep.Warnings, eng.CompileWarnings()...)
	}

	ruleSet := make(map[string]bool, len(b.Rules))
	for _, r := range b.Rules {
		ruleSet[r.Metadata.ID] = true
		if len(r.Spec.TargetKinds) == 0 {
			rep.Errors = append(rep.Errors, fmt.Sprintf("rule %s: targetKinds cannot be empty", r.Metadata.ID))
		}
		if r.Metadata.Title == "" {
			rep.Errors = append(rep.Errors, fmt.Sprintf("rule %s: title cannot be empty", r.Metadata.ID))
		}
	}

	for _, fw := range b.Frameworks {
		for _, ctrl := range fw.Spec.Controls {
			for _, rid := range ctrl.RuleIDs {
				if !ruleSet[rid] {
					rep.Warnings = append(rep.Warnings, fmt.Sprintf("framework %s control %s references unknown rule %s", fw.Metadata.ID, ctrl.ID, rid))
				}
			}
		}
	}

	now := time.Now().UTC()
	for _, ex := range b.Exceptions {
		if ex.Metadata.ExpiresAt != "" {
			ts, perr := time.Parse(time.RFC3339, ex.Metadata.ExpiresAt)
			if perr != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("exception %s: invalid expiresAt %q (must be RFC3339): %v", ex.Metadata.Name, ex.Metadata.ExpiresAt, perr))
			} else if now.After(ts) {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("exception %s expired at %s (inactive)", ex.Metadata.Name, ex.Metadata.ExpiresAt))
			}
		}
		if ex.Spec.NameRegex != "" {
			if _, rerr := regexp.Compile(ex.Spec.NameRegex); rerr != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("exception %s: invalid nameRegex %q: %v", ex.Metadata.Name, ex.Spec.NameRegex, rerr))
			}
		}
	}

	if b.RuntimePack != nil {
		if b.RuntimePack.Spec.FakeKernelThreadRe != "" {
			if _, rerr := regexp.Compile(b.RuntimePack.Spec.FakeKernelThreadRe); rerr != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("runtime pack invalid fakeKernelThreadRegex: %v", rerr))
			}
		}
		for _, sig := range b.RuntimePack.Spec.CommandSignatures {
			if _, rerr := regexp.Compile(sig.Pattern); rerr != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("runtime signature %s invalid pattern %q: %v", sig.ID, sig.Pattern, rerr))
			}
		}
	}

	return rep
}

func mergeRuntimePack(dst, src *RuntimeSignaturePack) {
	if dst == nil || src == nil {
		return
	}
	if dst.Spec.RiskyPorts == nil && len(src.Spec.RiskyPorts) > 0 {
		dst.Spec.RiskyPorts = make(map[int]string)
	}
	for k, v := range src.Spec.RiskyPorts {
		dst.Spec.RiskyPorts[k] = v
	}
	dst.Spec.IMDSIPs = append(dst.Spec.IMDSIPs, src.Spec.IMDSIPs...)
	dst.Spec.WebParentProcs = append(dst.Spec.WebParentProcs, src.Spec.WebParentProcs...)
	dst.Spec.ShellChildProcs = append(dst.Spec.ShellChildProcs, src.Spec.ShellChildProcs...)
	dst.Spec.SuspiciousEnvKeys = append(dst.Spec.SuspiciousEnvKeys, src.Spec.SuspiciousEnvKeys...)
	dst.Spec.BenignDeletedPaths = append(dst.Spec.BenignDeletedPaths, src.Spec.BenignDeletedPaths...)
	dst.Spec.HighRiskCaps = append(dst.Spec.HighRiskCaps, src.Spec.HighRiskCaps...)
	if src.Spec.FakeKernelThreadRe != "" {
		dst.Spec.FakeKernelThreadRe = src.Spec.FakeKernelThreadRe
	}
	dst.Spec.CommandSignatures = append(dst.Spec.CommandSignatures, src.Spec.CommandSignatures...)
}

func splitYAMLDocuments(data []byte) [][]byte {
	lines := strings.Split(string(data), "\n")
	var docs [][]byte
	var cur []string
	flush := func() {
		joined := strings.TrimSpace(strings.Join(cur, "\n"))
		if joined != "" {
			docs = append(docs, []byte(joined))
		}
		cur = nil
	}
	for _, l := range lines {
		// Only treat column-0 "---" as a YAML document separator (never split indented "---" inside block scalars).
		if strings.TrimRight(l, " \t\r") == "---" {
			flush()
			continue
		}
		cur = append(cur, l)
	}
	flush()
	return docs
}

func expandTilde(p string) string {
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

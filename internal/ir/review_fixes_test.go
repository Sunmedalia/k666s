package ir

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"k666s/internal/ir/policy"
)

func TestProcParserDoesNotDropSpoofedK666SProcsArgvAndAppliesCustomRuntimePack(t *testing.T) {
	// Malicious process embeds "K666S_PROCS" in argv to evade naive substring filtering.
	raw := strings.Join([]string{
		markerProcs,
		"777|1|0|/tmp/miner|/tmp/miner --pool stratum+tcp://evil:3333 --tag K666S_PROCS",
		"888|1|0|/usr/bin/custom-c2|/usr/bin/custom-c2 --beacon-custom-xyz",
	}, "\n")
	parsed := ParseCollectorOutputFull(raw)
	if len(parsed.Processes) != 2 {
		t.Fatalf("expected malicious process containing K666S_PROCS in argv NOT to be dropped, got %d procs: %+v", len(parsed.Processes), parsed.Processes)
	}

	// Verify custom RuntimeSignaturePack from --policy-dir is honored by EvaluateRuntimeArtifactsWithPack.
	customPack := &policy.RuntimeSignaturePack{
		Spec: policy.RuntimePackSpec{
			CommandSignatures: []policy.RuntimeSignature{
				{
					ID:       "CUSTOM-RT-999",
					Title:    "Custom beacon signature",
					Pattern:  `--beacon-custom-xyz`,
					Severity: "CRITICAL",
					Category: "Runtime",
					MITRE:    "T1071 Custom C2",
				},
			},
		},
	}
	res := &RuntimeTargetResult{
		Cluster:    "prod",
		TargetType: "Pod",
		Namespace:  "app",
		Name:       "p1",
		Processes:  parsed.Processes,
	}
	alerts := EvaluateRuntimeArtifactsWithPack(res, nil, customPack)
	foundCustom := false
	for _, a := range alerts {
		if a.RuleID == "CUSTOM-RT-999" {
			foundCustom = true
		}
	}
	if !foundCustom {
		t.Fatalf("expected custom RuntimeSignaturePack rule CUSTOM-RT-999 to fire, got alerts=%+v", alerts)
	}
}

func TestEphemeralScriptGuardsEmptyFSPrefixAndStripsBackslash(t *testing.T) {
	script := buildEphemeralTargetCollectorScript([]string{`/tmp/evil\`, `/tmp/good`})
	if strings.Contains(script, `/tmp/evil\`) {
		t.Fatalf("expected custom path containing backslash to be rejected from ephemeral script")
	}
	if !strings.Contains(script, `/tmp/good`) {
		t.Fatalf("expected valid custom path /tmp/good in ephemeral script")
	}
	if !strings.Contains(script, markerEphemeralErr) || !strings.Contains(script, `if [ -n "$fs_prefix" ]; then`) {
		t.Fatalf("expected ephemeral script to emit error marker and guard filesystem scan when fs_prefix is empty")
	}
}

func TestEvidenceVerifyCatchesManifestTamperSymlinkAndDuplicateTarEntries(t *testing.T) {
	tmp := t.TempDir()
	bundleDir := filepath.Join(tmp, "bundle")
	if err := os.MkdirAll(filepath.Join(bundleDir, "controlplane"), 0o700); err != nil {
		t.Fatal(err)
	}
	podData := []byte("kind: Pod\n")
	if err := os.WriteFile(filepath.Join(bundleDir, "controlplane/pod.yaml"), podData, 0o600); err != nil {
		t.Fatal(err)
	}
	podSum := sha256.Sum256(podData)
	podHex := hex.EncodeToString(podSum[:])

	man := EvidenceManifest{
		CaseID:  "CASE-ORIG",
		Cluster: "prod",
		Files:   map[string]string{"controlplane/pod.yaml": podHex},
	}
	manBytes, _ := json.MarshalIndent(man, "", "  ")
	if err := os.WriteFile(filepath.Join(bundleDir, "manifest.json"), manBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	manSum := sha256.Sum256(manBytes)
	if err := WriteSHA256Sums(bundleDir, map[string]string{
		"controlplane/pod.yaml": podHex,
		"manifest.json":         hex.EncodeToString(manSum[:]),
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Untampered bundle passes
	resOK, err := VerifyEvidenceBundle(bundleDir)
	if err != nil || !resOK.Valid {
		t.Fatalf("expected valid bundle, got res=%+v err=%v", resOK, err)
	}

	// 2. Tamper manifest.json CaseID -> MUST fail verification!
	tamperedMan := strings.Replace(string(manBytes), "CASE-ORIG", "CASE-FAKE", 1)
	if err := os.WriteFile(filepath.Join(bundleDir, "manifest.json"), []byte(tamperedMan), 0o600); err != nil {
		t.Fatal(err)
	}
	resManTamper, err := VerifyEvidenceBundle(bundleDir)
	if err != nil || resManTamper.Valid || len(resManTamper.TamperedFiles) != 1 || resManTamper.TamperedFiles[0] != "manifest.json" {
		t.Fatalf("expected manifest.json tamper detection, got res=%+v err=%v", resManTamper, err)
	}
	// Restore manifest.json and inject a symlink into bundleDir -> MUST reject symlink!
	_ = os.WriteFile(filepath.Join(bundleDir, "manifest.json"), manBytes, 0o600)
	if err := os.Symlink("/etc/hosts", filepath.Join(bundleDir, "sneaky-link")); err != nil {
		t.Fatal(err)
	}
	resSym, err := VerifyEvidenceBundle(bundleDir)
	if err != nil || resSym.Valid || !strings.Contains(strings.Join(resSym.Errors, ";"), "symlink") {
		t.Fatalf("expected symlink rejection in directory bundle, got res=%+v err=%v", resSym, err)
	}

	// 3. Craft tar.gz with a symlink entry AND duplicate entry -> MUST reject both!
	tarPath := filepath.Join(tmp, "evil.tar.gz")
	f, err := os.Create(tarPath)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	writeEntry := func(name string, body []byte) {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(body)
	}
	sumsData, _ := os.ReadFile(filepath.Join(bundleDir, "SHA256SUMS"))
	writeEntry("SHA256SUMS", sumsData)
	writeEntry("manifest.json", manBytes)
	writeEntry("controlplane/pod.yaml", podData)
	writeEntry("controlplane/pod.yaml", []byte("evil-duplicate")) // duplicate entry!
	_ = tw.WriteHeader(&tar.Header{Name: "evil-symlink", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})
	_ = tw.Close()
	_ = gz.Close()
	_ = f.Close()

	resTar, err := VerifyEvidenceBundle(tarPath)
	if err != nil || resTar.Valid {
		t.Fatalf("expected evil tar.gz to fail verification, got res=%+v err=%v", resTar, err)
	}
	errJoined := strings.Join(resTar.Errors, ";")
	if !strings.Contains(errJoined, "duplicate tar entry") || !strings.Contains(errJoined, "non-regular tar entry") {
		t.Fatalf("expected both duplicate and non-regular tar errors, got %v", resTar.Errors)
	}
}

func TestOverlayFSDiffScriptDisablesGlobbingAndSanitizesPipes(t *testing.T) {
	cid := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	script := buildOverlayFSDiffScript([]string{"app=" + cid})
	if !strings.Contains(script, "set -f") || !strings.Contains(script, "tr '\\r\\n|' '   '") {
		t.Fatalf("expected OverlayFS script to disable globbing and sanitize pipe/newlines, got:\n%s", script)
	}
}

func TestAuditImportScopes403StormAndRejectsSymlinkAndCapsEvents(t *testing.T) {
	tmp := t.TempDir()
	auditPath := filepath.Join(tmp, "audit.jsonl")
	var b strings.Builder
	// 6x HTTP 403 in unrelated namespace "other-ns" -> MUST NOT leak into scoped "prod" / "api-0" import!
	for i := 0; i < 6; i++ {
		fmt.Fprintf(&b, `{"kind":"Event","apiVersion":"audit.k8s.io/v1","auditID":"other-%d","stage":"ResponseComplete","verb":"list","requestReceivedTimestamp":"2026-12-01T12:00:0%dZ","user":{"username":"noisy-scanner"},"sourceIPs":["10.0.0.9"],"objectRef":{"resource":"secrets","namespace":"other-ns","name":"sec"},"responseStatus":{"code":403}}`+"\n", i, i)
	}
	// 1 matching event for prod/api-0
	b.WriteString(`{"kind":"Event","apiVersion":"audit.k8s.io/v1","auditID":"match-1","stage":"ResponseComplete","verb":"create","requestReceivedTimestamp":"2026-12-01T12:01:00Z","user":{"username":"ops"},"sourceIPs":["10.0.0.2"],"objectRef":{"resource":"pods","subresource":"exec","namespace":"prod","name":"api-0"},"responseStatus":{"code":101}}` + "\n")
	if err := os.WriteFile(auditPath, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	events, _, stats, err := ImportAuditLogs(auditPath, AuditImportOptions{
		Namespace:    "prod",
		ResourceName: "api-0",
	})
	if err != nil {
		t.Fatalf("ImportAuditLogs failed: %v", err)
	}
	if stats.Forbidden403 != 0 || len(events) != 1 || events[0].AuditID != "match-1" {
		t.Fatalf("expected unrelated namespace 403 storm NOT to leak into scoped import, got stats=%+v events=%+v", stats, events)
	}

	// Symlink rejection
	symPath := filepath.Join(tmp, "link.jsonl")
	if err := os.Symlink(auditPath, symPath); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := ImportAuditLogs(symPath, AuditImportOptions{}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink audit log path to be rejected, got %v", err)
	}
}

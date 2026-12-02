package ir

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"k666s/internal/k8s"
)

// AuditImportOptions controls streaming offline Kubernetes Audit Log ingestion.
type AuditImportOptions struct {
	Cluster      string
	Namespace    string
	ResourceName string
	Actor        string
	SourceIP     string
	Since        time.Time // exclude events older than Since when non-zero
	HighRiskOnly bool      // only retain medium/high/critical security-relevant audit actions
	CaptureRaw   bool      // retain matched raw JSON lines (capped) for forensic bundle export
	MaxEvents    int       // event cap (<= 0 defaults to 100,000 to prevent OOM on huge audit logs)
}

const (
	defaultMaxAuditEvents     = 100000
	maxAuditDecompressedBytes = 256 * 1024 * 1024 // 256 MiB decompressed cap per audit file (anti gzip-bomb)
	maxForbiddenTrackerKeys   = 10000
	maxForbiddenTargetsPerKey = 32
)

// AuditImportStats reports streaming ingestion metrics.
type AuditImportStats struct {
	FilesScanned int
	LinesRead    int
	ParsedEvents int
	Matched      int
	ParseErrors  int
	Forbidden403 int
}

type k8sAuditEvent struct {
	Kind                     string `json:"kind"`
	APIVersion               string `json:"apiVersion"`
	AuditID                  string `json:"auditID"`
	Stage                    string `json:"stage"`
	RequestURI               string `json:"requestURI"`
	Verb                     string `json:"verb"`
	RequestReceivedTimestamp string `json:"requestReceivedTimestamp"`
	StageTimestamp           string `json:"stageTimestamp"`
	UserAgent                string `json:"userAgent"`
	SourceIPs                []string `json:"sourceIPs"`
	User                     struct {
		Username string   `json:"username"`
		Groups   []string `json:"groups"`
	} `json:"user"`
	ImpersonatedUser *struct {
		Username string `json:"username"`
	} `json:"impersonatedUser,omitempty"`
	ObjectRef *struct {
		Resource    string `json:"resource"`
		Subresource string `json:"subresource"`
		Namespace   string `json:"namespace"`
		Name        string `json:"name"`
		APIGroup    string `json:"apiGroup"`
	} `json:"objectRef,omitempty"`
	ResponseStatus *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Reason  string `json:"reason"`
	} `json:"responseStatus,omitempty"`
}

// ImportAuditLogs streams one or more local Kubernetes audit log files (or directories recursively),
// supporting plain JSONL and .gz archives with O(1) streaming line memory.
// Compatible with raw audit.k8s.io/v1 events as well as EKS/CloudWatch, GKE/Cloud Logging, and ACK wrappers.
func ImportAuditLogs(path string, opts AuditImportOptions) ([]TimelineEvent, [][]byte, AuditImportStats, error) {
	path = expandHomePath(strings.TrimSpace(path))
	if path == "" {
		return nil, nil, AuditImportStats{}, fmt.Errorf("empty audit log path")
	}

	var files []string
	info, err := os.Lstat(path)
	if err != nil {
		return nil, nil, AuditImportStats{}, fmt.Errorf("stat audit log %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, nil, AuditImportStats{}, fmt.Errorf("refusing to import symlink audit log path %q", path)
	}
	if !info.IsDir() {
		if !info.Mode().IsRegular() {
			return nil, nil, AuditImportStats{}, fmt.Errorf("audit log path %q is not a regular file", path)
		}
		files = []string{path}
	} else {
		if err := filepath.WalkDir(path, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil || d.IsDir() {
				return werr
			}
			// Skip symlinks, FIFOs, sockets, and device files safely.
			if !d.Type().IsRegular() {
				return nil
			}
			lower := strings.ToLower(p)
			if strings.HasSuffix(lower, ".json") || strings.HasSuffix(lower, ".jsonl") ||
				strings.HasSuffix(lower, ".log") || strings.HasSuffix(lower, ".gz") {
				files = append(files, p)
			}
			return nil
		}); err != nil {
			return nil, nil, AuditImportStats{}, err
		}
		sort.Strings(files)
	}

	maxEvents := opts.MaxEvents
	if maxEvents <= 0 {
		maxEvents = defaultMaxAuditEvents
	}

	var (
		events     []TimelineEvent
		rawMatched [][]byte
		stats      AuditImportStats
	)

	type stormTrack struct {
		count     int
		firstTime time.Time
		lastTime  time.Time
		actor     string
		sourceIP  string
		targets   map[string]bool
	}
	forbiddenTracker := make(map[string]*stormTrack)

	for _, fpath := range files {
		stats.FilesScanned++
		if err := streamAuditFile(fpath, func(line []byte) error {
			stats.LinesRead++
			ev, ok := parseAuditLine(line)
			if !ok {
				stats.ParseErrors++
				return nil
			}
			stats.ParsedEvents++

			// Prefer ResponseComplete (or events without stage) to avoid 3x duplicates per request
			if ev.Stage != "" && ev.Stage != "ResponseComplete" && ev.Stage != "Panic" {
				return nil
			}

			ts := parseAuditTimestamp(ev.RequestReceivedTimestamp, ev.StageTimestamp)
			if !opts.Since.IsZero() && !ts.IsZero() && ts.Before(opts.Since) {
				return nil
			}

			actor := ev.User.Username
			if ev.ImpersonatedUser != nil && ev.ImpersonatedUser.Username != "" {
				actor = actor + " (impersonating " + ev.ImpersonatedUser.Username + ")"
			}
			srcIP := ""
			if len(ev.SourceIPs) > 0 {
				srcIP = ev.SourceIPs[0]
			}

			var ns, resName, resType, subRes string
			if ev.ObjectRef != nil {
				ns = ev.ObjectRef.Namespace
				resName = ev.ObjectRef.Name
				resType = ev.ObjectRef.Resource
				subRes = ev.ObjectRef.Subresource
			}
			statusCode := 0
			if ev.ResponseStatus != nil {
				statusCode = ev.ResponseStatus.Code
			}

			// Apply caller scope filters BEFORE tracking 403 storms so unrelated cluster-wide 403s
			// never leak into single-namespace or single-pod forensic bundles.
			if opts.Namespace != "" && opts.Namespace != "all" && ns != "" && ns != opts.Namespace {
				return nil
			}
			if opts.ResourceName != "" && resName != opts.ResourceName {
				return nil
			}
			if opts.Actor != "" && !strings.Contains(strings.ToLower(actor), strings.ToLower(opts.Actor)) {
				return nil
			}
			if opts.SourceIP != "" && !strings.Contains(srcIP, opts.SourceIP) {
				return nil
			}

			// Track scoped 403 Forbidden RBAC enumeration bursts (bounded map size) even before HighRiskOnly filtering
			if statusCode == 403 {
				stats.Forbidden403++
				key := actor + "|" + srcIP
				st, ok := forbiddenTracker[key]
				if !ok {
					if len(forbiddenTracker) < maxForbiddenTrackerKeys {
						st = &stormTrack{actor: actor, sourceIP: srcIP, firstTime: ts, lastTime: ts, targets: map[string]bool{}}
						forbiddenTracker[key] = st
					}
				}
				if st != nil {
					st.count++
					if ts.After(st.lastTime) {
						st.lastTime = ts
					}
					if ts.Before(st.firstTime) {
						st.firstTime = ts
					}
					if resType != "" && len(st.targets) < maxForbiddenTargetsPerKey {
						st.targets[resType] = true
					}
				}
			}

			sev, mitre, actionLabel, tags := classifyAuditEvent(&ev, actor, resType, subRes, statusCode)
			if opts.HighRiskOnly && sev >= SeverityLow {
				return nil
			}

			stats.Matched++
			if len(events) >= maxEvents {
				return nil
			}

			cluster := opts.Cluster
			if cluster == "" {
				cluster = "audit-log"
			}
			fullRes := resType
			if subRes != "" {
				fullRes = resType + "/" + subRes
			}
			if resName == "" {
				resName = fullRes
			}
			detail := fmt.Sprintf("%s %s (code=%d actor=%s src=%s ua=%s)",
				ev.Verb, fullRes, statusCode, actor, srcIP, truncateEvidence(ev.UserAgent, 48))

			events = append(events, TimelineEvent{
				Time:        ts,
				Cluster:     cluster,
				Source:      "AuditLog",
				Kind:        auditResourceToKind(resType),
				Namespace:   ns,
				Name:        resName,
				Action:      actionLabel,
				Severity:    sev,
				SeverityStr: sev.String(),
				Detail:      detail,
				Actor:       actor,
				SourceIP:    srcIP,
				UserAgent:   ev.UserAgent,
				Verb:        ev.Verb,
				StatusCode:  statusCode,
				AuditID:     ev.AuditID,
				MITRE:       mitre,
				Tags:        tags,
			})

			if opts.CaptureRaw && len(rawMatched) < 2000 {
				cp := make([]byte, len(line))
				copy(cp, line)
				rawMatched = append(rawMatched, cp)
			}
			return nil
		}); err != nil {
			return nil, nil, stats, err
		}
	}

	// Synthesize RBAC 403 enumeration storm alerts (>= 5 forbidden requests from same actor/sourceIP)
	for _, st := range forbiddenTracker {
		if st.count < 5 {
			continue
		}
		if opts.Actor != "" && !strings.Contains(strings.ToLower(st.actor), strings.ToLower(opts.Actor)) {
			continue
		}
		var resList []string
		for r := range st.targets {
			resList = append(resList, r)
		}
		sort.Strings(resList)
		cluster := opts.Cluster
		if cluster == "" {
			cluster = "audit-log"
		}
		events = append(events, TimelineEvent{
			Time:        st.lastTime,
			Cluster:     cluster,
			Source:      "AuditLog",
			Kind:        k8s.KindClusterRoles,
			Name:        st.actor,
			Action:      "RBAC-403-Storm",
			Severity:    SeverityHigh,
			SeverityStr: SeverityHigh.String(),
			Detail:      fmt.Sprintf("%d HTTP 403 Forbidden requests from %s (%s) probing [%s]", st.count, st.actor, st.sourceIP, strings.Join(resList, ",")),
			Actor:       st.actor,
			SourceIP:    st.sourceIP,
			StatusCode:  403,
			MITRE:       "T1087 RBAC Permission Enumeration",
			Tags:        []string{"audit", "rbac-enum", "403-storm"},
		})
	}

	sort.SliceStable(events, func(i, j int) bool {
		return events[i].Time.After(events[j].Time)
	})
	return events, rawMatched, stats, nil
}

func streamAuditFile(path string, handle func(line []byte) error) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open audit log %q: %w", path, err)
	}
	defer f.Close()

	if finfo, serr := f.Stat(); serr != nil {
		return fmt.Errorf("stat open audit log %q: %w", path, serr)
	} else if !finfo.Mode().IsRegular() {
		return fmt.Errorf("audit log %q is not a regular file", path)
	}

	var reader io.Reader = f
	var limited *io.LimitedReader
	// Detect gzip either by .gz suffix or magic header 0x1f 0x8b
	br := bufio.NewReaderSize(f, 64*1024)
	if hdr, err := br.Peek(2); err == nil && len(hdr) == 2 && hdr[0] == 0x1f && hdr[1] == 0x8b {
		gz, gerr := gzip.NewReader(br)
		if gerr != nil {
			return fmt.Errorf("open gzip audit log %q: %w", path, gerr)
		}
		defer gz.Close()
		limited = &io.LimitedReader{R: gz, N: maxAuditDecompressedBytes + 1}
		reader = limited
	} else {
		limited = &io.LimitedReader{R: br, N: maxAuditDecompressedBytes + 1}
		reader = limited
	}

	lineReader := bufio.NewReaderSize(reader, 64*1024)
	const maxLineBytes = 2 * 1024 * 1024 // 2MB bounded per line to keep O(1) memory
	for {
		line, isPrefix, err := lineReader.ReadLine()
		if err != nil && err != io.EOF {
			return fmt.Errorf("read audit log %q: %w", path, err)
		}
		if limited != nil && limited.N == 0 {
			return fmt.Errorf("audit log %q exceeds maximum size limit (%d MiB)", path, maxAuditDecompressedBytes/(1024*1024))
		}
		if len(line) > 0 || isPrefix {
			var buf []byte
			if !isPrefix {
				buf = line
			} else {
				var tmp bytes.Buffer
				tmp.Write(line)
				for isPrefix {
					part, more, perr := lineReader.ReadLine()
					if tmp.Len() < maxLineBytes {
						rem := maxLineBytes - tmp.Len()
						if len(part) > rem {
							tmp.Write(part[:rem])
						} else {
							tmp.Write(part)
						}
					}
					isPrefix = more
					if perr != nil {
						break
					}
				}
				buf = tmp.Bytes()
			}
			trimmed := bytes.TrimSpace(buf)
			if len(trimmed) > 0 {
				if herr := handle(trimmed); herr != nil {
					return herr
				}
			}
		}
		if err == io.EOF {
			break
		}
	}
	return nil
}

func parseAuditLine(line []byte) (k8sAuditEvent, bool) {
	var ev k8sAuditEvent
	if len(line) == 0 || line[0] != '{' {
		return ev, false
	}
	if err := json.Unmarshal(line, &ev); err == nil && (ev.Verb != "" || ev.AuditID != "") {
		return ev, true
	}

	// Unwrap common cloud log envelopes (EKS/CloudWatch "message", ACK/SLS "log"/"content", GKE "jsonPayload")
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(line, &envelope); err != nil {
		return ev, false
	}
	for _, key := range []string{"jsonPayload", "audit", "event"} {
		if raw, ok := envelope[key]; ok && len(raw) > 2 && raw[0] == '{' {
			if err := json.Unmarshal(raw, &ev); err == nil && (ev.Verb != "" || ev.AuditID != "") {
				return ev, true
			}
		}
	}
	for _, key := range []string{"message", "log", "content"} {
		if raw, ok := envelope[key]; ok {
			var innerStr string
			if err := json.Unmarshal(raw, &innerStr); err == nil {
				innerStr = strings.TrimSpace(innerStr)
				if strings.HasPrefix(innerStr, "{") {
					if err := json.Unmarshal([]byte(innerStr), &ev); err == nil && (ev.Verb != "" || ev.AuditID != "") {
						return ev, true
					}
				}
			}
		}
	}
	return ev, false
}

func parseAuditTimestamp(reqTS, stageTS string) time.Time {
	for _, raw := range []string{reqTS, stageTS} {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
			return t.UTC()
		}
		if t, err := time.Parse(time.RFC3339, raw); err == nil {
			return t.UTC()
		}
	}
	return time.Now().UTC()
}

func classifyAuditEvent(ev *k8sAuditEvent, actor, resType, subRes string, code int) (Severity, string, string, []string) {
	verb := strings.ToLower(ev.Verb)
	res := strings.ToLower(resType)
	sub := strings.ToLower(subRes)
	lowerActor := strings.ToLower(actor)
	tags := []string{"audit"}

	if strings.HasPrefix(lowerActor, "system:anonymous") || strings.HasPrefix(lowerActor, "system:unauthenticated") {
		tags = append(tags, "anonymous")
		return SeverityCritical, "T1078 Anonymous API Request", "Audit:" + ev.Verb + " (anon)", tags
	}
	if ev.ImpersonatedUser != nil && ev.ImpersonatedUser.Username != "" {
		tags = append(tags, "impersonation")
		return SeverityHigh, "T1484 User Impersonation", "Audit:impersonate", tags
	}
	if res == "pods" && (sub == "exec" || sub == "attach") {
		tags = append(tags, "pod-exec")
		return SeverityHigh, "T1609 Container Admin Command", "Audit:pods/" + sub, tags
	}
	if res == "pods" && sub == "ephemeralcontainers" && (verb == "update" || verb == "patch" || verb == "create") {
		tags = append(tags, "ephemeral-debug")
		return SeverityHigh, "T1609 Ephemeral Container Attach", "Audit:ephemeral", tags
	}
	if (res == "clusterrolebindings" || res == "rolebindings" || res == "clusterroles" || res == "roles") &&
		(verb == "create" || verb == "update" || verb == "patch" || verb == "delete") {
		tags = append(tags, "rbac-change")
		return SeverityCritical, "T1098 Account Manipulation", "Audit:" + verb + "-rbac", tags
	}
	if (res == "mutatingwebhookconfigurations" || res == "validatingwebhookconfigurations") &&
		(verb == "create" || verb == "update" || verb == "patch") {
		tags = append(tags, "webhook-change")
		return SeverityCritical, "T1556 Admission Webhook Backdoor", "Audit:" + verb + "-webhook", tags
	}
	if res == "secrets" && (verb == "get" || verb == "list" || verb == "watch") {
		tags = append(tags, "secret-access")
		sev := SeverityMedium
		if verb == "list" {
			sev = SeverityHigh
		}
		return sev, "T1552.007 Container API Secrets", "Audit:" + verb + "-secrets", tags
	}
	if res == "serviceaccounts" && sub == "token" && verb == "create" {
		tags = append(tags, "token-mint")
		return SeverityHigh, "T1528 Steal Application Access Token", "Audit:sa-token", tags
	}
	if res == "pods" && verb == "create" {
		tags = append(tags, "pod-create")
		return SeverityMedium, "T1610 Deploy Container", "Audit:create-pod", tags
	}
	if code == 403 {
		tags = append(tags, "forbidden")
		return SeverityLow, "T1087 Permission Denied", "Audit:403-" + verb, tags
	}
	return SeverityInfo, "", "Audit:" + verb, tags
}

func auditResourceToKind(res string) k8s.ResourceKind {
	switch strings.ToLower(res) {
	case "pods":
		return k8s.KindPods
	case "deployments":
		return k8s.KindDeployments
	case "daemonsets":
		return k8s.KindDaemonSets
	case "statefulsets":
		return k8s.KindStatefulSets
	case "cronjobs":
		return k8s.KindCronJobs
	case "jobs":
		return k8s.KindJobs
	case "services":
		return k8s.KindServices
	case "secrets":
		return k8s.KindSecrets
	case "configmaps":
		return k8s.KindConfigMaps
	case "nodes":
		return k8s.KindNodes
	case "namespaces":
		return k8s.KindNamespaces
	case "serviceaccounts":
		return k8s.KindServiceAccounts
	case "roles":
		return k8s.KindRoles
	case "clusterroles":
		return k8s.KindClusterRoles
	case "rolebindings":
		return k8s.KindRoleBindings
	case "clusterrolebindings":
		return k8s.KindClusterRoleBindings
	case "mutatingwebhookconfigurations":
		return k8s.KindMutatingWebhooks
	case "validatingwebhookconfigurations":
		return k8s.KindValidatingWebhooks
	default:
		return k8s.KindEvents
	}
}

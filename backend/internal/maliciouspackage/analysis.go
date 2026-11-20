package maliciouspackage

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// EvidenceSource labels the trusted *caller-supplied* source of metadata.
// The caller must authenticate the source; this type cannot attest to it itself.
type EvidenceSource string

const (
	TrustedRegistry EvidenceSource = "trusted_registry"
	TrustedScanner  EvidenceSource = "trusted_scanner"

	RuleUnverifiedProvenance = "UNVERIFIED_PROVENANCE"
	RuleRecentLowAdoption    = "RECENT_LOW_ADOPTION"
	RuleRemoteInstallExec    = "REMOTE_INSTALL_SCRIPT_EXECUTION"

	NoIndicatorsObserved = "no_indicators_observed"
	MetadataUnavailable  = "metadata_unavailable"
)

// PackageEvidence is metadata obtained by the trusted integration layer, NOT
// metadata which the package under inspection claims about itself.
// Optional pointer fields distinguish an observed zero/false from unknown.
type PackageEvidence struct {
	Package             Package
	Source              EvidenceSource
	CapturedAt          time.Time
	FirstPublishedAt    *time.Time
	DownloadsLast30Days *int64
	ProvenanceVerified  *bool
	InstallScripts      map[string]string // inspected as text, never executed or emitted
}

// AnalysisSignal is a *review indicator*, never a malware verdict or risk score.
// No raw install script, tokens or package-controlled content are copied here.
type AnalysisSignal struct {
	ID          string
	RuleID      string
	Category    string
	Description string
	Confidence  string
	Source      EvidenceSource
}

type PackageAnalysis struct {
	Package      Package
	Findings     []Finding        // Task 1 candidate findings
	Signals      []AnalysisSignal // Task 2 metadata / behavior indicators
	ReviewStatus string           // needs_review, metadata_unavailable, no_indicators_observed
}

var remoteInstallExecution = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^\r\n|]{0,512}https?://[^\s|]{1,512}\s*\|\s*(?:/bin/)?(?:sh|bash)\b`)

func packageKey(p Package) string {
	ec := ecosystemName(p.Ecosystem)
	return strings.Join([]string{ec, canonicalName(ec, p.Name), p.Version, p.RegistryURL}, "\x00")
}

func newAnalysisSignal(p Package, rule, category, description, confidence string, source EvidenceSource) AnalysisSignal {
	digest := sha256.Sum256([]byte(strings.Join([]string{rule, packageKey(p)}, "\x00")))
	return AnalysisSignal{
		ID: hex.EncodeToString(digest[:]), RuleID: rule, Category: category,
		Description: description, Confidence: confidence, Source: source,
	}
}

func validateEvidence(e PackageEvidence, now time.Time) error {
	if e.Source != TrustedRegistry && e.Source != TrustedScanner {
		return fmt.Errorf("untrusted/unknown evidence source")
	}
	if e.CapturedAt.IsZero() || e.CapturedAt.After(now.Add(5*time.Minute)) {
		return fmt.Errorf("invalid evidence capture timestamp")
	}
	if e.FirstPublishedAt != nil {
		if e.FirstPublishedAt.IsZero() || e.FirstPublishedAt.After(now.Add(5*time.Minute)) || e.FirstPublishedAt.After(e.CapturedAt.Add(5*time.Minute)) {
			return fmt.Errorf("invalid first publication timestamp")
		}
	}
	if e.DownloadsLast30Days != nil && *e.DownloadsLast30Days < 0 {
		return fmt.Errorf("invalid download count")
	}
	if len(e.InstallScripts) > 32 {
		return fmt.Errorf("too many install scripts")
	}
	for hook, body := range e.InstallScripts {
		if len(hook) > 64 || len(body) > 4096 {
			return fmt.Errorf("invalid install script metadata length")
		}
		switch strings.ToLower(strings.TrimSpace(hook)) {
		case "preinstall", "install", "postinstall", "prepare":
		default:
			return fmt.Errorf("unknown install lifecycle hook")
		}
	}
	return nil
}

// Analyze cross-references the Task 1 detection candidates with independently
// obtained metadata. It is fully offline and does NOT read/install/run packages.
// Missing metadata is NOT treated as malicious, verified, or safe.
// No numeric risk score is assigned until M6 Task 3.
func Analyze(packages []Package, evidence []PackageEvidence, policy Policy, now time.Time) ([]PackageAnalysis, error) {
	if now.IsZero() {
		return nil, fmt.Errorf("analysis time is required")
	}
	if len(packages) > 10000 || len(evidence) > 10000 {
		return nil, fmt.Errorf("too many records")
	}

	base, err := Detect(packages, policy)
	if err != nil {
		return nil, err
	}
	uniquePackages := make(map[string]Package, len(packages))
	for _, p := range packages {
		k := packageKey(p)
		if _, ok := uniquePackages[k]; !ok {
			uniquePackages[k] = p
		}
	}

	byPackage := make(map[string]PackageEvidence, len(evidence))
	for _, e := range evidence {
		k := packageKey(e.Package)
		if _, ok := uniquePackages[k]; !ok {
			return nil, fmt.Errorf("orphan evidence for a package outside the inventory")
		}
		if _, exists := byPackage[k]; exists {
			return nil, fmt.Errorf("duplicate evidence for package identity")
		}
		if err := validateEvidence(e, now); err != nil {
			return nil, err
		}
		byPackage[k] = e
	}

	baseByKey := make(map[string][]Finding)
	for _, f := range base {
		k := packageKey(Package{Ecosystem: f.Ecosystem, Name: f.PackageName, Version: f.Version, RegistryURL: f.RegistryURL})
		baseByKey[k] = append(baseByKey[k], f)
	}

	keys := make([]string, 0, len(uniquePackages))
	for k := range uniquePackages {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]PackageAnalysis, 0, len(keys))
	for _, k := range keys {
		p := uniquePackages[k]
		item := PackageAnalysis{Package: p, Findings: append([]Finding{}, baseByKey[k]...)}
		ev, present := byPackage[k]
		if present {
			if ev.ProvenanceVerified != nil && !*ev.ProvenanceVerified {
				item.Signals = append(item.Signals, newAnalysisSignal(p, RuleUnverifiedProvenance, "provenance",
					"Trusted metadata explicitly reports no verified provenance; investigate the publisher", "low", ev.Source))
			}
			if ev.FirstPublishedAt != nil && ev.DownloadsLast30Days != nil {
				age := now.Sub(*ev.FirstPublishedAt)
				if age >= 0 && age <= 7*24*time.Hour && *ev.DownloadsLast30Days < 100 {
					item.Signals = append(item.Signals, newAnalysisSignal(p, RuleRecentLowAdoption, "adoption",
						"Recently published package with low observed 30-day adoption; review provenance", "low", ev.Source))
				}
			}
			hooks := make([]string, 0, len(ev.InstallScripts))
			for hook := range ev.InstallScripts {
				hooks = append(hooks, hook)
			}
			sort.Strings(hooks)
			for _, hook := range hooks {
				if remoteInstallExecution.MatchString(ev.InstallScripts[hook]) {
					item.Signals = append(item.Signals, newAnalysisSignal(p, RuleRemoteInstallExec, "install_behavior",
						"Install lifecycle script contains a remote-download-to-shell pattern; review without executing", "medium", ev.Source))
					break // one signal even if multiple suspicious hooks exist
				}
			}
		}
		sort.Slice(item.Findings, func(i, j int) bool { return item.Findings[i].ID < item.Findings[j].ID })
		sort.Slice(item.Signals, func(i, j int) bool { return item.Signals[i].RuleID < item.Signals[j].RuleID })
		switch {
		case len(item.Findings)+len(item.Signals) > 0:
			item.ReviewStatus = NeedsReview
		case !present:
			item.ReviewStatus = MetadataUnavailable
		default:
			item.ReviewStatus = NoIndicatorsObserved
		}
		out = append(out, item)
	}
	return out, nil
}

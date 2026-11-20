package maliciouspackage

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
)

// ScoringVersion locks down the meaning of a numerical M6 score. The values
// are explainable triage heuristics, NOT CVSS and NOT a malware probability.
const ScoringVersion = "m6-heuristic-v1"

const (
	ScoreStatusUnassessed       = "unassessed"
	ScoreStatusPartialEvidence  = "partial_evidence"
	ScoreStatusReviewIndicators = "review_indicators_observed"
	ScoreStatusNoIndicators     = "no_indicators_observed"
	EvidenceAvailable           = "caller_supplied_metadata"
	EvidenceMissing             = "metadata_unavailable"
)

// RiskFactor is a documented, fixed-weight review signal. No untrusted
// package text, install script, or registry response is echoed in a factor.
type RiskFactor struct {
	RuleID      string `json:"rule_id"`
	Points      int    `json:"points"`
	Explanation string `json:"explanation"`
}

// RiskAssessment has a nullable score: nil means the package could NOT be
// assessed (zero score would incorrectly look reassuring). The Task 4 engine
// will classify and prioritize these numeric scores; this type does not make
// a malware verdict or assign priority/severity bands.
type RiskAssessment struct {
	ID             string       `json:"id"`
	ScoringVersion string       `json:"scoring_version"`
	Package        Package      `json:"package"`
	Score          *int         `json:"score"`
	ScoreStatus    string       `json:"score_status"`
	EvidenceStatus string       `json:"evidence_status"`
	Factors        []RiskFactor `json:"factors"`
}

// Fixed weights for conservative, reproducible review prioritization.
// Combined signal weights are capped at 100. A finding's count does not
// increase its weight twice, even if multiple rule matches share a rule ID.
func factorForRule(rule string) (RiskFactor, error) {
	switch rule {
	case RuleDependencyConfusion:
		return RiskFactor{rule, 45, "An internal-only dependency was observed outside its approved source registry"}, nil
	case RuleTyposquatting:
		return RiskFactor{rule, 25, "Dependency name closely resembles a configured trusted name"}, nil
	case RuleRemoteInstallExec:
		return RiskFactor{rule, 35, "Install lifecycle metadata describes remote-download-to-shell behavior"}, nil
	case RuleUnverifiedProvenance:
		return RiskFactor{rule, 20, "Trusted metadata explicitly says publisher provenance is unverified"}, nil
	case RuleRecentLowAdoption:
		return RiskFactor{rule, 10, "Trusted metadata reports a recent publication with low adoption"}, nil
	default:
		return RiskFactor{}, fmt.Errorf("unsupported risk scoring indicator")
	}
}

// ScoreRisk calls the validated, offline Task 1/2 analyzers; it does not fetch,
// install, or execute packages, and does not treat absent metadata as safe.
// It expects evidence from an authenticated upstream integration: a source
// label in caller-supplied metadata is not itself cryptographic proof.
func ScoreRisk(packages []Package, evidence []PackageEvidence, policy Policy, now time.Time) ([]RiskAssessment, error) {
	analyzed, err := Analyze(packages, evidence, policy, now)
	if err != nil {
		return nil, err
	}

	provided := make(map[string]bool, len(evidence))
	for _, ev := range evidence {
		provided[packageKey(ev.Package)] = true
	}
	assessments := make([]RiskAssessment, 0, len(analyzed))
	for _, analysis := range analyzed {
		key := packageKey(analysis.Package)
		digest := sha256.Sum256([]byte(ScoringVersion + "\x00" + key))
		out := RiskAssessment{
			ID: hex.EncodeToString(digest[:]), ScoringVersion: ScoringVersion,
			Package: analysis.Package, Factors: make([]RiskFactor, 0, 5),
		}
		if provided[key] {
			out.EvidenceStatus = EvidenceAvailable
		} else {
			out.EvidenceStatus = EvidenceMissing
		}
		rules := make(map[string]bool)
		for _, finding := range analysis.Findings {
			rules[finding.RuleID] = true
		}
		for _, signal := range analysis.Signals {
			rules[signal.RuleID] = true
		}
		ruleIDs := make([]string, 0, len(rules))
		for rule := range rules {
			ruleIDs = append(ruleIDs, rule)
		}
		sort.Strings(ruleIDs)
		total := 0
		for _, rule := range ruleIDs {
			factor, err := factorForRule(rule)
			if err != nil {
				return nil, err
			}
			out.Factors = append(out.Factors, factor)
			total += factor.Points
		}
		if total > 100 {
			total = 100
		}
		switch {
		case len(out.Factors) == 0 && !provided[key]:
			// Unknown metadata + no detection signals: not enough evidence
			// to claim even a low heuristic score.
			out.Score = nil
			out.ScoreStatus = ScoreStatusUnassessed
		case len(out.Factors) == 0:
			out.Score = &total
			out.ScoreStatus = ScoreStatusNoIndicators
		case !provided[key]:
			out.Score = &total
			out.ScoreStatus = ScoreStatusPartialEvidence
		default:
			out.Score = &total
			out.ScoreStatus = ScoreStatusReviewIndicators
		}
		if strings.Contains(strings.ToLower(out.ScoreStatus), "malicious") {
			return nil, fmt.Errorf("unacceptable scoring status")
		}
		assessments = append(assessments, out)
	}
	// Analyze returns sorted results already, but keep the scorer independently
	// deterministic rather than relying on map iteration or caller ordering.
	sort.Slice(assessments, func(i, j int) bool {
		return packageKey(assessments[i].Package) < packageKey(assessments[j].Package)
	})
	return assessments, nil
}

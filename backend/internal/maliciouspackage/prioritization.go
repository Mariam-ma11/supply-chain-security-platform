package maliciouspackage

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"time"
)

// PriorityVersion describes the ranking rules. These are explainable review
// heuristics, not CVSS scores, confirmed malware findings or probabilities.
const PriorityVersion = "m6-priority-v1"

type RiskBand string

const (
	BandCritical RiskBand = "CRITICAL"               // 80–100
	BandHigh     RiskBand = "HIGH"                   // 60–79
	BandMedium   RiskBand = "MEDIUM"                 // 30–59
	BandLow      RiskBand = "LOW"                    // 1–29
	BandNone     RiskBand = "NO_INDICATORS_OBSERVED" // observed 0; not a safety verdict
	BandUnknown  RiskBand = "UNASSESSED"             // missing evidence; score is nil
)

type ReviewPriority string

const (
	PriorityP0 ReviewPriority = "P0" // urgent review of CRITICAL indicators
	PriorityP1 ReviewPriority = "P1" // high-priority investigation
	PriorityP2 ReviewPriority = "P2" // medium-priority or evidence-collection queue
	PriorityP3 ReviewPriority = "P3" // low-priority review
	PriorityP4 ReviewPriority = "P4" // no indicators observed in covered checks
)

// PrioritizedRisk makes both the numeric score and missing-evidence state
// visible. Provisional distinguishes a partial score from a fully assessed one.
// Rank is 1-based and deterministic within the complete batch.
type PrioritizedRisk struct {
	Assessment            RiskAssessment `json:"assessment"`
	ClassificationVersion string         `json:"classification_version"`
	Band                  RiskBand       `json:"risk_band"`
	Priority              ReviewPriority `json:"review_priority"`
	Provisional           bool           `json:"provisional"`
	RecommendedAction     string         `json:"recommended_action"`
	Rank                  int            `json:"rank"`
}

func priorityOrder(p ReviewPriority) (int, error) {
	switch p {
	case PriorityP0:
		return 0, nil
	case PriorityP1:
		return 1, nil
	case PriorityP2:
		return 2, nil
	case PriorityP3:
		return 3, nil
	case PriorityP4:
		return 4, nil
	default:
		return 0, fmt.Errorf("unknown review priority")
	}
}

// verifyAssessment rejects tampered/inconsistent scores rather than silently
// classify untrusted numbers. Evidence-source authentication remains the
// caller's responsibility at the Task 5 integration boundary.
func verifyAssessment(a RiskAssessment) error {
	if a.ScoringVersion != ScoringVersion || a.ID == "" {
		return fmt.Errorf("unsupported or incomplete risk assessment")
	}
	expectedID := sha256.Sum256([]byte(ScoringVersion + "\x00" + packageKey(a.Package)))
	if a.ID != hex.EncodeToString(expectedID[:]) {
		return fmt.Errorf("invalid risk assessment identity")
	}
	if a.EvidenceStatus != EvidenceAvailable && a.EvidenceStatus != EvidenceMissing {
		return fmt.Errorf("invalid metadata availability status")
	}
	seen := make(map[string]bool, len(a.Factors))
	sum := 0
	for _, factor := range a.Factors {
		expected, err := factorForRule(factor.RuleID)
		if err != nil || seen[factor.RuleID] || factor != expected {
			return fmt.Errorf("invalid, duplicated or modified risk factor")
		}
		seen[factor.RuleID] = true
		sum += factor.Points
	}
	if sum > 100 {
		sum = 100
	}
	switch a.ScoreStatus {
	case ScoreStatusUnassessed:
		if a.Score != nil || len(a.Factors) != 0 || a.EvidenceStatus != EvidenceMissing {
			return fmt.Errorf("inconsistent unassessed risk state")
		}
	case ScoreStatusNoIndicators:
		if a.Score == nil || *a.Score != 0 || len(a.Factors) != 0 || a.EvidenceStatus != EvidenceAvailable {
			return fmt.Errorf("inconsistent zero-indicator risk state")
		}
	case ScoreStatusPartialEvidence:
		if a.Score == nil || *a.Score != sum || sum == 0 || a.EvidenceStatus != EvidenceMissing {
			return fmt.Errorf("inconsistent partial-evidence risk state")
		}
	case ScoreStatusReviewIndicators:
		if a.Score == nil || *a.Score != sum || sum == 0 || a.EvidenceStatus != EvidenceAvailable {
			return fmt.Errorf("inconsistent observed-indicator risk state")
		}
	default:
		return fmt.Errorf("unsupported risk score status")
	}
	if a.Score != nil && (*a.Score < 0 || *a.Score > 100) {
		return fmt.Errorf("risk score outside 0–100")
	}
	return nil
}

func classifyAssessment(a RiskAssessment) (PrioritizedRisk, error) {
	if err := verifyAssessment(a); err != nil {
		return PrioritizedRisk{}, err
	}
	p := PrioritizedRisk{Assessment: a, ClassificationVersion: PriorityVersion,
		Provisional: a.ScoreStatus == ScoreStatusPartialEvidence}
	if a.Score == nil {
		// Never sort unknown data with an observed score of zero. Collect
		// evidence explicitly instead of issuing a reassuring LOW result.
		p.Band = BandUnknown
		p.Priority = PriorityP2
		p.RecommendedAction = "Collect missing metadata and reassess before declaring risk level"
		return p, nil
	}
	switch score := *a.Score; {
	case score >= 80:
		p.Band, p.Priority = BandCritical, PriorityP0
		p.RecommendedAction = "Urgently investigate high-weight supply-chain indicators"
	case score >= 60:
		p.Band, p.Priority = BandHigh, PriorityP1
		p.RecommendedAction = "Prioritize manual investigation of supply-chain indicators"
	case score >= 30:
		p.Band, p.Priority = BandMedium, PriorityP2
		p.RecommendedAction = "Review the recorded indicators and source evidence"
	case score >= 1:
		p.Band, p.Priority = BandLow, PriorityP3
		p.RecommendedAction = "Review lower-weight indicators when higher priorities are handled"
	default:
		p.Band, p.Priority = BandNone, PriorityP4
		p.RecommendedAction = "Continue monitoring; no covered indicators observed, not proof of safety"
	}
	if p.Provisional {
		// Incomplete metadata always gets at least an evidence-collection P2
		// priority, regardless of the numeric lower-bound score.
		if order, _ := priorityOrder(p.Priority); order > 2 {
			p.Priority = PriorityP2
		}
		p.RecommendedAction = "Collect missing metadata and investigate observed indicators; score is provisional"
	}
	return p, nil
}

// ClassifyAndPrioritize classifies prevalidated Task 3 assessments; no network
// access or execution of dependency code. It ranks higher-priority items first,
// then higher numeric scores, finally a stable package identity. Unknown
// evidence gets P2 triage rather than being falsely treated as safe.
func ClassifyAndPrioritize(assessments []RiskAssessment) ([]PrioritizedRisk, error) {
	if len(assessments) > 10000 {
		return nil, fmt.Errorf("too many assessments")
	}
	out := make([]PrioritizedRisk, 0, len(assessments))
	seen := make(map[string]bool, len(assessments))
	for _, a := range assessments {
		if seen[a.ID] {
			return nil, fmt.Errorf("duplicate risk assessment identity")
		}
		seen[a.ID] = true
		item, err := classifyAssessment(a)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool {
		x, _ := priorityOrder(out[i].Priority)
		y, _ := priorityOrder(out[j].Priority)
		if x != y {
			return x < y
		}
		// Score nil is ranked after other scores of the same priority, but
		// ahead of P3/P4: it still needs manual evidence collection.
		a, b := -1, -1
		if out[i].Assessment.Score != nil {
			a = *out[i].Assessment.Score
		}
		if out[j].Assessment.Score != nil {
			b = *out[j].Assessment.Score
		}
		if a != b {
			return a > b
		}
		return packageKey(out[i].Assessment.Package) < packageKey(out[j].Assessment.Package)
	})
	for i := range out {
		out[i].Rank = i + 1
	}
	return out, nil
}

// PrioritizePackages executes the full M6 Tasks 1–4 pipeline and retains the
// Task 3 validation and unknown-evidence safeguards.
func PrioritizePackages(packages []Package, evidence []PackageEvidence, policy Policy, now time.Time) ([]PrioritizedRisk, error) {
	assessments, err := ScoreRisk(packages, evidence, policy, now)
	if err != nil {
		return nil, err
	}
	return ClassifyAndPrioritize(assessments)
}

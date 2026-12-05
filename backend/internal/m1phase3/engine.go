package m1phase3

import (
	"context"
	"errors"
	"sync"
	"time"
)

type Target struct {
	Workspace string // Operator-staged checkout; never a path copied from an HTTP request.
	Image     string // Pinned/approved container image; never user-supplied without validation.
	CommitSHA string
}
type Adapter interface {
	Kind() ScannerType
	Run(context.Context, Target) (Result, error)
}
type Engine struct {
	Adapters    map[ScannerType]Adapter
	Concurrency int
	Timeout     time.Duration
}

// Scan runs supplied adapters with bounded parallelism. Missing/failed modules are
// marked as missing coverage, NOT interpreted as zero vulnerabilities.
func (e Engine) Scan(ctx context.Context, ownerID, projectID string, target Target, types []ScannerType) (Assessment, error) {
	if ownerID == "" || projectID == "" {
		return Assessment{}, errors.New("authenticated owner and project required")
	}
	if target.CommitSHA != "" && !ValidCommit(target.CommitSHA) {
		return Assessment{}, errors.New("invalid commit SHA")
	}
	if len(types) == 0 || len(types) > 5 {
		return Assessment{}, errors.New("scanner selection required")
	}
	id, err := NewUUID()
	if err != nil {
		return Assessment{}, err
	}
	now := time.Now().UTC()
	rec := Assessment{ScanID: id, OwnerID: ownerID, ProjectID: projectID, CommitSHA: target.CommitSHA, Status: Running, StartedAt: now, Score: nil, SeverityCounts: map[Severity]int{}, Findings: []Finding{}, Components: []Component{}, Tasks: make([]Task, len(types))}
	workers := e.Concurrency
	if workers < 1 || workers > 4 {
		workers = 4
	}
	timeout := e.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	sem := make(chan struct{}, workers)
	results := make([]Result, len(types))
	wg := sync.WaitGroup{}
	for i, kind := range types {
		rec.Tasks[i] = Task{Scanner: kind, Status: Queued}
		wg.Add(1)
		go func(index int, k ScannerType) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				rec.Tasks[index].Status = Failed
				rec.Tasks[index].ErrorCode = "CANCELLED"
				return
			}
			adapter := e.Adapters[k]
			if adapter == nil {
				rec.Tasks[index].Status = Failed
				rec.Tasks[index].ErrorCode = "SCANNER_NOT_CONFIGURED"
				return
			}
			child, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			res, err := adapter.Run(child, target)
			if err != nil {
				rec.Tasks[index].Status = Failed
				if errors.Is(child.Err(), context.DeadlineExceeded) {
					rec.Tasks[index].ErrorCode = "TIMEOUT"
				} else {
					rec.Tasks[index].ErrorCode = "SCANNER_FAILED"
				}
				return
			}
			// Only successful scanner results count. Each goroutine writes its own slot.
			results[index] = res
			rec.Tasks[index].Status = Completed
			rec.Tasks[index].FindingCount = len(res.Findings)
			rec.Tasks[index].ComponentCount = len(res.Components)
		}(i, kind)
	}
	wg.Wait()
	failed, finished := 0, 0
	for i, t := range rec.Tasks {
		if t.Status != Completed {
			failed++
			continue
		}
		finished++
		rec.Findings = append(rec.Findings, results[i].Findings...)
		rec.Components = append(rec.Components, results[i].Components...)
	}
	for i := range rec.Findings {
		f := &rec.Findings[i]
		f.Title = truncate(f.Title, 240)
		f.Remediation = truncate(f.Remediation, 450)
		f.Location = truncate(f.Location, 250)
		// Never propagate fields beyond the safe, explicit Finding model.
		rec.SeverityCounts[f.Severity]++
	}
	if failed == 0 {
		rec.Status = Completed
		rec.Coverage = "complete"
	} else if finished > 0 {
		rec.Status = Partial
		rec.Coverage = "partial"
		rec.Notice = "Some scanners did not finish; findings may be incomplete."
	} else {
		rec.Status = Failed
		rec.Coverage = "unavailable"
		rec.Notice = "No scanner completed. No safety conclusion can be drawn."
	}
	rec.FinishedAt = time.Now().UTC()
	return rec, nil
}

// Package orchestrator implements M1.4's durable task orchestration foundation.
// The default adapters are deliberately MOCK-ONLY; real scanners belong to M1.5.
package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"scanova/backend/internal/models"
	"scanova/backend/pkg/scannercontract"
	"sync"
	"time"
)

var (
	ErrNotFound         = errors.New("scan not found or access denied")
	ErrAlreadyScheduled = errors.New("scan already running or finished")
	ErrNotPending       = errors.New("task is not pending")
	ErrQueueFull        = errors.New("orchestrator queue is full; tasks remain pending")
	ErrNotStarted       = errors.New("orchestrator has not started")
)

var scannerTypes = []scannercontract.ScannerType{
	scannercontract.Dependency, scannercontract.SBOM,
	scannercontract.Secret, scannercontract.Container,
}

// TaskStore owns all atomic state transitions. Every DB update is persisted.
type ResultStore interface {
	FinishWithResult(context.Context, string, string, string, *scannercontract.Result) error
}

type TaskStore interface {
	Prepare(context.Context, string, string) ([]string, error)
	Claim(context.Context, string) (models.ScanTask, models.Scan, error)
	Finish(context.Context, string, string, string) error
	Recover(context.Context) ([]string, error)
}

type Config struct {
	Workers     int
	TaskTimeout time.Duration
	// Mode is "mock" (default) or "real". A real execution workspace must
	// be operator-configured; never derived from an HTTP request.
	Mode      string
	Workspace string
}

type Engine struct {
	store     TaskStore
	scanners  map[scannercontract.ScannerType]scannercontract.Scanner
	cfg       Config
	logger    *slog.Logger
	tasks     chan string
	mu        sync.Mutex
	started   bool
	mode      string
	workspace string
	ctx       context.Context
}

func New(store TaskStore, cfg Config, logger *slog.Logger, scanners map[scannercontract.ScannerType]scannercontract.Scanner) (*Engine, error) {
	if store == nil || logger == nil || cfg.Workers < 1 || cfg.Workers > 16 || cfg.TaskTimeout <= 0 {
		return nil, fmt.Errorf("invalid orchestrator configuration")
	}
	if cfg.Mode == "" {
		cfg.Mode = "mock"
	}
	if cfg.Mode != "mock" && cfg.Mode != "real" {
		return nil, fmt.Errorf("invalid orchestrator mode")
	}
	if cfg.Mode == "real" {
		if !filepath.IsAbs(cfg.Workspace) || cfg.Workspace == "/" {
			return nil, fmt.Errorf("real workspace must be an absolute directory")
		}
		if scanners == nil {
			return nil, fmt.Errorf("real scanners are required")
		}
		if _, ok := store.(ResultStore); !ok {
			return nil, fmt.Errorf("real execution requires durable result persistence")
		}
	}
	if scanners == nil {
		scanners = make(map[scannercontract.ScannerType]scannercontract.Scanner)
		for _, typ := range scannerTypes {
			scanners[typ] = NewMockScanner(typ)
		}
	}
	for _, typ := range scannerTypes {
		scanner := scanners[typ]
		if scanner == nil || scanner.Type() != typ {
			return nil, fmt.Errorf("missing or mismatched scanner %s", typ)
		}
	}
	return &Engine{store: store, scanners: scanners, cfg: cfg, logger: logger,
		tasks: make(chan string, cfg.Workers*64), mode: cfg.Mode, workspace: cfg.Workspace}, nil
}

// Start restores pending tasks after a previous restart. Previously running
// tasks are marked FAILED/INTERRUPTED by the store before resuming pending tasks.
func (e *Engine) Start(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.started {
		return fmt.Errorf("orchestrator already started")
	}
	pending, err := e.store.Recover(ctx)
	if err != nil {
		return err
	}
	if len(pending) > cap(e.tasks) {
		return fmt.Errorf("too many pending tasks (%d) for queue capacity (%d)", len(pending), cap(e.tasks))
	}
	e.ctx = ctx
	e.started = true
	for i := 0; i < e.cfg.Workers; i++ {
		go e.worker(ctx)
	}
	for _, id := range pending {
		e.tasks <- id
	}
	e.logger.Info("orchestrator_started", "mode", e.mode, "workers", e.cfg.Workers, "recovered_pending", len(pending))
	return nil
}

// Schedule is explicitly invoked by the local development endpoint.
// It does not fetch repositories or run untrusted source code.
func (e *Engine) Schedule(ctx context.Context, ownerID, scanID string) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.started || e.ctx.Err() != nil {
		return 0, ErrNotStarted
	}
	if cap(e.tasks)-len(e.tasks) < len(scannerTypes) {
		return 0, ErrQueueFull
	}
	ids, err := e.store.Prepare(ctx, ownerID, scanID)
	if err != nil {
		return 0, err
	}
	for _, id := range ids {
		e.tasks <- id
	}
	return len(ids), nil
}

func (e *Engine) worker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case id := <-e.tasks:
			if ctx.Err() != nil {
				return
			}
			e.execute(ctx, id)
		}
	}
}

func (e *Engine) execute(ctx context.Context, taskID string) {
	task, scan, err := e.store.Claim(ctx, taskID)
	if err != nil {
		if !errors.Is(err, ErrNotPending) && ctx.Err() == nil {
			e.logger.Error("task_claim_failed", "error", err)
		}
		return
	}
	typ := scannercontract.ScannerType(task.ScannerType)
	scanner := e.scanners[typ]
	resultStatus := "completed"
	errorCode := ""
	taskCtx, cancel := context.WithTimeout(ctx, e.cfg.TaskTimeout)
	defer cancel()
	workspace := filepath.Join(os.TempDir(), "depscope-mock-only")
	if e.mode == "real" {
		workspace = e.workspace
	}
	request := scannercontract.Request{
		ContractVersion: scannercontract.ContractVersion,
		ScanID:          scan.ID, ProjectID: scan.ProjectID,
		ScannerType: typ,
		// Mock adapters neither access the filesystem nor execute external tools.
		WorkspacePath: workspace,
	}
	result, runErr := scanner.Run(taskCtx, request)
	switch {
	case errors.Is(taskCtx.Err(), context.DeadlineExceeded):
		resultStatus, errorCode = "failed", "TIMEOUT"
	case runErr != nil:
		resultStatus, errorCode = "failed", "SCANNER_FAILED"
	case result.ScanID != scan.ID || result.ScannerType != typ || result.Validate() != nil:
		resultStatus, errorCode = "failed", "INVALID_SCANNER_RESULT"
	default:
		resultStatus = string(result.Status)
		if result.Status == scannercontract.Failed {
			errorCode = "SCANNER_FAILED"
		}
	}
	// M1_PERSISTENCE_FIX_V1: 10s was too short for serializing large DB results.
	persistTimeout := 10 * time.Second
	if e.mode == "real" {
		persistTimeout = 120 * time.Second
	}
	persistCtx, persistCancel := context.WithTimeout(context.Background(), persistTimeout)
	defer persistCancel()
	if e.mode == "real" {
		saver := e.store.(ResultStore)
		var payload *scannercontract.Result
		if resultStatus == "completed" || resultStatus == "partial" {
			payload = &result
		}
		if err := saver.FinishWithResult(persistCtx, taskID, resultStatus, errorCode, payload); err != nil {
			// Report only a controlled category, never SQL values or secret evidence.
			e.logger.Error("real_result_persistence_failed", "task_id", taskID,
				"scanner_type", string(typ), "reason", safePersistenceReason(err))
			// A timeout can invalidate persistCtx. Use a fresh bounded context so
			// the task does not remain RUNNING indefinitely after an error.
			failCtx, failCancel := context.WithTimeout(context.Background(), 20*time.Second)
			if failErr := e.store.Finish(failCtx, taskID, "failed", "PERSISTENCE_FAILED"); failErr != nil {
				e.logger.Error("failed_to_mark_task_failed", "task_id", taskID,
					"reason", safePersistenceReason(failErr))
			}
			failCancel()
		}
		return
	}
	if err := e.store.Finish(persistCtx, taskID, resultStatus, errorCode); err != nil {
		e.logger.Error("mock_task_finish_failed", "error", err, "task_id", taskID)
	}
}

package orchestrator

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"scanova/backend/internal/models"
	"scanova/backend/pkg/scannercontract"
	"sync"
	"testing"
	"time"
)

type fakeStore struct {
	mu          sync.Mutex
	tasks       map[string]models.ScanTask
	scan        models.Scan
	owner       string
	finishCount int
	recovered   []string
}

func newFakeStore() *fakeStore {
	return &fakeStore{tasks: map[string]models.ScanTask{}, owner: "owner-a", scan: models.Scan{ID: "scan-a", ProjectID: "project-a", Status: "pending", ExecutionMode: "none"}}
}
func (s *fakeStore) Prepare(_ context.Context, owner, scanID string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if owner != s.owner || scanID != s.scan.ID {
		return nil, ErrNotFound
	}
	if s.scan.Status != "pending" {
		return nil, ErrAlreadyScheduled
	}
	s.scan.ExecutionMode = "mock"
	ids := make([]string, 0, 4)
	for _, t := range scannerTypes {
		id := string(t)
		if _, exists := s.tasks[id]; !exists {
			s.tasks[id] = models.ScanTask{ID: id, ScanID: s.scan.ID, ScannerType: id, Status: "pending"}
		}
		ids = append(ids, id)
	}
	return ids, nil
}
func (s *fakeStore) Claim(_ context.Context, id string) (models.ScanTask, models.Scan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	task, ok := s.tasks[id]
	if !ok || task.Status != "pending" {
		return models.ScanTask{}, models.Scan{}, ErrNotPending
	}
	task.Attempt++
	task.Status = "running"
	s.tasks[id] = task
	s.scan.Status = "running"
	return task, s.scan, nil
}
func (s *fakeStore) Finish(_ context.Context, id, status, code string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	task, ok := s.tasks[id]
	if !ok || task.Status != "running" {
		return ErrNotPending
	}
	task.Status = status
	if code != "" {
		task.ErrorCode = &code
	}
	s.tasks[id] = task
	s.finishCount++
	if s.finishCount == len(s.tasks) {
		okAll, failAll := true, true
		for _, t := range s.tasks {
			if t.Status != "completed" {
				okAll = false
			}
			if t.Status != "failed" {
				failAll = false
			}
		}
		switch {
		case okAll:
			s.scan.Status = "completed"
		case failAll:
			s.scan.Status = "failed"
		default:
			s.scan.Status = "partial"
		}
	}
	return nil
}
func (s *fakeStore) Recover(context.Context) ([]string, error) { return s.recovered, nil }

func TestMockEngineEndToEnd(t *testing.T) {
	st := newFakeStore()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	engine, err := New(st, Config{Workers: 4, TaskTimeout: time.Second}, logger, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := engine.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Schedule(ctx, "other", "scan-a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-owner check: %v", err)
	}
	count, err := engine.Schedule(ctx, "owner-a", "scan-a")
	if err != nil || count != 4 {
		t.Fatalf("schedule: %d, %v", count, err)
	}
	deadline := time.After(3 * time.Second)
	for {
		st.mu.Lock()
		count := st.finishCount
		final := st.scan.Status
		attempts := make([]int, 0, 4)
		for _, task := range st.tasks {
			attempts = append(attempts, task.Attempt)
		}
		st.mu.Unlock()
		if count == 4 {
			if final != "completed" {
				t.Fatalf("scan status: %s", final)
			}
			for _, n := range attempts {
				if n != 1 {
					t.Fatalf("task run %d times", n)
				}
			}
			break
		}
		select {
		case <-deadline:
			t.Fatal("tasks never finished")
		case <-time.After(10 * time.Millisecond):
		}
	}
	if _, err := engine.Schedule(ctx, "owner-a", "scan-a"); !errors.Is(err, ErrAlreadyScheduled) {
		t.Fatalf("duplicate execution accepted: %v", err)
	}
}

type timeoutMock struct{ typ scannercontract.ScannerType }

func (m timeoutMock) Type() scannercontract.ScannerType { return m.typ }
func (m timeoutMock) Run(ctx context.Context, _ scannercontract.Request) (scannercontract.Result, error) {
	<-ctx.Done()
	return scannercontract.Result{}, ctx.Err()
}
func TestTimeoutMarksTaskFailedAndScanPartial(t *testing.T) {
	st := newFakeStore()
	mocks := map[scannercontract.ScannerType]scannercontract.Scanner{}
	for _, kind := range scannerTypes {
		mocks[kind] = NewMockScanner(kind)
	}
	mocks[scannercontract.Secret] = timeoutMock{scannercontract.Secret}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	engine, err := New(st, Config{Workers: 4, TaskTimeout: 220 * time.Millisecond}, logger, mocks)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err = engine.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = engine.Schedule(ctx, "owner-a", "scan-a"); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(3 * time.Second)
	for {
		st.mu.Lock()
		n := st.finishCount
		final := st.scan.Status
		failed := st.tasks["secret"]
		st.mu.Unlock()
		if n == 4 {
			if final != "partial" || failed.Status != "failed" || failed.ErrorCode == nil || *failed.ErrorCode != "TIMEOUT" {
				t.Fatalf("wrong failure aggregation: %s %#v", final, failed)
			}
			return
		}
		select {
		case <-deadline:
			t.Fatal("timed out waiting for fake store")
		case <-time.After(10 * time.Millisecond):
		}
	}
}
func TestInvalidSetup(t *testing.T) {
	if _, err := New(nil, Config{Workers: 0}, nil, nil); err == nil {
		t.Fatal("invalid setup accepted")
	}
}

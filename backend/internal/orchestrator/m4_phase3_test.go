package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scanova/backend/internal/models"
	"scanova/backend/internal/scanners"
	"scanova/backend/pkg/scannercontract"
)

const m4FixtureCanary = "M4_SYNTHETIC_TEST_CANARY_98174"

type m4ReportRunner struct{ fail bool }

func (r m4ReportRunner) Run(_ context.Context, bin string, args ...string) ([]byte, error) {
	if r.fail {
		return nil, errors.New(m4FixtureCanary)
	}
	if bin != "gitleaks" {
		return nil, errors.New("wrong scanner")
	}
	for i, a := range args {
		if a == "--report-path" && i+1 < len(args) {
			return nil, os.WriteFile(args[i+1], []byte(`[{"RuleID":"generic-api-key","File":"src/config.go","StartLine":9,"Secret":"`+m4FixtureCanary+`","Match":"`+m4FixtureCanary+`"}]`), 0600)
		}
	}
	return nil, errors.New("missing report path")
}

type m4CaptureStore struct {
	*fakeStore
	result *scannercontract.Result
}

func (s *m4CaptureStore) FinishWithResult(ctx context.Context, id, status, code string, r *scannercontract.Result) error {
	s.result = r
	return s.Finish(ctx, id, status, code)
}

func TestM4Phase3OrchestratorHandoff(t *testing.T) {
	for _, fail := range []bool{false, true} {
		workspace := t.TempDir()
		if err := os.Mkdir(filepath.Join(workspace, ".git"), 0700); err != nil {
			t.Fatal(err)
		}
		store := &m4CaptureStore{fakeStore: newFakeStore()}
		store.tasks["secret"] = models.ScanTask{ID: "secret", ScanID: store.scan.ID, ScannerType: "secret", Status: "pending"}
		adapter, err := scanners.New(scannercontract.Secret, scanners.Config{Runner: m4ReportRunner{fail}, ArtifactsDir: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		adapters := map[scannercontract.ScannerType]scannercontract.Scanner{}
		for _, typ := range scannerTypes {
			adapters[typ] = NewMockScanner(typ)
		}
		adapters[scannercontract.Secret] = adapter
		var logs bytes.Buffer
		engine, err := New(store, Config{Workers: 1, TaskTimeout: time.Second, Mode: "real", Workspace: workspace}, slog.New(slog.NewTextHandler(&logs, nil)), adapters)
		if err != nil {
			t.Fatal(err)
		}
		engine.execute(context.Background(), "secret")
		if fail {
			if store.result != nil || store.tasks["secret"].Status != "failed" {
				t.Fatal("failed scanner handed off payload")
			}
		} else {
			if store.result == nil || store.result.ScanID != store.scan.ID || len(store.result.Findings) != 1 || store.tasks["secret"].Status != "completed" {
				t.Fatal("handoff failed")
			}
			b, _ := json.Marshal(store.result)
			if strings.Contains(string(b), m4FixtureCanary) {
				t.Fatal("raw secret reached persistence")
			}
		}
		if strings.Contains(logs.String(), m4FixtureCanary) {
			t.Fatal("raw secret reached logs")
		}
	}
}

package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"scanova/backend/internal/githubintegration"
)

func required(name string) string {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		log.Fatalf("missing required configuration: %s", name)
	}
	return value
}
func main() {
	cfg := githubintegration.ScanTriggerConfig{
		Repository:       required("M7_GITHUB_REPOSITORY"),
		BranchRef:        required("M7_TRUSTED_BRANCH_REF"),
		ProjectID:        required("M7_DEPSCOPE_PROJECT_ID"),
		BackendBaseURL:   required("M7_BACKEND_BASE_URL"),
		ServiceToken:     required("M7_SERVICE_TOKEN"),
		DeliveryStateDir: required("M7_DELIVERY_STATE_DIR"),
	}
	var sink githubintegration.VerifiedWebhookSink
	var err error
	switch os.Getenv("M7_SCAN_MODE") {
	case "real":
		sink, err = githubintegration.NewRealScanSink(cfg, required("DEPSCOPE_SCAN_WORKSPACE"))
	case "", "create_only":
		sink, err = githubintegration.NewHTTPScanSink(cfg)
	default:
		log.Fatal("invalid M7_SCAN_MODE")
	}
	if err != nil {
		log.Fatal("unsafe M7 scan trigger configuration")
	}
	receiver, err := githubintegration.NewWebhookHandler(required("M7_WEBHOOK_SECRET"), cfg.Repository, sink)
	if err != nil {
		log.Fatal("unsafe M7 webhook configuration")
	}
	mux := http.NewServeMux()
	mux.Handle("/github/webhooks", receiver)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	addr := os.Getenv("M7_LISTEN_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8091"
	}
	server := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		deadline, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(deadline)
	}()
	log.Printf("M7 GitHub webhook receiver listening on %s", addr)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal("webhook server failed")
	}
}

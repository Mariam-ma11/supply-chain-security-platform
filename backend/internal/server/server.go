package server

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"scanova/backend/internal/config"
	"time"
)

func New(cfg config.Config, handler http.Handler) *http.Server {
	addr := ":" + cfg.Port
	// Development demo user bypasses real authentication: bind ONLY to loopback.
	if cfg.DevUserID != "" && (cfg.Environment == "development" || cfg.Environment == "test") {
		addr = net.JoinHostPort("127.0.0.1", cfg.Port)
	}
	return &http.Server{
		Addr: addr, Handler: handler,
		ReadTimeout: cfg.ReadTimeout, ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		WriteTimeout: cfg.WriteTimeout, IdleTimeout: cfg.IdleTimeout, MaxHeaderBytes: 64 << 10,
	}
}
func Run(ctx context.Context, srv *http.Server, shutdownTimeout time.Duration, logger *slog.Logger) error {
	result := make(chan error, 1)
	go func() { result <- srv.ListenAndServe() }()
	select {
	case err := <-result:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		logger.Info("shutdown_requested")
		done, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := srv.Shutdown(done); err != nil {
			_ = srv.Close()
			return err
		}
		err := <-result
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"scanova/backend/internal/config"
	"scanova/backend/internal/router"
	"scanova/backend/internal/server"
	"syscall"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	cfg, err := config.Load()
	if err != nil {
		logger.Error("invalid_configuration", "error", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv := server.New(cfg, router.New(cfg, logger))
	logger.Info("server_starting", "port", cfg.Port, "environment", cfg.Environment)
	if err := server.Run(ctx, srv, cfg.ShutdownTimeout, logger); err != nil {
		logger.Error("server_failed", "error", err)
		os.Exit(1)
	}
}

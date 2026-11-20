package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"scanova/backend/internal/config"
	"scanova/backend/internal/database"
	"scanova/backend/internal/router"
	"scanova/backend/internal/server"
	"scanova/backend/internal/store"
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
	var connection *database.Connection
	if cfg.DatabaseURL != "" {
		connection, err = database.Open(ctx, cfg)
		if err != nil {
			logger.Error("database_startup_failed", "error", err)
			os.Exit(1)
		}
		defer connection.Close()
		logger.Info("database_connected")
	} else {
		logger.Warn("database_not_configured", "note", "development mode; /ready will report 503")
	}
	var check func(context.Context) error
	var repo store.Repository
	if connection != nil {
		check = connection.Check
		repo = store.NewPostgres(connection.DB)
	}
	if cfg.Environment == "production" {
		logger.Warn("api_crud_disabled_until_m1_6_authentication")
	} else if cfg.DevUserID == "" {
		logger.Warn("api_crud_disabled", "hint", "run devseed and set DEPSCOPE_DEV_USER_ID")
	} else {
		logger.Warn("dev_identity_enabled_loopback_only", "note", "not for production")
	}
	srv := server.New(cfg, router.NewWithRepository(cfg, logger, check, repo))
	logger.Info("server_starting", "port", cfg.Port, "environment", cfg.Environment)
	if err := server.Run(ctx, srv, cfg.ShutdownTimeout, logger); err != nil {
		logger.Error("server_failed", "error", err)
		os.Exit(1)
	}
}

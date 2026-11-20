package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"scanova/backend/internal/config"
	"scanova/backend/internal/database"
	"scanova/backend/internal/dependencyintegration"
	"scanova/backend/internal/orchestrator"
	"scanova/backend/internal/router"
	"scanova/backend/internal/scanners"
	"scanova/backend/internal/server"
	"scanova/backend/internal/store"
	"scanova/backend/internal/vulnerabilityprocessing"
	"scanova/backend/pkg/scannercontract"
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
	var engine *orchestrator.Engine
	if connection != nil && cfg.DevUserID != "" && (cfg.Environment == "development" || cfg.Environment == "test") {
		engine, err = orchestrator.New(orchestrator.NewPostgresStore(connection.DB), orchestrator.Config{
			Workers: cfg.OrchWorkers, TaskTimeout: cfg.MockTaskTimeout,
		}, logger, nil)
		if err != nil {
			logger.Error("orchestrator_setup_failed", "error", err)
			os.Exit(1)
		}
		err = engine.Start(ctx)
		if err != nil {
			logger.Error("orchestrator_start_failed", "error", err)
			os.Exit(1)
		}
	}
	var realEngine *orchestrator.Engine
	if cfg.RealScanEnabled && connection != nil {
		adapters := make(map[scannercontract.ScannerType]scannercontract.Scanner)
		for _, kind := range []scannercontract.ScannerType{scannercontract.Dependency, scannercontract.SBOM, scannercontract.Secret, scannercontract.Container} {
			a, adapterErr := scanners.New(kind, scanners.Config{ArtifactsDir: cfg.ArtifactsDir, ContainerImage: cfg.ContainerImage})
			if adapterErr != nil {
				logger.Error("scanner_configuration_failed", "error", adapterErr)
				os.Exit(1)
			}
			if kind == scannercontract.Dependency && cfg.M2IntegrationEnabled {
				var provider vulnerabilityprocessing.Provider
				if cfg.M2MetadataMode == "online" {
					provider = vulnerabilityprocessing.NewOSVClient()
				}
				integrated, e := dependencyintegration.New(a, provider)
				if e != nil {
					logger.Error("m2_integration_failed", "error", e)
					os.Exit(1)
				}
				a = integrated
			}
			adapters[kind] = a
		}
		realEngine, err = orchestrator.New(orchestrator.NewRealPostgresStore(connection.DB, cfg.ArtifactsDir),
			orchestrator.Config{Workers: cfg.OrchWorkers, TaskTimeout: cfg.RealTaskTimeout, Mode: "real", Workspace: cfg.RealWorkspace}, logger, adapters)
		if err != nil {
			logger.Error("real_orchestrator_setup_failed", "error", err)
			os.Exit(1)
		}
		if err = realEngine.Start(ctx); err != nil {
			logger.Error("real_orchestrator_start_failed", "error", err)
			os.Exit(1)
		}
	}
	srv := server.New(cfg, router.NewWithScanners(cfg, logger, check, repo, engine, realEngine))
	logger.Info("server_starting", "port", cfg.Port, "environment", cfg.Environment)
	if err := server.Run(ctx, srv, cfg.ShutdownTimeout, logger); err != nil {
		logger.Error("server_failed", "error", err)
		os.Exit(1)
	}
}

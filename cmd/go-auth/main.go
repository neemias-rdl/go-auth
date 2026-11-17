package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"go-auth/internal/app"
)

func main() {
	if err := run(); err != nil {
		slog.Error("go-auth stopped", "err", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg, err := app.LoadConfig(os.Getenv)
	if err != nil {
		return err
	}
	a, err := app.New(ctx, cfg)
	if err != nil {
		return err
	}
	defer a.Close()

	return a.Run(ctx)
}

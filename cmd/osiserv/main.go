package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"osiServ/internal/app"
	"osiServ/internal/config"
)

func main() {
	path := flag.String("config", "configs/config.example.yaml", "YAML configuration file")
	flag.Parse()
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	c, err := config.Load(*path)
	if err != nil {
		log.Error("invalid configuration", "error", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err = app.Run(ctx, c, log)
	stop()
	if err != nil {
		log.Error("server failed", "error", err)
		os.Exit(1)
	}
}

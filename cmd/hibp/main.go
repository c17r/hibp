package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"hibp/internal/cli"
)

var version = "0.1.0"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	app := cli.NewApp(version)
	code := app.Run(ctx, os.Args[1:])
	os.Exit(code)
}

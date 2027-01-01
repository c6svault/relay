// Command c6s-relay serves only the action request routes, with its own database
// login. It holds no key that opens a request or result.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	relay "github.com/c6svault/relay"
	"github.com/c6svault/relay/store"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if len(os.Args) == 4 && os.Args[1] == "mysql-grants" {
		grants, err := store.Grants(os.Args[2], os.Args[3])
		if err != nil {
			logger.Error("invalid MySQL grant target")
			os.Exit(2)
		}
		fmt.Print(grants)
		return
	}
	if len(os.Args) != 1 {
		logger.Error("unsupported arguments")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, logger, os.Getenv); err != nil {
		logger.Error("c6s relay stopped", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, logger *slog.Logger, getenv func(string) string) error {
	address, path := getenv("C6S_RELAY_LISTEN_ADDR"), getenv("C6S_RELAY_DATABASE_URL_FILE")
	if address == "" || path == "" {
		return errors.New("C6S_RELAY_LISTEN_ADDR and C6S_RELAY_DATABASE_URL_FILE are required")
	}
	databaseURL, err := os.ReadFile(path)
	if err != nil {
		return errors.New("read relay database URL file")
	}
	database, err := store.Open(strings.TrimSpace(string(databaseURL)), 8)
	if err != nil {
		return err
	}
	defer database.Close()
	startup, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := errors.Join(store.VerifyAccount(startup, database), store.VerifySchema(startup, database)); err != nil {
		return err
	}
	requests := store.New(database)
	service, err := relay.NewService(requests)
	if err != nil {
		return err
	}
	switch getenv("C6S_HYBRID_DEVICE_KEYS_ENABLED") {
	case "", "false":
	case "true":
		service.RequireHybridSignatures(requests)
	default:
		return errors.New("C6S_HYBRID_DEVICE_KEYS_ENABLED must be true or false")
	}
	server := &http.Server{
		Addr: address, Handler: relay.Handler(relay.NativeAuthenticator(requests.AuthenticateNative), service, database.PingContext),
		ErrorLog:          log.New(io.Discard, "", 0),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 64 << 10,
	}
	failed := make(chan error, 1)
	go func() { failed <- server.ListenAndServe() }()
	logger.Info("starting c6s relay", "address", address)
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	shutdown, cancelShutdown := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelShutdown()
	return server.Shutdown(shutdown)
}

// Command server runs the Managed Mesh VPN control plane.
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/tuna2134-workspace/managed-vpn/internal/api"
	"github.com/tuna2134-workspace/managed-vpn/internal/config"
	"github.com/tuna2134-workspace/managed-vpn/internal/store"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("server: load config: %v", err)
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		log.Fatalf("server: open store: %v", err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			log.Printf("server: close store: %v", err)
		}
	}()

	srv := api.NewServer(st, cfg)
	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if cfg.STUNAddr != "" {
		addr, err := api.StartProbeServer(ctx, cfg.STUNAddr)
		if err != nil {
			log.Fatalf("server: start STUN/probe server: %v", err)
		}
		log.Printf("managed-vpn STUN/probe server listening on UDP %s", addr.String())
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("managed-vpn server listening on %s", cfg.ListenAddr)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		log.Printf("server: shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			log.Printf("server: graceful shutdown failed: %v", err)
			_ = httpServer.Close()
		}
		if err := <-errCh; err != nil {
			log.Printf("server: listen error: %v", err)
			os.Exit(1)
		}
	case err := <-errCh:
		if err != nil {
			log.Fatalf("server: listen error: %v", err)
		}
	}
}

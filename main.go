// Command ms-provider serves the provider API.
//
//	ms-provider              serve, configured by environment variables
//	ms-provider new-ca DIR   create a new certificate authority in DIR
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/Pitaiya/ms-provider/internal/api"
	"github.com/Pitaiya/ms-provider/internal/ca"
	"github.com/Pitaiya/ms-provider/internal/memstore"
	"github.com/Pitaiya/ms-provider/internal/pgstore"
	"github.com/Pitaiya/ms-provider/internal/provider"
)

const (
	caLifetime    = 5 * 365 * 24 * time.Hour
	minAdminToken = 32
	startTimeout  = 30 * time.Second
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		slog.Error(err.Error())
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 2 && args[0] == "new-ca" {
		return newCA(args[1], time.Now())
	}
	if len(args) != 0 {
		return errors.New("usage: ms-provider [new-ca DIR]")
	}
	ctx, cancel := context.WithTimeout(context.Background(), startTimeout)
	defer cancel()
	handler, closeStore, err := build(ctx, os.Getenv)
	if err != nil {
		return err
	}
	defer closeStore()
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	server := &http.Server{
		Addr:              ":" + port,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       time.Minute,
	}
	slog.Info("listening", "addr", server.Addr)
	return server.ListenAndServe()
}

// build wires the service from the configuration. The returned function
// releases the store.
func build(ctx context.Context, env func(string) string) (http.Handler, func(), error) {
	authority, err := ca.Load([]byte(env("PITAIYA_CA_CERT")), []byte(env("PITAIYA_CA_KEY")))
	if err != nil {
		return nil, nil, fmt.Errorf("PITAIYA_CA_CERT and PITAIYA_CA_KEY: %w", err)
	}
	admin := env("PITAIYA_ADMIN_TOKEN")
	if len(admin) < minAdminToken {
		return nil, nil, fmt.Errorf("PITAIYA_ADMIN_TOKEN needs at least %d characters", minAdminToken)
	}
	store, closeStore, err := openStore(ctx, env)
	if err != nil {
		return nil, nil, err
	}
	return api.New(provider.New(authority, store, time.Now), admin), closeStore, nil
}

// openStore uses the database of DATABASE_URL. Memory has to be asked for, so
// that nobody loses data by forgetting a variable.
func openStore(ctx context.Context, env func(string) string) (provider.Store, func(), error) {
	url, kind := env("DATABASE_URL"), env("PITAIYA_STORE")
	switch {
	case url != "" && kind == "":
		store, err := pgstore.Open(ctx, url)
		if err != nil {
			return nil, nil, fmt.Errorf("DATABASE_URL: %w", err)
		}
		return store, store.Close, nil
	case url == "" && kind == "memory":
		return memstore.New(), func() {}, nil
	}
	return nil, nil, errors.New("set either DATABASE_URL, or PITAIYA_STORE=memory, which loses everything on restart")
}

// newCA writes ca.crt and ca.key into dir, never over existing files. The key
// goes to the secret manager and the file should then be deleted.
func newCA(dir string, now time.Time) error {
	cert, key, err := ca.Generate("Pitaiya observer CA", now, caLifetime)
	if err != nil {
		return err
	}
	if err := writeNew(filepath.Join(dir, "ca.key"), key); err != nil {
		return err
	}
	return writeNew(filepath.Join(dir, "ca.crt"), cert)
}

func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Close())
}

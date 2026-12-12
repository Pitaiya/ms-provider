package pgstore_test

import (
	"context"
	"crypto/rand"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Pitaiya/ms-provider/internal/pgstore"
	"github.com/Pitaiya/ms-provider/internal/provider"
	"github.com/Pitaiya/ms-provider/internal/storetest"
)

var ctx = context.Background()

// emptyDatabase returns a connection string to a new, empty schema of the test
// database. Without PITAIYA_TEST_DATABASE_URL the test is skipped, except in CI.
func emptyDatabase(t *testing.T) string {
	t.Helper()
	base := os.Getenv("PITAIYA_TEST_DATABASE_URL")
	if base == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("PITAIYA_TEST_DATABASE_URL is required in CI")
		}
		t.Skip("PITAIYA_TEST_DATABASE_URL is not set")
	}
	conn, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	schema := "t_" + strings.ToLower(rand.Text())
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := conn.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
		_ = conn.Close(ctx)
	})
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return u.String()
}

func open(t *testing.T, url string) *pgstore.Store {
	t.Helper()
	s, err := pgstore.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func TestStore(t *testing.T) {
	storetest.Run(t, func(t *testing.T) provider.Store { return open(t, emptyDatabase(t)) })
}

func TestInstancesStartingTogetherMigrateOnce(t *testing.T) {
	database := emptyDatabase(t)
	var wg sync.WaitGroup
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := pgstore.Open(ctx, database)
			if err != nil {
				t.Error(err)
				return
			}
			s.Close()
		}()
	}
	wg.Wait()
}

func TestDataSurvivesARestart(t *testing.T) {
	database := emptyDatabase(t)
	first := open(t, database)
	company := provider.Company{ID: "acme", Name: "Acme", Active: true, CreatedAt: time.Now()}
	if err := first.CreateCompany(ctx, company); err != nil {
		t.Fatal(err)
	}
	first.Close()
	if got, err := open(t, database).Company(ctx, "acme"); err != nil || got.Name != "Acme" {
		t.Fatalf("%+v, %v", got, err)
	}
}

func TestAnUnreachableDatabaseFailsToOpen(t *testing.T) {
	for _, url := range []string{"not a url", "postgres://nobody@127.0.0.1:1/none?connect_timeout=1"} {
		if s, err := pgstore.Open(ctx, url); err == nil {
			s.Close()
			t.Fatalf("%q opened", url)
		}
	}
}

func TestAccounts(t *testing.T) {
	storetest.RunAccounts(t, func(t *testing.T) storetest.Both { return open(t, emptyDatabase(t)) })
}

// Package storetest checks that an implementation of provider.Store behaves as
// the service expects. Every implementation runs it.
package storetest

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Pitaiya/ms-provider/internal/provider"
)

// Microsecond precision is what a database keeps.
var at = time.Date(2026, 12, 2, 10, 0, 0, 123456000, time.UTC)

// Run runs the checks, each one on a new empty store.
func Run(t *testing.T, newStore func(t *testing.T) provider.Store) {
	ctx := context.Background()
	company := provider.Company{ID: "acme", Name: "Acme", Active: true, CreatedAt: at}

	withCompany := func(t *testing.T) provider.Store {
		t.Helper()
		s := newStore(t)
		if err := s.CreateCompany(ctx, company); err != nil {
			t.Fatal(err)
		}
		return s
	}

	t.Run("companies", func(t *testing.T) {
		s := withCompany(t)
		if err := s.CreateCompany(ctx, company); !errors.Is(err, provider.ErrExists) {
			t.Fatalf("duplicate: %v", err)
		}
		got, err := s.Company(ctx, "acme")
		if err != nil || got.ID != "acme" || got.Name != "Acme" || !got.Active || !got.CreatedAt.Equal(at) {
			t.Fatalf("%+v, %v", got, err)
		}
		if err := s.SetCompanyActive(ctx, "acme", false); err != nil {
			t.Fatal(err)
		}
		if got, err = s.Company(ctx, "acme"); err != nil || got.Active {
			t.Fatalf("%+v, %v", got, err)
		}
		if _, err := s.Company(ctx, "ghost"); !errors.Is(err, provider.ErrNotFound) {
			t.Fatalf("unknown: %v", err)
		}
		if err := s.SetCompanyActive(ctx, "ghost", true); !errors.Is(err, provider.ErrNotFound) {
			t.Fatalf("unknown: %v", err)
		}
	})

	t.Run("an enrollment is taken once", func(t *testing.T) {
		s := withCompany(t)
		e := provider.Enrollment{TokenHash: [32]byte{1, 2, 3}, Company: "acme", Project: "shop", ExpiresAt: at.Add(time.Hour)}
		if err := s.SaveEnrollment(ctx, e); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		type result struct {
			e   provider.Enrollment
			err error
		}
		results := make(chan result, 20)
		for range 20 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				got, err := s.TakeEnrollment(ctx, e.TokenHash)
				results <- result{got, err}
			}()
		}
		wg.Wait()
		close(results)
		taken := 0
		for r := range results {
			switch {
			case r.err == nil:
				taken++
				if r.e.TokenHash != e.TokenHash || r.e.Company != "acme" || r.e.Project != "shop" || !r.e.ExpiresAt.Equal(e.ExpiresAt) {
					t.Fatalf("%+v", r.e)
				}
			case !errors.Is(r.err, provider.ErrNotFound):
				t.Fatal(r.err)
			}
		}
		if taken != 1 {
			t.Fatalf("taken %d times", taken)
		}
	})

	t.Run("installations", func(t *testing.T) {
		s := withCompany(t)
		if err := s.CreateCompany(ctx, provider.Company{ID: "other", Name: "Other", Active: true, CreatedAt: at}); err != nil {
			t.Fatal(err)
		}
		second := provider.Installation{ID: "b", Company: "acme", Project: "shop", APIKeyHash: [32]byte{9}, CreatedAt: at.Add(time.Minute)}
		first := provider.Installation{ID: "c", Company: "acme", Project: "shop", APIKeyHash: [32]byte{8}, CreatedAt: at}
		foreign := provider.Installation{ID: "a", Company: "other", Project: "x", CreatedAt: at}
		for _, i := range []provider.Installation{second, first, foreign} {
			if err := s.SaveInstallation(ctx, i); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.SaveInstallation(ctx, first); !errors.Is(err, provider.ErrExists) {
			t.Fatalf("duplicate: %v", err)
		}
		got, err := s.Installation(ctx, "b")
		if err != nil || got.Company != "acme" || got.Project != "shop" || got.APIKeyHash != second.APIKeyHash || got.Revoked || !got.CreatedAt.Equal(second.CreatedAt) {
			t.Fatalf("%+v, %v", got, err)
		}
		list, err := s.Installations(ctx, "acme")
		if err != nil || len(list) != 2 || list[0].ID != "c" || list[1].ID != "b" {
			t.Fatalf("oldest first: %+v, %v", list, err)
		}
		for range 2 {
			if err := s.RevokeInstallation(ctx, "b"); err != nil {
				t.Fatal(err)
			}
		}
		if got, err = s.Installation(ctx, "b"); err != nil || !got.Revoked {
			t.Fatalf("%+v, %v", got, err)
		}
		if got, err = s.Installation(ctx, "c"); err != nil || got.Revoked {
			t.Fatalf("the other one: %+v, %v", got, err)
		}
		if _, err := s.Installation(ctx, "ghost"); !errors.Is(err, provider.ErrNotFound) {
			t.Fatalf("unknown: %v", err)
		}
		if err := s.RevokeInstallation(ctx, "ghost"); !errors.Is(err, provider.ErrNotFound) {
			t.Fatalf("unknown: %v", err)
		}
	})
}

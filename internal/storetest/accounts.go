package storetest

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Pitaiya/ms-provider/internal/accounts"
	"github.com/Pitaiya/ms-provider/internal/provider"
)

// Both is a store of observers and of accounts, over the same companies.
type Both interface {
	provider.Store
	accounts.Store
}

// RunAccounts checks an implementation of accounts.Store.
func RunAccounts(t *testing.T, newStore func(t *testing.T) Both) {
	ctx := context.Background()
	org := accounts.Organization{ID: "acme", Name: "Acme", CreatedAt: at}
	ana := accounts.Membership{UID: "ana", Email: "ana@x.dev", Role: accounts.Owner, JoinedAt: at}
	bia := accounts.Membership{UID: "bia", Email: "bia@x.dev", JoinedAt: at.Add(time.Minute)}

	withOrg := func(t *testing.T) Both {
		t.Helper()
		s := newStore(t)
		if err := s.CreateOrganization(ctx, org, ana); err != nil {
			t.Fatal(err)
		}
		return s
	}
	invite := func(t *testing.T, s Both, hash byte, role accounts.Role) {
		t.Helper()
		i := accounts.Invitation{TokenHash: [32]byte{hash}, Organization: "acme", Email: "bia@x.dev", Role: role, ExpiresAt: at.Add(time.Hour), InvitedBy: "ana@x.dev"}
		if err := s.SaveInvitation(ctx, i); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("an organization is a company with an owner", func(t *testing.T) {
		s := withOrg(t)
		if c, err := s.Company(ctx, "acme"); err != nil || c.Name != "Acme" || c.Active {
			t.Fatalf("%+v, %v", c, err)
		}
		if err := s.CreateOrganization(ctx, org, accounts.Membership{UID: "eva", Role: accounts.Owner, JoinedAt: at}); !errors.Is(err, accounts.ErrExists) {
			t.Fatalf("duplicate: %v", err)
		}
		if list, err := s.Organizations(ctx, "eva"); err != nil || len(list) != 0 {
			t.Fatalf("a refused creation left a member: %+v, %v", list, err)
		}
		if err := s.SetCompanyActive(ctx, "acme", true); err != nil {
			t.Fatal(err)
		}
		list, err := s.Organizations(ctx, "ana")
		if err != nil || len(list) != 1 || !list[0].Active || list[0].Role != accounts.Owner || list[0].Name != "Acme" {
			t.Fatalf("%+v, %v", list, err)
		}
		m, err := s.Member(ctx, "acme", "ana")
		if err != nil || m.Email != "ana@x.dev" || !m.JoinedAt.Equal(at) {
			t.Fatalf("%+v, %v", m, err)
		}
		if _, err := s.Member(ctx, "acme", "eva"); !errors.Is(err, accounts.ErrNotFound) {
			t.Fatalf("unknown: %v", err)
		}
	})

	t.Run("a company of the admin accepts members", func(t *testing.T) {
		s := newStore(t)
		if err := s.CreateCompany(ctx, provider.Company{ID: "acme", Name: "Acme", Active: true, CreatedAt: at}); err != nil {
			t.Fatal(err)
		}
		invite(t, s, 1, accounts.Owner)
		if _, err := s.AcceptInvitation(ctx, [32]byte{1}, bia, at); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("an invitation is accepted once, by its email, in time", func(t *testing.T) {
		s := withOrg(t)
		invite(t, s, 1, accounts.Member)
		eva := accounts.Membership{UID: "eva", Email: "eva@x.dev", JoinedAt: at}
		for name, try := range map[string]func() error{
			"another email": func() error { _, err := s.AcceptInvitation(ctx, [32]byte{1}, eva, at); return err },
			"too late":      func() error { _, err := s.AcceptInvitation(ctx, [32]byte{1}, bia, at.Add(2*time.Hour)); return err },
			"unknown":       func() error { _, err := s.AcceptInvitation(ctx, [32]byte{7}, bia, at); return err },
		} {
			if err := try(); !errors.Is(err, accounts.ErrNotFound) {
				t.Fatalf("%s: %v", name, err)
			}
		}
		var wg sync.WaitGroup
		results := make(chan error, 20)
		for range 20 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := s.AcceptInvitation(ctx, [32]byte{1}, bia, at)
				results <- err
			}()
		}
		wg.Wait()
		close(results)
		accepted := 0
		for err := range results {
			switch {
			case err == nil:
				accepted++
			case !errors.Is(err, accounts.ErrNotFound):
				t.Fatal(err)
			}
		}
		members, err := s.Members(ctx, "acme")
		if accepted != 1 || err != nil || len(members) != 2 || members[0].UID != "ana" || members[1].Role != accounts.Member {
			t.Fatalf("accepted %d: %+v, %v", accepted, members, err)
		}
		invite(t, s, 2, accounts.Owner)
		if _, err := s.AcceptInvitation(ctx, [32]byte{2}, bia, at); !errors.Is(err, accounts.ErrExists) {
			t.Fatalf("already a member: %v", err)
		}
	})

	t.Run("an invitation is read without being spent", func(t *testing.T) {
		s := withOrg(t)
		invite(t, s, 3, accounts.Member)
		for range 2 {
			i, err := s.Invitation(ctx, [32]byte{3})
			if err != nil || i.Organization != "acme" || i.Email != "bia@x.dev" || i.Role != accounts.Member || i.InvitedBy != "ana@x.dev" || !i.ExpiresAt.Equal(at.Add(time.Hour)) {
				t.Fatalf("%+v, %v", i, err)
			}
		}
		if _, err := s.Invitation(ctx, [32]byte{9}); !errors.Is(err, accounts.ErrNotFound) {
			t.Fatalf("unknown: %v", err)
		}
		if o, err := s.Organization(ctx, "acme"); err != nil || o.Name != "Acme" || !o.CreatedAt.Equal(at) {
			t.Fatalf("%+v, %v", o, err)
		}
		if _, err := s.Organization(ctx, "ghost"); !errors.Is(err, accounts.ErrNotFound) {
			t.Fatalf("unknown organization: %v", err)
		}
		if i, err := s.AcceptInvitation(ctx, [32]byte{3}, bia, at); err != nil || i.InvitedBy != "ana@x.dev" {
			t.Fatalf("%+v, %v", i, err)
		}
		if _, err := s.Invitation(ctx, [32]byte{3}); !errors.Is(err, accounts.ErrNotFound) {
			t.Fatalf("spent: %v", err)
		}
	})

	t.Run("the last owner stays", func(t *testing.T) {
		s := withOrg(t)
		if err := s.RemoveMember(ctx, "acme", "ana"); !errors.Is(err, accounts.ErrLastOwner) {
			t.Fatal(err)
		}
		invite(t, s, 1, accounts.Owner)
		if _, err := s.AcceptInvitation(ctx, [32]byte{1}, bia, at); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		results := make(chan error, 2)
		for _, uid := range []string{"ana", "bia"} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				results <- s.RemoveMember(ctx, "acme", uid)
			}()
		}
		wg.Wait()
		close(results)
		removed := 0
		for err := range results {
			switch {
			case err == nil:
				removed++
			case !errors.Is(err, accounts.ErrLastOwner):
				t.Fatal(err)
			}
		}
		if members, err := s.Members(ctx, "acme"); removed != 1 || err != nil || len(members) != 1 {
			t.Fatalf("removed %d: %+v, %v", removed, members, err)
		}
		if err := s.RemoveMember(ctx, "acme", "ghost"); !errors.Is(err, accounts.ErrNotFound) {
			t.Fatalf("unknown: %v", err)
		}
	})
}

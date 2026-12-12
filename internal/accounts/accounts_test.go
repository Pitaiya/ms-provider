package accounts_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Pitaiya/ms-provider/internal/accounts"
	"github.com/Pitaiya/ms-provider/internal/memstore"
)

var (
	ctx = context.Background()
	ana = accounts.Person{UID: "ana", Email: "Ana@pitaiya.dev"}
	bia = accounts.Person{UID: "bia", Email: "bia@pitaiya.dev"}
	eva = accounts.Person{UID: "eva", Email: "eva@pitaiya.dev"}
)

func setup(t *testing.T) (*accounts.Service, *time.Time) {
	t.Helper()
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	s := accounts.New(memstore.New(), func() time.Time { return now })
	if err := s.CreateOrganization(ctx, ana, "acme", "Acme"); err != nil {
		t.Fatal(err)
	}
	return s, &now
}

func join(t *testing.T, s *accounts.Service, p accounts.Person, role accounts.Role) {
	t.Helper()
	token, _, err := s.Invite(ctx, ana, "acme", p.Email, role)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Accept(ctx, p, token); err != nil {
		t.Fatal(err)
	}
}

func TestWhoCreatesAnOrganizationOwnsItAndItStartsInactive(t *testing.T) {
	s, _ := setup(t)
	list, err := s.Organizations(ctx, ana)
	if err != nil || len(list) != 1 || list[0].ID != "acme" || list[0].Role != accounts.Owner || list[0].Active {
		t.Fatalf("%+v, %v", list, err)
	}
	if list, err = s.Organizations(ctx, bia); err != nil || len(list) != 0 {
		t.Fatalf("%+v, %v", list, err)
	}
	if err := s.CreateOrganization(ctx, bia, "acme", "Mine"); !errors.Is(err, accounts.ErrExists) {
		t.Fatalf("taken id: %v", err)
	}
	for _, bad := range [][2]string{{"Acme Inc", "Acme"}, {"ok", "  "}} {
		if err := s.CreateOrganization(ctx, ana, bad[0], bad[1]); !errors.Is(err, accounts.ErrInvalid) {
			t.Fatalf("%q: %v", bad, err)
		}
	}
}

func TestAnInvitationWorksOnceForTheInvitedEmail(t *testing.T) {
	s, _ := setup(t)
	token, _, err := s.Invite(ctx, ana, "acme", "BIA@pitaiya.dev", accounts.Member)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Accept(ctx, eva, token); !errors.Is(err, accounts.ErrInvitation) {
		t.Fatalf("another person: %v", err)
	}
	org, err := s.Accept(ctx, bia, token)
	if err != nil || org != "acme" {
		t.Fatalf("%q, %v", org, err)
	}
	if _, err := s.Accept(ctx, bia, token); !errors.Is(err, accounts.ErrInvitation) {
		t.Fatalf("twice: %v", err)
	}
	members, err := s.Members(ctx, bia, "acme")
	if err != nil || len(members) != 2 {
		t.Fatalf("%+v, %v", members, err)
	}
}

func TestAnInvitationExpires(t *testing.T) {
	s, now := setup(t)
	token, expires, err := s.Invite(ctx, ana, "acme", bia.Email, accounts.Member)
	if err != nil || !expires.Equal(now.Add(7*24*time.Hour)) {
		t.Fatalf("%v, %v", expires, err)
	}
	*now = expires.Add(time.Second)
	if _, err := s.Accept(ctx, bia, token); !errors.Is(err, accounts.ErrInvitation) {
		t.Fatal(err)
	}
}

func TestThePersonInvitedSeesTheInvitationFirst(t *testing.T) {
	s, now := setup(t)
	token, expires, err := s.Invite(ctx, ana, "acme", bia.Email, accounts.Member)
	if err != nil {
		t.Fatal(err)
	}
	v, err := s.Preview(ctx, bia, token)
	if err != nil || v.Organization.Name != "Acme" || v.Role != accounts.Member || v.InvitedBy != "ana@pitaiya.dev" || v.Members != 1 || !v.ExpiresAt.Equal(expires) {
		t.Fatalf("%+v, %v", v, err)
	}
	if _, err := s.Preview(ctx, eva, token); !errors.Is(err, accounts.ErrNotFound) {
		t.Fatalf("another person: %v", err)
	}
	if _, err := s.Preview(ctx, bia, "nope"); !errors.Is(err, accounts.ErrNotFound) {
		t.Fatalf("unknown: %v", err)
	}
	*now = expires.Add(time.Second)
	if _, err := s.Preview(ctx, bia, token); !errors.Is(err, accounts.ErrExpired) {
		t.Fatalf("expired: %v", err)
	}
}

func TestOnlyOwnersInviteAndOutsidersSeeNothing(t *testing.T) {
	s, _ := setup(t)
	join(t, s, bia, accounts.Member)
	if _, _, err := s.Invite(ctx, bia, "acme", eva.Email, accounts.Member); !errors.Is(err, accounts.ErrForbidden) {
		t.Fatalf("member: %v", err)
	}
	if _, _, err := s.Invite(ctx, eva, "acme", eva.Email, accounts.Owner); !errors.Is(err, accounts.ErrNotFound) {
		t.Fatalf("outsider: %v", err)
	}
	if _, err := s.Members(ctx, eva, "acme"); !errors.Is(err, accounts.ErrNotFound) {
		t.Fatalf("outsider: %v", err)
	}
	for _, bad := range []struct {
		email string
		role  accounts.Role
	}{{"not an email", accounts.Member}, {eva.Email, "admin"}} {
		if _, _, err := s.Invite(ctx, ana, "acme", bad.email, bad.role); !errors.Is(err, accounts.ErrInvalid) {
			t.Fatalf("%+v: %v", bad, err)
		}
	}
}

func TestRemovingPeople(t *testing.T) {
	s, _ := setup(t)
	join(t, s, bia, accounts.Member)
	join(t, s, eva, accounts.Member)
	if err := s.Remove(ctx, bia, "acme", eva.UID); !errors.Is(err, accounts.ErrForbidden) {
		t.Fatalf("a member removes another: %v", err)
	}
	if err := s.Remove(ctx, bia, "acme", bia.UID); err != nil {
		t.Fatalf("leaving: %v", err)
	}
	if err := s.Remove(ctx, ana, "acme", eva.UID); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove(ctx, ana, "acme", ana.UID); !errors.Is(err, accounts.ErrLastOwner) {
		t.Fatalf("last owner: %v", err)
	}
}

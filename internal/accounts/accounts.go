// Package accounts holds the rules of people: organizations, members, roles
// and invitations. It is apart from the rules of the observers.
package accounts

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/mail"
	"regexp"
	"strings"
	"time"
)

// InvitationLifetime is a proposal and can become configuration.
const InvitationLifetime = 7 * 24 * time.Hour

var (
	// ErrNotFound means it does not exist, or the person may not know it does.
	ErrNotFound = errors.New("accounts: not found")
	// ErrExists means the organization or the member already exists.
	ErrExists = errors.New("accounts: already exists")
	// ErrInvalid means an input is not acceptable.
	ErrInvalid = errors.New("accounts: invalid input")
	// ErrForbidden means the role of the member does not allow it.
	ErrForbidden = errors.New("accounts: forbidden")
	// ErrInvitation means an invitation cannot be used. It does not say why.
	ErrInvitation = errors.New("accounts: invitation refused")
	// ErrExpired means an invitation exists, for this person, but is too old.
	ErrExpired = errors.New("accounts: invitation expired")
	// ErrLastOwner means an organization would be left without an owner.
	ErrLastOwner = errors.New("accounts: the last owner cannot be removed")
)

var kebab = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)

// Service applies the rules over a Store.
type Service struct {
	store Store
	now   func() time.Time
}

// New builds the service. now is the clock, normally time.Now.
func New(store Store, now func() time.Time) *Service {
	return &Service{store: store, now: now}
}

// CreateOrganization makes the person the owner of a new organization. It
// starts inactive: anybody can sign up, so observers wait for the Pitaiya.
func (s *Service) CreateOrganization(ctx context.Context, p Person, id, name string) error {
	if !kebab.MatchString(id) || strings.TrimSpace(name) == "" {
		return fmt.Errorf("%w: an organization needs a kebab-case id and a name", ErrInvalid)
	}
	now := s.now()
	return s.store.CreateOrganization(ctx,
		Organization{ID: id, Name: name, CreatedAt: now},
		Membership{UID: p.UID, Email: p.Email, Role: Owner, JoinedAt: now})
}

// Organizations lists where the person belongs.
func (s *Service) Organizations(ctx context.Context, p Person) ([]Belonging, error) {
	return s.store.Organizations(ctx, p.UID)
}

// Members lists the people of an organization, to one of them.
func (s *Service) Members(ctx context.Context, p Person, organization string) ([]Membership, error) {
	if _, err := s.store.Member(ctx, organization, p.UID); err != nil {
		return nil, err
	}
	return s.store.Members(ctx, organization)
}

// Invite returns a one-time token with which the owner of an e-mail joins.
func (s *Service) Invite(ctx context.Context, p Person, organization, email string, role Role) (string, time.Time, error) {
	if err := s.requireOwner(ctx, p, organization); err != nil {
		return "", time.Time{}, err
	}
	address, err := mail.ParseAddress(email)
	if err != nil || address.Address != email || (role != Owner && role != Member) {
		return "", time.Time{}, fmt.Errorf("%w: an invitation needs an e-mail and a known role", ErrInvalid)
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", time.Time{}, fmt.Errorf("accounts: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(b)
	i := Invitation{
		TokenHash: sha256.Sum256([]byte(token)), Organization: organization,
		Email: strings.ToLower(email), Role: role, ExpiresAt: s.now().Add(InvitationLifetime),
		InvitedBy: strings.ToLower(p.Email),
	}
	if err := s.store.SaveInvitation(ctx, i); err != nil {
		return "", time.Time{}, err
	}
	return token, i.ExpiresAt, nil
}

// Preview is what a person is about to accept.
type Preview struct {
	Organization Organization
	Role         Role
	InvitedBy    string
	Members      int
	ExpiresAt    time.Time
}

// Preview shows an invitation to the person it was made for. To anybody else
// it does not exist.
func (s *Service) Preview(ctx context.Context, p Person, token string) (Preview, error) {
	i, err := s.store.Invitation(ctx, sha256.Sum256([]byte(token)))
	if err != nil {
		return Preview{}, err
	}
	if i.Email != strings.ToLower(p.Email) {
		return Preview{}, ErrNotFound
	}
	if s.now().After(i.ExpiresAt) {
		return Preview{}, ErrExpired
	}
	o, err := s.store.Organization(ctx, i.Organization)
	if err != nil {
		return Preview{}, err
	}
	members, err := s.store.Members(ctx, i.Organization)
	if err != nil {
		return Preview{}, err
	}
	return Preview{Organization: o, Role: i.Role, InvitedBy: i.InvitedBy, Members: len(members), ExpiresAt: i.ExpiresAt}, nil
}

// Accept spends an invitation and returns the organization joined.
func (s *Service) Accept(ctx context.Context, p Person, token string) (string, error) {
	now := s.now()
	i, err := s.store.AcceptInvitation(ctx, sha256.Sum256([]byte(token)),
		Membership{UID: p.UID, Email: p.Email, JoinedAt: now}, now)
	if errors.Is(err, ErrNotFound) {
		return "", ErrInvitation
	}
	if err != nil {
		return "", err
	}
	return i.Organization, nil
}

// Remove takes a member out. Owners remove anybody; members only leave.
func (s *Service) Remove(ctx context.Context, p Person, organization, uid string) error {
	if uid == p.UID {
		if _, err := s.store.Member(ctx, organization, p.UID); err != nil {
			return err
		}
	} else if err := s.requireOwner(ctx, p, organization); err != nil {
		return err
	}
	return s.store.RemoveMember(ctx, organization, uid)
}

func (s *Service) requireOwner(ctx context.Context, p Person, organization string) error {
	m, err := s.store.Member(ctx, organization, p.UID)
	if err != nil {
		return err
	}
	if m.Role != Owner {
		return ErrForbidden
	}
	return nil
}

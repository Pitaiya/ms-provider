// Package memstore keeps the provider state in memory. It is for tests and
// local development: everything is lost when the process ends.
package memstore

import (
	"cmp"
	"context"
	"slices"
	"sync"

	"github.com/Pitaiya/ms-provider/internal/accounts"
	"github.com/Pitaiya/ms-provider/internal/provider"
)

// Store implements provider.Store.
type Store struct {
	mu            sync.Mutex
	companies     map[string]provider.Company
	enrollments   map[[32]byte]provider.Enrollment
	installations map[string]provider.Installation
	members       map[string]map[string]accounts.Membership
	invitations   map[[32]byte]accounts.Invitation
}

var _ provider.Store = (*Store)(nil)

// New returns an empty store.
func New() *Store {
	return &Store{
		companies:     map[string]provider.Company{},
		enrollments:   map[[32]byte]provider.Enrollment{},
		installations: map[string]provider.Installation{},
		members:       map[string]map[string]accounts.Membership{},
		invitations:   map[[32]byte]accounts.Invitation{},
	}
}

func (s *Store) CreateCompany(_ context.Context, c provider.Company) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.companies[c.ID]; ok {
		return provider.ErrExists
	}
	s.companies[c.ID] = c
	return nil
}

func (s *Store) Company(_ context.Context, id string) (provider.Company, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.companies[id]
	if !ok {
		return provider.Company{}, provider.ErrNotFound
	}
	return c, nil
}

func (s *Store) SetCompanyActive(_ context.Context, id string, active bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.companies[id]
	if !ok {
		return provider.ErrNotFound
	}
	c.Active = active
	s.companies[id] = c
	return nil
}

func (s *Store) SaveEnrollment(_ context.Context, e provider.Enrollment) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enrollments[e.TokenHash] = e
	return nil
}

func (s *Store) TakeEnrollment(_ context.Context, tokenHash [32]byte) (provider.Enrollment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.enrollments[tokenHash]
	if !ok {
		return provider.Enrollment{}, provider.ErrNotFound
	}
	delete(s.enrollments, tokenHash)
	return e, nil
}

func (s *Store) SaveInstallation(_ context.Context, i provider.Installation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.installations[i.ID]; ok {
		return provider.ErrExists
	}
	s.installations[i.ID] = i
	return nil
}

func (s *Store) Installation(_ context.Context, id string) (provider.Installation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i, ok := s.installations[id]
	if !ok {
		return provider.Installation{}, provider.ErrNotFound
	}
	return i, nil
}

func (s *Store) Installations(_ context.Context, company string) ([]provider.Installation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []provider.Installation
	for _, i := range s.installations {
		if i.Company == company {
			list = append(list, i)
		}
	}
	slices.SortFunc(list, func(a, b provider.Installation) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), cmp.Compare(a.ID, b.ID))
	})
	return list, nil
}

func (s *Store) RevokeInstallation(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	i, ok := s.installations[id]
	if !ok {
		return provider.ErrNotFound
	}
	i.Revoked = true
	s.installations[id] = i
	return nil
}

package memstore

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"github.com/Pitaiya/ms-provider/internal/accounts"
	"github.com/Pitaiya/ms-provider/internal/provider"
)

var _ accounts.Store = (*Store)(nil)

func (s *Store) CreateOrganization(_ context.Context, o accounts.Organization, first accounts.Membership) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.companies[o.ID]; ok {
		return accounts.ErrExists
	}
	s.companies[o.ID] = provider.Company{ID: o.ID, Name: o.Name, Active: o.Active, CreatedAt: o.CreatedAt}
	s.members[o.ID] = map[string]accounts.Membership{first.UID: first}
	return nil
}

func (s *Store) Organizations(_ context.Context, uid string) ([]accounts.Belonging, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []accounts.Belonging
	for id, people := range s.members {
		if m, ok := people[uid]; ok {
			c := s.companies[id]
			list = append(list, accounts.Belonging{
				Organization: accounts.Organization{ID: c.ID, Name: c.Name, Active: c.Active, CreatedAt: c.CreatedAt},
				Role:         m.Role,
			})
		}
	}
	slices.SortFunc(list, func(a, b accounts.Belonging) int { return cmp.Compare(a.ID, b.ID) })
	return list, nil
}

func (s *Store) Member(_ context.Context, organization, uid string) (accounts.Membership, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.members[organization][uid]
	if !ok {
		return accounts.Membership{}, accounts.ErrNotFound
	}
	return m, nil
}

func (s *Store) Members(_ context.Context, organization string) ([]accounts.Membership, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []accounts.Membership
	for _, m := range s.members[organization] {
		list = append(list, m)
	}
	slices.SortFunc(list, func(a, b accounts.Membership) int {
		return cmp.Or(a.JoinedAt.Compare(b.JoinedAt), cmp.Compare(a.UID, b.UID))
	})
	return list, nil
}

func (s *Store) SaveInvitation(_ context.Context, i accounts.Invitation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.invitations[i.TokenHash] = i
	return nil
}

func (s *Store) Organization(_ context.Context, id string) (accounts.Organization, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.companies[id]
	if !ok {
		return accounts.Organization{}, accounts.ErrNotFound
	}
	return accounts.Organization{ID: c.ID, Name: c.Name, Active: c.Active, CreatedAt: c.CreatedAt}, nil
}

func (s *Store) Invitation(_ context.Context, tokenHash [32]byte) (accounts.Invitation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i, ok := s.invitations[tokenHash]
	if !ok {
		return accounts.Invitation{}, accounts.ErrNotFound
	}
	return i, nil
}

func (s *Store) AcceptInvitation(_ context.Context, tokenHash [32]byte, person accounts.Membership, now time.Time) (accounts.Invitation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i, ok := s.invitations[tokenHash]
	if !ok || i.Email != strings.ToLower(person.Email) || now.After(i.ExpiresAt) {
		return accounts.Invitation{}, accounts.ErrNotFound
	}
	if _, ok := s.members[i.Organization][person.UID]; ok {
		return accounts.Invitation{}, accounts.ErrExists
	}
	delete(s.invitations, tokenHash)
	person.Role = i.Role
	// A company made by the admin has no members yet.
	if s.members[i.Organization] == nil {
		s.members[i.Organization] = map[string]accounts.Membership{}
	}
	s.members[i.Organization][person.UID] = person
	return i, nil
}

func (s *Store) RemoveMember(_ context.Context, organization, uid string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	people := s.members[organization]
	m, ok := people[uid]
	if !ok {
		return accounts.ErrNotFound
	}
	if m.Role == accounts.Owner {
		owners := 0
		for _, other := range people {
			if other.Role == accounts.Owner {
				owners++
			}
		}
		if owners == 1 {
			return accounts.ErrLastOwner
		}
	}
	delete(people, uid)
	return nil
}

package pgstore

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Pitaiya/ms-provider/internal/accounts"
	"github.com/Pitaiya/ms-provider/internal/provider"
)

var _ accounts.Store = (*Store)(nil)

func (s *Store) CreateOrganization(ctx context.Context, o accounts.Organization, first accounts.Membership) error {
	return accountsError(pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			"INSERT INTO companies (id, name, active, created_at) VALUES ($1, $2, $3, $4)",
			o.ID, o.Name, o.Active, o.CreatedAt)
		if err != nil {
			return err
		}
		return insertMember(ctx, tx, o.ID, first)
	}))
}

func insertMember(ctx context.Context, tx pgx.Tx, organization string, m accounts.Membership) error {
	_, err := tx.Exec(ctx,
		"INSERT INTO members (company_id, uid, email, role, joined_at) VALUES ($1, $2, $3, $4, $5)",
		organization, m.UID, m.Email, m.Role, m.JoinedAt)
	return err
}

func (s *Store) Organizations(ctx context.Context, uid string) ([]accounts.Belonging, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT c.id, c.name, c.active, c.created_at, m.role
		 FROM members m JOIN companies c ON c.id = m.company_id
		 WHERE m.uid = $1 ORDER BY c.id`, uid)
	if err != nil {
		return nil, accountsError(err)
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (accounts.Belonging, error) {
		var b accounts.Belonging
		err := row.Scan(&b.ID, &b.Name, &b.Active, &b.CreatedAt, &b.Role)
		return b, err
	})
	return list, accountsError(err)
}

const selectMember = "SELECT uid, email, role, joined_at FROM members WHERE company_id = $1 "

func scanMember(row pgx.CollectableRow) (accounts.Membership, error) {
	var m accounts.Membership
	err := row.Scan(&m.UID, &m.Email, &m.Role, &m.JoinedAt)
	return m, err
}

func (s *Store) Member(ctx context.Context, organization, uid string) (accounts.Membership, error) {
	rows, err := s.pool.Query(ctx, selectMember+"AND uid = $2", organization, uid)
	if err != nil {
		return accounts.Membership{}, accountsError(err)
	}
	m, err := pgx.CollectExactlyOneRow(rows, scanMember)
	if err != nil {
		return accounts.Membership{}, accountsError(err)
	}
	return m, nil
}

func (s *Store) Members(ctx context.Context, organization string) ([]accounts.Membership, error) {
	rows, err := s.pool.Query(ctx, selectMember+"ORDER BY joined_at, uid", organization)
	if err != nil {
		return nil, accountsError(err)
	}
	list, err := pgx.CollectRows(rows, scanMember)
	return list, accountsError(err)
}

func (s *Store) SaveInvitation(ctx context.Context, i accounts.Invitation) error {
	_, err := s.pool.Exec(ctx,
		"INSERT INTO invitations (token_hash, company_id, email, role, expires_at, invited_by) VALUES ($1, $2, $3, $4, $5, $6)",
		i.TokenHash[:], i.Organization, i.Email, i.Role, i.ExpiresAt, i.InvitedBy)
	return accountsError(err)
}

func (s *Store) Organization(ctx context.Context, id string) (accounts.Organization, error) {
	var o accounts.Organization
	err := s.pool.QueryRow(ctx, "SELECT id, name, active, created_at FROM companies WHERE id = $1", id).
		Scan(&o.ID, &o.Name, &o.Active, &o.CreatedAt)
	if err != nil {
		return accounts.Organization{}, accountsError(err)
	}
	return o, nil
}

func (s *Store) Invitation(ctx context.Context, tokenHash [32]byte) (accounts.Invitation, error) {
	i := accounts.Invitation{TokenHash: tokenHash}
	err := s.pool.QueryRow(ctx,
		"SELECT company_id, email, role, expires_at, invited_by FROM invitations WHERE token_hash = $1",
		tokenHash[:]).Scan(&i.Organization, &i.Email, &i.Role, &i.ExpiresAt, &i.InvitedBy)
	if err != nil {
		return accounts.Invitation{}, accountsError(err)
	}
	return i, nil
}

// AcceptInvitation deletes the invitation and inserts the member in one
// transaction: only one caller gets the row, and a refusal puts it back.
func (s *Store) AcceptInvitation(ctx context.Context, tokenHash [32]byte, person accounts.Membership, now time.Time) (accounts.Invitation, error) {
	i := accounts.Invitation{TokenHash: tokenHash, Email: strings.ToLower(person.Email)}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx,
			`DELETE FROM invitations WHERE token_hash = $1 AND email = $2 AND expires_at >= $3
			 RETURNING company_id, role, expires_at, invited_by`,
			tokenHash[:], i.Email, now).Scan(&i.Organization, &i.Role, &i.ExpiresAt, &i.InvitedBy)
		if err != nil {
			return err
		}
		person.Role = i.Role
		return insertMember(ctx, tx, i.Organization, person)
	})
	if err != nil {
		return accounts.Invitation{}, accountsError(err)
	}
	return i, nil
}

// RemoveMember locks the organization first, so that two removals cannot each
// leave the other as the last owner.
func (s *Store) RemoveMember(ctx context.Context, organization, uid string) error {
	return accountsError(pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT 1 FROM companies WHERE id = $1 FOR UPDATE", organization); err != nil {
			return err
		}
		var role accounts.Role
		err := tx.QueryRow(ctx, "SELECT role FROM members WHERE company_id = $1 AND uid = $2", organization, uid).Scan(&role)
		if err != nil {
			return err
		}
		if role == accounts.Owner {
			var owners int
			err := tx.QueryRow(ctx, "SELECT count(*) FROM members WHERE company_id = $1 AND role = 'owner'", organization).Scan(&owners)
			if err != nil {
				return err
			}
			if owners == 1 {
				return accounts.ErrLastOwner
			}
		}
		_, err = tx.Exec(ctx, "DELETE FROM members WHERE company_id = $1 AND uid = $2", organization, uid)
		return err
	}))
}

// accountsError maps database errors to the ones of the accounts.
func accountsError(err error) error {
	if err == nil || errors.Is(err, accounts.ErrLastOwner) {
		return err
	}
	switch translated := translate(err); {
	case errors.Is(translated, provider.ErrNotFound):
		return accounts.ErrNotFound
	case errors.Is(translated, provider.ErrExists):
		return accounts.ErrExists
	default:
		return translated
	}
}

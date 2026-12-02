// Package pgstore keeps the provider state in PostgreSQL (the certdb).
package pgstore

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Pitaiya/ms-provider/internal/provider"
)

// Migrations run in the order of their names. A released one is never edited.
//
//go:embed migrations/*.sql
var migrations embed.FS

// lockKey serializes the migration of instances that start together.
const lockKey = 0x70697461 // "pita"

const uniqueViolation = "23505"

// Store implements provider.Store.
type Store struct {
	pool *pgxpool.Pool
}

var _ provider.Store = (*Store)(nil)

// Open connects to the database and applies the pending migrations.
func Open(ctx context.Context, url string) (*Store, error) {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("pgstore: %w", err)
	}
	if err := migrate(ctx, pool); err != nil {
		pool.Close()
		return nil, fmt.Errorf("pgstore: %w", err)
	}
	return &Store{pool: pool}, nil
}

// Close releases the connections.
func (s *Store) Close() {
	s.pool.Close()
}

// migrate applies what is missing in one transaction.
func migrate(ctx context.Context, pool *pgxpool.Pool) error {
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", lockKey); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY)"); err != nil {
			return err
		}
		for _, name := range names {
			tag, err := tx.Exec(ctx, "INSERT INTO schema_migrations (name) VALUES ($1) ON CONFLICT DO NOTHING", name)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				continue
			}
			sql, err := migrations.ReadFile(name)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, string(sql)); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
		return nil
	})
}

func (s *Store) CreateCompany(ctx context.Context, c provider.Company) error {
	_, err := s.pool.Exec(ctx,
		"INSERT INTO companies (id, name, active, created_at) VALUES ($1, $2, $3, $4)",
		c.ID, c.Name, c.Active, c.CreatedAt)
	return translate(err)
}

func (s *Store) Company(ctx context.Context, id string) (provider.Company, error) {
	var c provider.Company
	err := s.pool.QueryRow(ctx, "SELECT id, name, active, created_at FROM companies WHERE id = $1", id).
		Scan(&c.ID, &c.Name, &c.Active, &c.CreatedAt)
	if err != nil {
		return provider.Company{}, translate(err)
	}
	return c, nil
}

func (s *Store) SetCompanyActive(ctx context.Context, id string, active bool) error {
	return s.updateOne(ctx, "UPDATE companies SET active = $2 WHERE id = $1", id, active)
}

func (s *Store) SaveEnrollment(ctx context.Context, e provider.Enrollment) error {
	_, err := s.pool.Exec(ctx,
		"INSERT INTO enrollments (token_hash, company_id, project, expires_at) VALUES ($1, $2, $3, $4)",
		e.TokenHash[:], e.Company, e.Project, e.ExpiresAt)
	return translate(err)
}

// TakeEnrollment deletes and returns in one statement, so only one caller
// gets the row.
func (s *Store) TakeEnrollment(ctx context.Context, tokenHash [32]byte) (provider.Enrollment, error) {
	e := provider.Enrollment{TokenHash: tokenHash}
	err := s.pool.QueryRow(ctx,
		"DELETE FROM enrollments WHERE token_hash = $1 RETURNING company_id, project, expires_at",
		tokenHash[:]).Scan(&e.Company, &e.Project, &e.ExpiresAt)
	if err != nil {
		return provider.Enrollment{}, translate(err)
	}
	return e, nil
}

func (s *Store) SaveInstallation(ctx context.Context, i provider.Installation) error {
	_, err := s.pool.Exec(ctx,
		"INSERT INTO installations (id, company_id, project, api_key_hash, revoked, created_at) VALUES ($1, $2, $3, $4, $5, $6)",
		i.ID, i.Company, i.Project, i.APIKeyHash[:], i.Revoked, i.CreatedAt)
	return translate(err)
}

const selectInstallation = "SELECT id, company_id, project, api_key_hash, revoked, created_at FROM installations "

func scanInstallation(row pgx.CollectableRow) (provider.Installation, error) {
	var i provider.Installation
	var keyHash []byte
	if err := row.Scan(&i.ID, &i.Company, &i.Project, &keyHash, &i.Revoked, &i.CreatedAt); err != nil {
		return provider.Installation{}, err
	}
	if len(keyHash) != len(i.APIKeyHash) {
		return provider.Installation{}, fmt.Errorf("installation %s: the key hash has %d bytes", i.ID, len(keyHash))
	}
	copy(i.APIKeyHash[:], keyHash)
	return i, nil
}

func (s *Store) Installation(ctx context.Context, id string) (provider.Installation, error) {
	rows, err := s.pool.Query(ctx, selectInstallation+"WHERE id = $1", id)
	if err != nil {
		return provider.Installation{}, translate(err)
	}
	i, err := pgx.CollectExactlyOneRow(rows, scanInstallation)
	if err != nil {
		return provider.Installation{}, translate(err)
	}
	return i, nil
}

func (s *Store) Installations(ctx context.Context, company string) ([]provider.Installation, error) {
	rows, err := s.pool.Query(ctx, selectInstallation+"WHERE company_id = $1 ORDER BY created_at, id", company)
	if err != nil {
		return nil, translate(err)
	}
	list, err := pgx.CollectRows(rows, scanInstallation)
	if err != nil {
		return nil, translate(err)
	}
	return list, nil
}

func (s *Store) RevokeInstallation(ctx context.Context, id string) error {
	return s.updateOne(ctx, "UPDATE installations SET revoked = true WHERE id = $1", id)
}

func (s *Store) updateOne(ctx context.Context, sql string, args ...any) error {
	tag, err := s.pool.Exec(ctx, sql, args...)
	if err != nil {
		return translate(err)
	}
	if tag.RowsAffected() == 0 {
		return provider.ErrNotFound
	}
	return nil
}

// translate maps database errors to the ones of the provider.
func translate(err error) error {
	var pg *pgconn.PgError
	switch {
	case err == nil:
		return nil
	case errors.Is(err, pgx.ErrNoRows):
		return provider.ErrNotFound
	case errors.As(err, &pg) && pg.Code == uniqueViolation:
		return provider.ErrExists
	}
	return fmt.Errorf("pgstore: %w", err)
}

package provider

import (
	"context"
	"time"
)

// Company is a registered customer.
type Company struct {
	ID        string
	Name      string
	Active    bool
	CreatedAt time.Time
}

// Enrollment is a one-time permission to install an observer. Only the hash of
// the token is stored.
type Enrollment struct {
	TokenHash [32]byte
	Company   string
	Project   string
	ExpiresAt time.Time
}

// Installation is one enrolled observer.
type Installation struct {
	ID         string
	Company    string
	Project    string
	APIKeyHash [32]byte
	Revoked    bool
	CreatedAt  time.Time
}

// Store keeps the state of the provider. Implementations return ErrNotFound
// and ErrExists, and must be safe for concurrent use.
type Store interface {
	CreateCompany(ctx context.Context, c Company) error
	Company(ctx context.Context, id string) (Company, error)
	SetCompanyActive(ctx context.Context, id string, active bool) error

	SaveEnrollment(ctx context.Context, e Enrollment) error
	// TakeEnrollment returns the enrollment and removes it in one atomic step,
	// so a token cannot be used twice.
	TakeEnrollment(ctx context.Context, tokenHash [32]byte) (Enrollment, error)

	SaveInstallation(ctx context.Context, i Installation) error
	Installation(ctx context.Context, id string) (Installation, error)
	Installations(ctx context.Context, company string) ([]Installation, error)
	RevokeInstallation(ctx context.Context, id string) error
}

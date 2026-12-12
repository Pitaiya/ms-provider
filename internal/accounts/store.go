package accounts

import (
	"context"
	"time"
)

// Role is what a member may do in an organization.
type Role string

const (
	// Owner invites people, installs observers and handles integrations.
	Owner Role = "owner"
	// Member takes part.
	Member Role = "member"
)

// Person is someone who signed in, as the login provider describes them.
type Person struct {
	UID           string
	Email         string
	EmailVerified bool
}

// Organization is a customer: the same record as the company of the observers.
type Organization struct {
	ID        string
	Name      string
	Active    bool
	CreatedAt time.Time
}

// Membership is a person in an organization.
type Membership struct {
	UID      string
	Email    string
	Role     Role
	JoinedAt time.Time
}

// Belonging is an organization as one of its members sees it.
type Belonging struct {
	Organization
	Role Role
}

// Invitation is a one-time permission to join. Only the hash of the token is
// stored.
type Invitation struct {
	TokenHash    [32]byte
	Organization string
	// Email is kept in lower case.
	Email     string
	Role      Role
	ExpiresAt time.Time
	// InvitedBy is the e-mail of who invited.
	InvitedBy string
}

// Store keeps organizations and their people. Implementations return
// ErrNotFound, ErrExists and ErrLastOwner, and must be safe for concurrent use.
type Store interface {
	// CreateOrganization saves the organization and its first member, or neither.
	CreateOrganization(ctx context.Context, o Organization, first Membership) error
	// Organizations lists where a person belongs, by id.
	Organizations(ctx context.Context, uid string) ([]Belonging, error)
	Member(ctx context.Context, organization, uid string) (Membership, error)
	// Members lists the people of an organization, oldest first.
	Members(ctx context.Context, organization string) ([]Membership, error)
	// Organization is one organization, by id.
	Organization(ctx context.Context, id string) (Organization, error)
	SaveInvitation(ctx context.Context, i Invitation) error
	// Invitation reads an invitation without spending it, expired or not.
	Invitation(ctx context.Context, tokenHash [32]byte) (Invitation, error)
	// AcceptInvitation spends the invitation and adds the person with its role,
	// in one atomic step. It is ErrNotFound unless the token exists, was made
	// for the e-mail of the person and has not expired; ErrExists, without
	// spending it, if the person is already a member.
	AcceptInvitation(ctx context.Context, tokenHash [32]byte, person Membership, now time.Time) (Invitation, error)
	// RemoveMember never removes the last owner.
	RemoveMember(ctx context.Context, organization, uid string) error
}

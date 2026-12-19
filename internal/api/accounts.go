package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/Pitaiya/ms-provider/internal/accounts"
	"github.com/Pitaiya/ms-provider/internal/firebase"
)

// Verifier says who the bearer of a login token is. It returns
// firebase.ErrToken for a token that is not acceptable.
type Verifier interface {
	Verify(ctx context.Context, token string) (accounts.Person, error)
}

type people struct {
	service  *accounts.Service
	verifier Verifier
	origins  []string
}

type personHandler func(http.ResponseWriter, *http.Request, accounts.Person)

// Option adds to the routes.
type Option func(chi.Router)

// WithAccounts serves the routes of people. Only the given origins may call
// them from a browser.
func WithAccounts(service *accounts.Service, verifier Verifier, origins []string) Option {
	p := &people{service: service, verifier: verifier, origins: origins}
	return func(r chi.Router) {
		r.Group(func(r chi.Router) {
			r.Use(p.cors)
			routes := map[string]map[string]personHandler{
				"/v1/organizations":                              {"GET": p.organizations, "POST": p.createOrganization},
				"/v1/organizations/{organization}/members":       {"GET": p.members},
				"/v1/organizations/{organization}/members/{uid}": {"DELETE": p.remove},
				"/v1/organizations/{organization}/invitations":   {"POST": p.invite},
				"/v1/invitations/accept":                         {"POST": p.accept},
				"/v1/invitations/{token}":                        {"GET": p.preview},
			}
			for path, methods := range routes {
				for method, h := range methods {
					r.Method(method, path, p.signedIn(h))
				}
				// A preflight carries no token; cors answers it.
				r.Options(path, func(http.ResponseWriter, *http.Request) {})
			}
		})
	}
}

func (p *people) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Origin")
		origin := r.Header.Get("Origin")
		allowed := slices.Contains(p.origins, origin)
		if allowed {
			w.Header().Set("Access-Control-Allow-Origin", origin)
		}
		if r.Method == http.MethodOptions {
			if allowed {
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE")
				w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
				w.Header().Set("Access-Control-Max-Age", "600")
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (p *people) signedIn(h personHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !bearer || token == "" {
			refuse(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		person, err := p.verifier.Verify(r.Context(), token)
		if errors.Is(err, firebase.ErrToken) {
			slog.Info("sign in refused", "reason", err)
			refuse(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if err != nil {
			failPeople(w, err)
			return
		}
		h(w, r, person)
	}
}

func (p *people) organizations(w http.ResponseWriter, r *http.Request, who accounts.Person) {
	list, err := p.service.Organizations(r.Context(), who)
	if err != nil {
		failPeople(w, err)
		return
	}
	type item struct {
		ID     string        `json:"id"`
		Name   string        `json:"name"`
		Active bool          `json:"active"`
		Role   accounts.Role `json:"role"`
	}
	items := make([]item, 0, len(list))
	for _, o := range list {
		items = append(items, item{o.ID, o.Name, o.Active, o.Role})
	}
	reply(w, http.StatusOK, map[string]any{"organizations": items})
}

func (p *people) createOrganization(w http.ResponseWriter, r *http.Request, who accounts.Person) {
	var in struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	body, ok := read(w, r)
	if !ok || !decode(w, body, &in) {
		return
	}
	if err := p.service.CreateOrganization(r.Context(), who, in.ID, in.Name); err != nil {
		failPeople(w, err)
		return
	}
	reply(w, http.StatusCreated, map[string]string{"id": in.ID})
}

func (p *people) members(w http.ResponseWriter, r *http.Request, who accounts.Person) {
	list, err := p.service.Members(r.Context(), who, chi.URLParam(r, "organization"))
	if err != nil {
		failPeople(w, err)
		return
	}
	type item struct {
		UID      string        `json:"uid"`
		Email    string        `json:"email"`
		Role     accounts.Role `json:"role"`
		JoinedAt string        `json:"joined_at"`
	}
	items := make([]item, 0, len(list))
	for _, m := range list {
		items = append(items, item{m.UID, m.Email, m.Role, m.JoinedAt.UTC().Format(time.RFC3339)})
	}
	reply(w, http.StatusOK, map[string]any{"members": items})
}

func (p *people) remove(w http.ResponseWriter, r *http.Request, who accounts.Person) {
	err := p.service.Remove(r.Context(), who, chi.URLParam(r, "organization"), chi.URLParam(r, "uid"))
	if err != nil {
		failPeople(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (p *people) invite(w http.ResponseWriter, r *http.Request, who accounts.Person) {
	var in struct {
		Email string        `json:"email"`
		Role  accounts.Role `json:"role"`
	}
	body, ok := read(w, r)
	if !ok || !decode(w, body, &in) {
		return
	}
	token, expires, err := p.service.Invite(r.Context(), who, chi.URLParam(r, "organization"), in.Email, in.Role)
	if err != nil {
		failPeople(w, err)
		return
	}
	reply(w, http.StatusCreated, map[string]string{
		"invitation_token": token,
		"expires_at":       expires.UTC().Format(time.RFC3339),
	})
}

func (p *people) accept(w http.ResponseWriter, r *http.Request, who accounts.Person) {
	var in struct {
		InvitationToken string `json:"invitation_token"`
	}
	body, ok := read(w, r)
	if !ok || !decode(w, body, &in) {
		return
	}
	organization, err := p.service.Accept(r.Context(), who, in.InvitationToken)
	if err != nil {
		failPeople(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]string{"organization_id": organization})
}

func (p *people) preview(w http.ResponseWriter, r *http.Request, who accounts.Person) {
	v, err := p.service.Preview(r.Context(), who, chi.URLParam(r, "token"))
	if err != nil {
		failPeople(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{
		"organization": map[string]string{"id": v.Organization.ID, "name": v.Organization.Name},
		"role":         v.Role,
		"invited_by":   v.InvitedBy,
		"members":      v.Members,
		"expires_at":   v.ExpiresAt.UTC().Format(time.RFC3339),
	})
}

func failPeople(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, accounts.ErrInvalid):
		refuse(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, accounts.ErrForbidden):
		refuse(w, http.StatusForbidden, "forbidden")
	case errors.Is(err, accounts.ErrInvitation):
		refuse(w, http.StatusForbidden, "invitation refused")
	case errors.Is(err, accounts.ErrNotFound):
		refuse(w, http.StatusNotFound, "not found")
	case errors.Is(err, accounts.ErrExists):
		refuse(w, http.StatusConflict, "already exists")
	case errors.Is(err, accounts.ErrExpired):
		refuse(w, http.StatusConflict, "invitation expired")
	case errors.Is(err, accounts.ErrLastOwner):
		refuse(w, http.StatusConflict, "the last owner cannot be removed")
	default:
		fail(w, err)
	}
}

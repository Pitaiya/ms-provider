// Package api is the HTTP interface of the ms-provider.
package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/Pitaiya/ms-provider/internal/ca"
	"github.com/Pitaiya/ms-provider/internal/provider"
	"github.com/Pitaiya/ms-provider/internal/signing"
)

// Audience is the name a request must be signed for to be accepted here.
const Audience = "ms-provider"

const (
	schemaVersion = 1
	maxBody       = 64 << 10
	minToken      = 16
)

type handler struct {
	service *provider.Service
	admin   string
}

// New returns the HTTP handler. With an empty adminToken every admin route
// answers 401.
func New(service *provider.Service, adminToken string, options ...Option) http.Handler {
	h := &handler{service: service, admin: adminToken}
	r := chi.NewRouter()
	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	r.Post("/v1/enrollments", h.enroll)
	r.Post("/v1/renewals", h.renew)
	for _, option := range options {
		option(r)
	}
	r.Route("/admin/v1", func(r chi.Router) {
		r.Use(h.requireAdmin)
		r.Post("/companies", h.createCompany)
		r.Post("/companies/{company}/activate", h.setActive(true))
		r.Post("/companies/{company}/deactivate", h.setActive(false))
		r.Post("/companies/{company}/enrollment-tokens", h.createToken)
		r.Get("/companies/{company}/installations", h.listInstallations)
		r.Post("/installations/{installation}/revoke", h.revoke)
	})
	return r
}

type credentials struct {
	SchemaVersion int    `json:"schema_version"`
	Certificate   string `json:"certificate"`
	Chain         string `json:"chain"`
	ExpiresAt     string `json:"expires_at"`
	RenewAfter    string `json:"renew_after"`
	APIKey        string `json:"api_key,omitempty"`
}

func credentialsOf(c provider.Credentials) credentials {
	return credentials{
		SchemaVersion: schemaVersion,
		Certificate:   c.Certificate,
		Chain:         c.Chain,
		ExpiresAt:     c.ExpiresAt.UTC().Format(time.RFC3339),
		RenewAfter:    c.RenewAfter.UTC().Format(time.RFC3339),
		APIKey:        c.APIKey,
	}
}

func (h *handler) enroll(w http.ResponseWriter, r *http.Request) {
	var in struct {
		SchemaVersion   int    `json:"schema_version"`
		EnrollmentToken string `json:"enrollment_token"`
		CSR             string `json:"csr"`
		ObserverVersion string `json:"observer_version"`
		Cluster         string `json:"cluster"`
	}
	body, ok := read(w, r)
	if !ok || !decode(w, body, &in) {
		return
	}
	if in.SchemaVersion != schemaVersion || len(in.EnrollmentToken) < minToken || in.ObserverVersion == "" {
		refuse(w, http.StatusBadRequest, "invalid enrollment request")
		return
	}
	creds, err := h.service.Enroll(r.Context(), in.EnrollmentToken, in.CSR)
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusCreated, credentialsOf(creds))
}

func (h *handler) renew(w http.ResponseWriter, r *http.Request) {
	body, ok := read(w, r)
	if !ok {
		return
	}
	// Authenticate before reading anything from the body.
	parsed, err := signing.Parse(r.Header)
	if err != nil {
		fail(w, errors.Join(provider.ErrUnauthorized, err))
		return
	}
	caller, err := h.service.Authenticate(r.Context(), parsed, signing.Message{
		Audience: Audience, Method: r.Method, Target: r.URL.RequestURI(), Body: body,
	})
	if err != nil {
		fail(w, err)
		return
	}
	var in struct {
		SchemaVersion int    `json:"schema_version"`
		CSR           string `json:"csr"`
	}
	if !decode(w, body, &in) {
		return
	}
	if in.SchemaVersion != schemaVersion {
		refuse(w, http.StatusBadRequest, "invalid renewal request")
		return
	}
	creds, err := h.service.Renew(r.Context(), caller, in.CSR)
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, credentialsOf(creds))
}

func (h *handler) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		given, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		a, b := sha256.Sum256([]byte(given)), sha256.Sum256([]byte(h.admin))
		if h.admin == "" || !bearer || subtle.ConstantTimeCompare(a[:], b[:]) != 1 {
			refuse(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (h *handler) createCompany(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	body, ok := read(w, r)
	if !ok || !decode(w, body, &in) {
		return
	}
	if err := h.service.CreateCompany(r.Context(), in.ID, in.Name); err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusCreated, map[string]string{"id": in.ID})
}

func (h *handler) setActive(active bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := h.service.SetCompanyActive(r.Context(), chi.URLParam(r, "company"), active); err != nil {
			fail(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func (h *handler) createToken(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Project string `json:"project"`
	}
	body, ok := read(w, r)
	if !ok || !decode(w, body, &in) {
		return
	}
	token, expires, err := h.service.CreateEnrollmentToken(r.Context(), chi.URLParam(r, "company"), in.Project)
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusCreated, map[string]string{
		"enrollment_token": token,
		"expires_at":       expires.UTC().Format(time.RFC3339),
	})
}

func (h *handler) listInstallations(w http.ResponseWriter, r *http.Request) {
	list, err := h.service.Installations(r.Context(), chi.URLParam(r, "company"))
	if err != nil {
		fail(w, err)
		return
	}
	type item struct {
		ID        string `json:"id"`
		Project   string `json:"project"`
		Revoked   bool   `json:"revoked"`
		CreatedAt string `json:"created_at"`
	}
	items := make([]item, 0, len(list))
	for _, i := range list {
		items = append(items, item{i.ID, i.Project, i.Revoked, i.CreatedAt.UTC().Format(time.RFC3339)})
	}
	reply(w, http.StatusOK, map[string]any{"installations": items})
}

func (h *handler) revoke(w http.ResponseWriter, r *http.Request) {
	if err := h.service.RevokeInstallation(r.Context(), chi.URLParam(r, "installation")); err != nil {
		fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func read(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		refuse(w, http.StatusRequestEntityTooLarge, "the body is too large")
	case err != nil:
		refuse(w, http.StatusBadRequest, "the body cannot be read")
	default:
		return body, true
	}
	return nil, false
}

// decode reads exactly one JSON object with only known fields.
func decode(w http.ResponseWriter, body []byte, into any) bool {
	d := json.NewDecoder(strings.NewReader(string(body)))
	d.DisallowUnknownFields()
	if d.Decode(into) != nil || d.Decode(&struct{}{}) != io.EOF {
		refuse(w, http.StatusBadRequest, "invalid JSON body")
		return false
	}
	return true
}

// fail maps an error to a response. Authentication and enrollment failures do
// not say why; the reason goes to the log.
func fail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, provider.ErrUnauthorized):
		slog.Info("request refused", "reason", err)
		refuse(w, http.StatusUnauthorized, "unauthorized")
	case errors.Is(err, provider.ErrEnrollment):
		refuse(w, http.StatusForbidden, "enrollment refused")
	case errors.Is(err, ca.ErrRequest), errors.Is(err, provider.ErrInvalid):
		refuse(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, provider.ErrNotFound):
		refuse(w, http.StatusNotFound, "not found")
	case errors.Is(err, provider.ErrExists):
		refuse(w, http.StatusConflict, "already exists")
	default:
		slog.Error("request failed", "error", err)
		refuse(w, http.StatusInternalServerError, "internal error")
	}
}

func refuse(w http.ResponseWriter, status int, message string) {
	reply(w, status, map[string]string{"error": message})
}

func reply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		slog.Error("cannot write the response", "error", err)
	}
}

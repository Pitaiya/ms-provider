package main

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNewCAWritesAUsableAuthorityOnce(t *testing.T) {
	dir := t.TempDir()
	if err := newCA(dir, time.Now()); err != nil {
		t.Fatal(err)
	}
	cert, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"PITAIYA_CA_CERT":     string(cert),
		"PITAIYA_CA_KEY":      string(key),
		"PITAIYA_ADMIN_TOKEN": strings.Repeat("a", 32),
		"PITAIYA_STORE":       "memory",
	}
	_, closeStore, err := build(context.Background(), func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	closeStore()
	if err := newCA(dir, time.Now()); err == nil {
		t.Fatal("overwrote an authority")
	}
}

func TestBuildRefusesAnIncompleteConfiguration(t *testing.T) {
	dir := t.TempDir()
	if err := newCA(dir, time.Now()); err != nil {
		t.Fatal(err)
	}
	cert, _ := os.ReadFile(filepath.Join(dir, "ca.crt"))
	key, _ := os.ReadFile(filepath.Join(dir, "ca.key"))
	good := map[string]string{
		"PITAIYA_CA_CERT":     string(cert),
		"PITAIYA_CA_KEY":      string(key),
		"PITAIYA_ADMIN_TOKEN": strings.Repeat("a", 32),
		"PITAIYA_STORE":       "memory",
	}
	for name, change := range map[string][2]string{
		"no certificate":    {"PITAIYA_CA_CERT", ""},
		"no key":            {"PITAIYA_CA_KEY", ""},
		"short admin token": {"PITAIYA_ADMIN_TOKEN", "short"},
		"store not chosen":  {"PITAIYA_STORE", ""},
		"unknown store":     {"PITAIYA_STORE", "sqlite"},
		"memory and a url":  {"DATABASE_URL", "postgres://localhost/x"},
	} {
		env := func(k string) string {
			if k == change[0] {
				return change[1]
			}
			return good[k]
		}
		if _, _, err := build(context.Background(), env); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}

func TestBuildUsesTheDatabaseWhenItsURLIsSet(t *testing.T) {
	dir := t.TempDir()
	if err := newCA(dir, time.Now()); err != nil {
		t.Fatal(err)
	}
	cert, _ := os.ReadFile(filepath.Join(dir, "ca.crt"))
	key, _ := os.ReadFile(filepath.Join(dir, "ca.key"))
	env := map[string]string{
		"PITAIYA_CA_CERT":     string(cert),
		"PITAIYA_CA_KEY":      string(key),
		"PITAIYA_ADMIN_TOKEN": strings.Repeat("a", 32),
		"DATABASE_URL":        "postgres://nobody@127.0.0.1:1/none?connect_timeout=1",
	}
	_, _, err := build(context.Background(), func(k string) string { return env[k] })
	if err == nil || !strings.Contains(err.Error(), "DATABASE_URL") {
		t.Fatalf("got %v", err)
	}
}

func TestAccountsAreServedOnlyWithALoginProject(t *testing.T) {
	dir := t.TempDir()
	if err := newCA(dir, time.Now()); err != nil {
		t.Fatal(err)
	}
	cert, _ := os.ReadFile(filepath.Join(dir, "ca.crt"))
	key, _ := os.ReadFile(filepath.Join(dir, "ca.key"))
	env := map[string]string{
		"PITAIYA_CA_CERT":     string(cert),
		"PITAIYA_CA_KEY":      string(key),
		"PITAIYA_ADMIN_TOKEN": strings.Repeat("a", 32),
		"PITAIYA_STORE":       "memory",
	}
	status := func() int {
		t.Helper()
		handler, closeStore, err := build(context.Background(), func(k string) string { return env[k] })
		if err != nil {
			t.Fatal(err)
		}
		defer closeStore()
		w := httptest.NewRecorder()
		r := httptest.NewRequest("OPTIONS", "/v1/organizations", nil)
		r.Header.Set("Origin", "http://localhost:5173")
		handler.ServeHTTP(w, r)
		if w.Code == 204 && w.Header().Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
			t.Fatal("origin not allowed")
		}
		return w.Code
	}
	if got := status(); got != 404 {
		t.Fatal(got)
	}
	env["PITAIYA_FIREBASE_PROJECT"] = "demo"
	env["PITAIYA_WEB_ORIGINS"] = "https://app.example, http://localhost:5173"
	if got := status(); got != 204 {
		t.Fatal(got)
	}
	env["PITAIYA_WEB_ORIGINS"] = "*"
	if _, _, err := build(context.Background(), func(k string) string { return env[k] }); err == nil {
		t.Fatal("any origin accepted")
	}
}

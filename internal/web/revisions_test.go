package web_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/imzyb/MiGate/internal/db"
	"github.com/imzyb/MiGate/internal/web"
)

func TestHealthCenterAndRevisionHistoryAPI(t *testing.T) {
	store, err := db.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	revision, err := store.CreateConfigRevision(context.Background(), db.CreateConfigRevisionParams{Reason: "test apply", Source: "manual", Cores: []string{db.CoreXray}})
	if err != nil {
		t.Fatalf("create revision: %v", err)
	}
	if err := store.UpdateConfigRevision(context.Background(), revision.ID, "applied", ""); err != nil {
		t.Fatalf("apply revision: %v", err)
	}
	router := web.NewRouter(web.WithStore(store), web.WithAutoCoreApply(false))
	health := httptest.NewRecorder()
	router.ServeHTTP(health, httptest.NewRequest(http.MethodGet, "/api/health-center", nil))
	if health.Code != http.StatusOK || !strings.Contains(health.Body.String(), "overall_status") || !strings.Contains(health.Body.String(), "recent_revisions") {
		t.Fatalf("unexpected health response %d: %s", health.Code, health.Body.String())
	}
	history := httptest.NewRecorder()
	router.ServeHTTP(history, httptest.NewRequest(http.MethodGet, "/api/config-revisions", nil))
	if history.Code != http.StatusOK || !strings.Contains(history.Body.String(), "test apply") {
		t.Fatalf("unexpected revision response %d: %s", history.Code, history.Body.String())
	}
	missingConfirmation := httptest.NewRecorder()
	router.ServeHTTP(missingConfirmation, httptest.NewRequest(http.MethodPost, "/api/config-revisions/1/rollback", bytes.NewBufferString(`{}`)))
	if missingConfirmation.Code != http.StatusForbidden || !strings.Contains(missingConfirmation.Body.String(), "confirmation_required") {
		t.Fatalf("rollback without confirmation should be rejected, got %d: %s", missingConfirmation.Code, missingConfirmation.Body.String())
	}
}

func TestHealthCenterActionsRejectUnknownCoreActionAndUnconfirmedApply(t *testing.T) {
	store, err := db.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	router := web.NewRouter(web.WithStore(store), web.WithAutoCoreApply(false))
	for _, item := range []struct {
		body   string
		status int
		code   string
	}{
		{`{"core":"unknown","action":"validate"}`, http.StatusBadRequest, "unknown_core"},
		{`{"core":"xray","action":"delete"}`, http.StatusBadRequest, "unknown_action"},
		{`{"core":"xray","action":"apply","confirm":false}`, http.StatusForbidden, "confirmation_required"},
	} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/api/health-center/actions", bytes.NewBufferString(item.body)))
		if response.Code != item.status || !strings.Contains(response.Body.String(), item.code) {
			t.Fatalf("unexpected action response for %s, got %d: %s", item.body, response.Code, response.Body.String())
		}
	}
}

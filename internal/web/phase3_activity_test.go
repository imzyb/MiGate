package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/imzyb/MiGate/internal/db"
)

func TestActivityHandlerPaginatesAndFiltersSources(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.CreateMaintenanceOperation(ctx, db.MaintenanceOperationParams{Type: "backup.create", Status: "running", Stage: "creating"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateAuditEvent(ctx, db.AuditEventParams{Action: "auth.login", Outcome: "failed"}); err != nil {
		t.Fatal(err)
	}
	revision, err := store.CreateConfigRevision(ctx, db.CreateConfigRevisionParams{Reason: "manual", Source: "manual", Cores: []string{db.CoreXray}})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateConfigRevision(ctx, revision.ID, "rolled_back", "test"); err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodGet, "/api/activity?filter=failed&page=1&page_size=1", nil)
	response := httptest.NewRecorder()
	activityHandler(&routerConfig{store: store}).ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	items, _ := payload["items"].([]any)
	total := int(payload["total"].(float64))
	pageSize := int(payload["page_size"].(float64))
	if payload["page"] != float64(1) || pageSize != 25 || total != 2 || int(payload["total_pages"].(float64)) != 1 || len(items) != 2 {
		t.Fatalf("unexpected activity page: %+v", payload)
	}
	for _, raw := range items {
		item := raw.(map[string]any)
		if item["kind"] != "audit" && item["kind"] != "config" {
			t.Fatalf("failed filter returned %q", item["kind"])
		}
	}
}

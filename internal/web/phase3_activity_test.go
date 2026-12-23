package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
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

func TestActivityHandlerSeparatesTrackedResultsFromAuditReceipts(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	revision, err := store.CreateConfigRevision(ctx, db.CreateConfigRevisionParams{Source: "manual", Cores: []string{db.CoreXray}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateMaintenanceOperation(ctx, db.MaintenanceOperationParams{Type: "core.apply", Status: "running", RelatedRevisionID: revision.ID}); err != nil {
		t.Fatal(err)
	}
	receipt, err := store.CreateAuditEvent(ctx, db.AuditEventParams{Action: "post /api/xray/apply", Outcome: "accepted"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateAuditEvent(ctx, db.AuditEventParams{Action: "post /api/xray/apply", Outcome: "failed"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateAuditEvent(ctx, db.AuditEventParams{Action: "post /api/outbounds/import/preview", Outcome: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	cfg := &routerConfig{store: store}
	for filter, want := range map[string]int{"all": 2, "task": 1, "config": 1, "audit": 3, "running": 1, "failed": 1} {
		request := httptest.NewRequest(http.MethodGet, "/api/activity?filter="+filter, nil)
		response := httptest.NewRecorder()
		activityHandler(cfg).ServeHTTP(response, request)
		var payload db.ActivityPage
		if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
			t.Fatal(err)
		}
		if response.Code != http.StatusOK || payload.Total != want || len(payload.Items) != want {
			t.Fatalf("filter=%s status=%d body=%s", filter, response.Code, response.Body.String())
		}
	}

	request := httptest.NewRequest(http.MethodGet, "/api/audit-events?id="+strconv.FormatInt(receipt.ID, 10), nil)
	response := httptest.NewRecorder()
	auditEventsHandler(cfg).ServeHTTP(response, request)
	var audit db.AuditEvent
	if err := json.Unmarshal(response.Body.Bytes(), &audit); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || audit.ID != receipt.ID || audit.Outcome != "accepted" {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestActivityHandlerCountsAndClampsFilteredPages(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for i := 0; i < 12; i++ {
		if _, err := store.CreateAuditEvent(ctx, db.AuditEventParams{Action: "auth.login", Outcome: "failed"}); err != nil {
			t.Fatal(err)
		}
	}
	request := httptest.NewRequest(http.MethodGet, "/api/activity?filter=failed&page=9&page_size=10", nil)
	response := httptest.NewRecorder()
	activityHandler(&routerConfig{store: store}).ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var payload db.ActivityPage
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Total != 12 || payload.TotalPages != 2 || payload.Page != 2 || len(payload.Items) != 2 || payload.Items[0].ID != 2 || payload.Items[1].ID != 1 {
		t.Fatalf("unexpected final activity page: %s", response.Body.String())
	}
}

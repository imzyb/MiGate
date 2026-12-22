package web

import (
	"context"
	"encoding/csv"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/imzyb/MiGate/internal/db"
)

type activityItem struct {
	kind      string
	id        int64
	createdAt string
	status    string
	item      any
}

func activityHandler(cfg *routerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			methodNotAllowed(w)
			return
		}
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if page < 1 {
			page = 1
		}
		pageSize, _ := strconv.Atoi(r.URL.Query().Get("page_size"))
		if pageSize != 10 && pageSize != 25 && pageSize != 50 && pageSize != 100 {
			pageSize = 25
		}
		filter := r.URL.Query().Get("filter")
		if filter != "" && filter != "all" && filter != "running" && filter != "failed" && filter != "config" && filter != "audit" {
			writeJSONError(w, http.StatusBadRequest, "invalid_activity_filter")
			return
		}
		store, ok := phase3StoreFor(cfg)
		if !ok {
			writeJSON(w, http.StatusOK, map[string]any{"items": []any{}, "page": page, "page_size": pageSize, "total": 0, "total_pages": 0})
			return
		}
		operations, err := store.ListMaintenanceOperations(r.Context(), maxActivityOperations)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "list_operations_failed")
			return
		}
		auditEvents, err := store.ListAuditEvents(r.Context(), maxActivityAuditEvents)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "list_audit_events_failed")
			return
		}
		items := make([]activityItem, 0, len(operations)+len(auditEvents)+100)
		for _, item := range operations {
			items = append(items, activityItem{kind: "task", id: item.ID, createdAt: item.CreatedAt, status: item.Status, item: item})
		}
		for _, item := range auditEvents {
			items = append(items, activityItem{kind: "audit", id: item.ID, createdAt: item.CreatedAt, status: item.Outcome, item: item})
		}
		if revisions, ok := cfg.store.(revisionStore); ok {
			configRevisions, err := revisions.ListConfigRevisions(r.Context(), 100)
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, "list_revisions_failed")
				return
			}
			for _, item := range configRevisions {
				items = append(items, activityItem{kind: "config", id: item.ID, createdAt: item.CreatedAt, status: item.Status, item: item})
			}
		}
		items = filterActivityItems(items, filter)
		sort.SliceStable(items, func(i, j int) bool {
			if items[i].createdAt != items[j].createdAt {
				return items[i].createdAt > items[j].createdAt
			}
			if items[i].id != items[j].id {
				return items[i].id > items[j].id
			}
			return items[i].kind < items[j].kind
		})
		total := len(items)
		totalPages := (total + pageSize - 1) / pageSize
		if totalPages == 0 {
			page = 1
		} else if page > totalPages {
			page = totalPages
		}
		start := (page - 1) * pageSize
		end := start + pageSize
		if start > total {
			start = total
		}
		if end > total {
			end = total
		}
		pageItems := make([]map[string]any, 0, end-start)
		for _, item := range items[start:end] {
			pageItems = append(pageItems, map[string]any{"kind": item.kind, "id": item.id, "created_at": item.createdAt, "status": item.status, "item": item.item})
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": pageItems, "page": page, "page_size": pageSize, "total": total, "total_pages": totalPages})
	}
}

const (
	maxActivityOperations  = 1000
	maxActivityAuditEvents = 5000
)

func filterActivityItems(items []activityItem, filter string) []activityItem {
	if filter == "" || filter == "all" {
		return items
	}
	filtered := make([]activityItem, 0, len(items))
	for _, item := range items {
		if (filter == "config" && item.kind == "config") || (filter == "audit" && item.kind == "audit") ||
			(filter == "running" && item.kind != "audit" && (item.status == "queued" || item.status == "running" || item.status == "created" || item.status == "applying" || item.status == "rolling_back" || item.status == "retrying" || item.status == "pending")) ||
			(filter == "failed" && (item.status == "failed" || item.status == "interrupted" || item.status == "rollback_failed" || item.status == "rolled_back" || item.status == "failure" || item.status == "rejected" || item.status == "error" || item.status == "denied")) {
			filtered = append(filtered, item)
		}
	}
	return filtered
}

func operationsHandler(cfg *routerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			methodNotAllowed(w)
			return
		}
		s, ok := phase3StoreFor(cfg)
		if !ok {
			writeJSON(w, 200, []db.MaintenanceOperation{})
			return
		}
		items, err := s.ListMaintenanceOperations(r.Context(), 100)
		if err != nil {
			writeJSONError(w, 500, "list_operations_failed")
			return
		}
		writeJSON(w, 200, items)
	}
}
func operationHandler(cfg *routerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			operationActionHandler(cfg).ServeHTTP(w, r)
			return
		}
		if r.Method != http.MethodGet {
			methodNotAllowed(w)
			return
		}
		id, err := strconv.ParseInt(strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/operations/"), "/"), 10, 64)
		if err != nil {
			writeJSONError(w, 400, "invalid_operation_id")
			return
		}
		s, ok := phase3StoreFor(cfg)
		if !ok {
			writeJSONError(w, 503, "operation_store_unavailable")
			return
		}
		item, err := s.GetMaintenanceOperation(r.Context(), id)
		if err != nil {
			writeJSONError(w, 404, "operation_not_found")
			return
		}
		writeJSON(w, 200, item)
	}
}

func operationActionHandler(cfg *routerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/operations/"), "/"), "/")
		if len(parts) != 2 {
			writeJSONError(w, 404, "operation_action_not_found")
			return
		}
		id, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil {
			writeJSONError(w, 400, "invalid_operation_id")
			return
		}
		if _, ok := decodeCoreActionPayload(w, r); !ok {
			return
		}
		store, ok := phase3StoreFor(cfg)
		if !ok {
			writeJSONError(w, 503, "operation_store_unavailable")
			return
		}
		operation, err := store.GetMaintenanceOperation(r.Context(), id)
		if err != nil {
			writeJSONError(w, 404, "operation_not_found")
			return
		}
		switch parts[1] {
		case "cancel":
			if operation.Type == "backup.restore" {
				writeJSONError(w, 409, "operation_not_cancellable")
				return
			}
			cfg.operationMu.Lock()
			cancel := cfg.operationCancels[id]
			cfg.operationMu.Unlock()
			if cancel == nil {
				writeJSONError(w, 409, "operation_not_cancellable")
				return
			}
			cancel()
			writeJSON(w, 202, map[string]any{"status": "cancelling", "operation_id": id})
		case "retry":
			if operation.Status != "failed" && operation.Status != "interrupted" {
				writeJSONError(w, 409, "operation_not_retryable")
				return
			}
			if operation.Type != "backup.create" && operation.Type != "subscription.refresh" && operation.Type != "backup.restore" {
				writeJSONError(w, 409, "operation_retry_unsupported")
				return
			}
			retry, err := store.CreateMaintenanceOperation(r.Context(), db.MaintenanceOperationParams{Type: operation.Type, Target: operation.Target, RequestedBy: cfg.authUsername, Status: "queued", Stage: "retrying", RetryCount: operation.RetryCount + 1})
			if err != nil {
				writeJSONError(w, 500, "create_operation_failed")
				return
			}
			startTrackedOperation(cfg, retry.ID, func(ctx context.Context) {
				if operation.Type == "backup.create" {
					runBackupOperation(ctx, cfg, retry.ID)
					return
				}
				if operation.Type == "backup.restore" {
					artifacts, err := store.ListBackupArtifacts(ctx)
					if err != nil {
						_ = store.UpdateMaintenanceOperation(context.Background(), retry.ID, "failed", "retrying", 0, err.Error(), "backup_not_found")
						return
					}
					for _, artifact := range artifacts {
						if artifact.Name == operation.Target {
							_, path, err := store.GetBackupArtifact(ctx, artifact.ID)
							if err == nil {
								runRestoreOperation(ctx, cfg, retry.ID, path)
								return
							}
						}
					}
					_ = store.UpdateMaintenanceOperation(context.Background(), retry.ID, "failed", "retrying", 0, "backup artifact not found", "backup_not_found")
					return
				}
				id, err := strconv.ParseInt(operation.Target, 10, 64)
				if err != nil {
					_ = store.UpdateMaintenanceOperation(context.Background(), retry.ID, "failed", "retrying", 0, err.Error(), "invalid_subscription_id")
					return
				}
				status, payload := runOneOutboundSubscriptionRefresh(ctx, cfg, id)
				resultStatus, code := "succeeded", ""
				if status >= 400 {
					resultStatus, code = "failed", "subscription_refresh_failed"
				}
				detail, _ := payload["detail"].(string)
				_ = store.UpdateMaintenanceOperation(context.Background(), retry.ID, resultStatus, "completed", 100, detail, code)
			})
			writeJSON(w, 202, map[string]any{"status": "accepted", "operation_id": retry.ID})
		default:
			writeJSONError(w, 400, "unknown_operation_action")
		}
	}
}

func startTrackedOperation(cfg *routerConfig, id int64, work func(context.Context)) {
	cfg.operationMu.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	cfg.operationCancels[id] = cancel
	cfg.operationMu.Unlock()
	go func() {
		defer func() { cfg.operationMu.Lock(); delete(cfg.operationCancels, id); cfg.operationMu.Unlock(); cancel() }()
		if store, ok := phase3StoreFor(cfg); ok {
			_ = store.UpdateMaintenanceOperation(ctx, id, "running", "starting", 0, "", "")
		}
		work(ctx)
		if ctx.Err() != nil {
			if store, ok := phase3StoreFor(cfg); ok {
				operation, err := store.GetMaintenanceOperation(context.Background(), id)
				if err == nil && (operation.Status == "queued" || operation.Status == "running") {
					_ = store.UpdateMaintenanceOperation(context.Background(), id, "cancelled", "cancelled", operation.Progress, "operation cancelled", "operation_cancelled")
				}
			}
		}
	}()
}
func auditEventsHandler(cfg *routerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			methodNotAllowed(w)
			return
		}
		s, ok := phase3StoreFor(cfg)
		if !ok {
			writeJSON(w, 200, []db.AuditEvent{})
			return
		}
		items, err := s.ListAuditEvents(r.Context(), 100)
		if err != nil {
			writeJSONError(w, 500, "list_audit_events_failed")
			return
		}
		writeJSON(w, 200, items)
	}
}

func auditEventExportHandler(cfg *routerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			methodNotAllowed(w)
			return
		}
		store, ok := phase3StoreFor(cfg)
		if !ok {
			writeJSONError(w, 503, "audit_store_unavailable")
			return
		}
		limit := 500
		if r.URL.Query().Get("all") == "true" {
			limit = maxActivityAuditEvents
		}
		items, err := store.ListAuditEvents(r.Context(), limit)
		if err != nil {
			writeJSONError(w, 500, "list_audit_events_failed")
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="migate-audit-events.csv"`)
		writer := csv.NewWriter(w)
		_ = writer.Write([]string{"id", "actor", "action", "target", "outcome", "request_id", "error_code", "detail", "created_at"})
		for _, item := range items {
			_ = writer.Write([]string{strconv.FormatInt(item.ID, 10), auditCSVField(item.Actor), auditCSVField(item.Action), auditCSVField(item.Target), auditCSVField(item.Outcome), auditCSVField(item.RequestID), auditCSVField(item.ErrorCode), auditCSVField(item.Detail), auditCSVField(item.CreatedAt)})
		}
		writer.Flush()
	}
}
func auditCSVField(value string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed != "" && strings.ContainsRune("=+-@", rune(trimmed[0])) {
		return "'" + value
	}
	return value
}

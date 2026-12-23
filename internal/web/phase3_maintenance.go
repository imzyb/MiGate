package web

import (
	"context"
	"database/sql"
	"encoding/csv"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/imzyb/MiGate/internal/db"
)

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
		if filter != "" && filter != "all" && filter != "running" && filter != "failed" && filter != "task" && filter != "config" && filter != "audit" {
			writeJSONError(w, http.StatusBadRequest, "invalid_activity_filter")
			return
		}
		store, ok := cfg.store.(interface {
			ListActivity(context.Context, string, int, int) (db.ActivityPage, error)
		})
		if !ok {
			writeJSONError(w, http.StatusServiceUnavailable, "activity_store_unavailable")
			return
		}
		result, err := store.ListActivity(r.Context(), filter, page, pageSize)
		if err != nil {
			log.Printf("activity: list records: %v", err)
			writeJSONError(w, http.StatusInternalServerError, "list_activity_failed")
			return
		}
		writeJSON(w, http.StatusOK, result)
	}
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
		if errors.Is(err, sql.ErrNoRows) {
			writeJSONError(w, 404, "operation_not_found")
			return
		}
		if err != nil {
			writeJSONError(w, 500, "get_operation_failed")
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
		if value := r.URL.Query().Get("id"); value != "" {
			id, err := strconv.ParseInt(value, 10, 64)
			if err != nil || id < 1 {
				writeJSONError(w, 400, "invalid_id")
				return
			}
			store, ok := cfg.store.(interface {
				GetAuditEvent(context.Context, int64) (db.AuditEvent, error)
			})
			if !ok {
				writeJSONError(w, 503, "audit_store_unavailable")
				return
			}
			item, err := store.GetAuditEvent(r.Context(), id)
			if errors.Is(err, sql.ErrNoRows) {
				writeJSONError(w, 404, "audit_event_not_found")
				return
			}
			if err != nil {
				writeJSONError(w, 500, "get_audit_event_failed")
				return
			}
			writeJSON(w, 200, item)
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
			limit = db.MaxAuditEventRetention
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

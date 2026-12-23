package web

import (
	"context"
	"net/http"
	"time"

	"github.com/imzyb/MiGate/internal/db"
	updatesvc "github.com/imzyb/MiGate/internal/service/update"
)

const defaultUpdateCheckURL = updatesvc.DefaultCheckURL

func versionHandler(version string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			methodNotAllowed(w)
			return
		}
		if version == "" {
			version = "dev"
		}
		writeJSON(w, http.StatusOK, map[string]string{"version": version})
	}
}

func updateCheckHandler(cfg *routerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			methodNotAllowed(w)
			return
		}
		result, err := updateService(cfg.version, cfg.updateCheckURL, cfg.updateStatusPath).Check(r.Context(), cfg.version)
		if err != nil {
			writeServiceError(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, result)
	}
}

func updateStatusHandler(cfg *routerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			methodNotAllowed(w)
			return
		}
		writeJSON(w, http.StatusOK, updateService("", "", cfg.updateStatusPath).Status())
	}
}

func updateLogsHandler(cfg *routerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			methodNotAllowed(w)
			return
		}
		writeJSON(w, http.StatusOK, updateService("", "", cfg.updateStatusPath).Logs(r.URL.Query().Get("lines")))
	}
}

func updateHandler(cfg *routerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			methodNotAllowed(w)
			return
		}
		if _, ok := decodeCoreActionPayload(w, r); !ok {
			return
		}
		service := updateService(cfg.version, cfg.updateCheckURL, "")
		check, err := service.Check(r.Context(), cfg.version)
		if err != nil {
			writeServiceError(w, http.StatusBadGateway, err)
			return
		}
		if !check.UpdateAvailable {
			message := check.Message
			if message == "" {
				message = "当前版本不可执行默认 latest 升级"
			}
			WriteError(w, http.StatusConflict, APIError{
				Code:    "update_not_available",
				Message: message,
				Fields:  map[string]interface{}{"status": check.Status},
			}, nil)
			return
		}
		response, status, started, err := service.Start(r.Context(), cfg.version)
		if err != nil {
			writeServiceError(w, http.StatusServiceUnavailable, err)
			return
		}
		if !started {
			writeJSON(w, http.StatusConflict, status)
			return
		}
		operationID := int64(0)
		if store, ok := phase3StoreFor(cfg); ok {
			if operation, err := store.CreateMaintenanceOperation(r.Context(), db.MaintenanceOperationParams{Type: "system.update", Target: cfg.version, RequestedBy: cfg.authUsername, Status: "running", Stage: "updating"}); err == nil {
				go monitorUpdateOperation(context.Background(), cfg, operation.ID)
				operationID = operation.ID
			}
		}
		responsePayload := map[string]any{"status": response.Status, "command": response.Command, "message": response.Message}
		if operationID > 0 {
			responsePayload["operation_id"] = operationID
		}
		writeJSON(w, http.StatusOK, responsePayload)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}
}

func monitorUpdateOperation(ctx context.Context, cfg *routerConfig, id int64) {
	store, ok := phase3StoreFor(cfg)
	if !ok {
		return
	}
	deadline := time.NewTimer(20 * time.Minute)
	defer deadline.Stop()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		status := updateService("", "", cfg.updateStatusPath).Status()
		if status.Status == "completed" || status.Status == "started" {
			_ = store.UpdateMaintenanceOperation(ctx, id, "succeeded", "completed", 100, status.Message, "")
			return
		}
		if status.Status == "failed" {
			_ = store.UpdateMaintenanceOperation(ctx, id, "failed", "failed", 100, status.Message, "update_failed")
			return
		}
		select {
		case <-ctx.Done():
			_ = store.UpdateMaintenanceOperation(context.Background(), id, "failed", "failed", 0, ctx.Err().Error(), "update_monitor_cancelled")
			return
		case <-deadline.C:
			_ = store.UpdateMaintenanceOperation(context.Background(), id, "failed", "timed_out", 0, "update operation monitoring timed out", "update_timeout")
			return
		case <-ticker.C:
		}
	}
}

func updateService(version, checkURL, statusPath string) updatesvc.Service {
	_ = version
	return updatesvc.Service{
		CheckURL:   checkURL,
		StatusPath: statusPath,
		TestMode:   runningUnderGoTest(),
		MaxLines:   maxXrayLogLines,
	}
}

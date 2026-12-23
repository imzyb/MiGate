package web

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/imzyb/MiGate/internal/db"
	"github.com/imzyb/MiGate/internal/lockfile"
	"github.com/imzyb/MiGate/internal/paths"
	"github.com/imzyb/MiGate/internal/singbox"
)

type revisionStore interface {
	CreateConfigRevision(context.Context, db.CreateConfigRevisionParams) (db.ConfigRevision, error)
	UpdateConfigRevision(context.Context, int64, string, string) error
	UpdateConfigRevisionCore(context.Context, int64, string, string, string, string, string, string, string) error
	ListConfigRevisions(context.Context, int) ([]db.ConfigRevision, error)
	GetConfigRevision(context.Context, int64) (db.ConfigRevision, error)
	SetConfigRevisionSnapshots(context.Context, int64, string, string, string) error
	AddCoreApplyAttempt(context.Context, int64, string, string, string, string) (db.CoreApplyAttempt, error)
	FinishCoreApplyAttempt(context.Context, int64, string, string) error
}

type applyRevisionContextKey struct{}
type applyRevisionCoresContextKey struct{}

func withApplyRevision(ctx context.Context, revisionID int64, cores string) context.Context {
	ctx = context.WithValue(ctx, applyRevisionContextKey{}, revisionID)
	return context.WithValue(ctx, applyRevisionCoresContextKey{}, cores)
}

func applyRevisionFromContext(ctx context.Context) int64 {
	id, _ := ctx.Value(applyRevisionContextKey{}).(int64)
	return id
}

func applyRevisionCoresFromContext(ctx context.Context, fallback string) string {
	cores, _ := ctx.Value(applyRevisionCoresContextKey{}).(string)
	if strings.TrimSpace(cores) == "" {
		return fallback
	}
	return cores
}

func createApplyRevision(ctx context.Context, cfg *routerConfig, reason, source, core string) (int64, error) {
	if cfg == nil || cfg.store == nil {
		return 0, nil
	}
	store, ok := cfg.store.(revisionStore)
	if !ok {
		return 0, nil
	}
	version, err := cfg.store.ValidationConfigVersion(ctx)
	if err != nil {
		return 0, err
	}
	revision, err := store.CreateConfigRevision(ctx, db.CreateConfigRevisionParams{Reason: reason, Source: source, ConfigVersion: version, Cores: strings.Split(core, ",")})
	if err != nil {
		return 0, err
	}
	return revision.ID, nil
}

func recoverInterruptedRevisions(ctx context.Context, cfg *routerConfig) {
	if cfg == nil || cfg.store == nil {
		return
	}
	store, ok := cfg.store.(revisionStore)
	if !ok {
		return
	}
	revisions, err := store.ListConfigRevisions(ctx, 200)
	if err != nil {
		log.Printf("core apply: list interrupted revisions failed: %v", err)
		return
	}
	for _, revision := range revisions {
		if revision.Status != "created" && revision.Status != "applying" && revision.Status != "rolling_back" {
			continue
		}
		if _, err := restoreRevision(ctx, cfg, revision.ID); err != nil {
			_ = store.UpdateConfigRevision(ctx, revision.ID, "interrupted", "panel restarted during core apply: "+err.Error())
		}
	}
	if recovery, ok := cfg.store.(interface{ RecoverInterruptedConfigRevisions(context.Context) error }); ok {
		if err := recovery.RecoverInterruptedConfigRevisions(ctx); err != nil {
			log.Printf("core apply: mark interrupted revisions failed: %v", err)
		}
	}
	if retention, ok := cfg.store.(interface {
		TrimConfigRevisions(context.Context, int) error
	}); ok {
		if err := retention.TrimConfigRevisions(ctx, 100); err != nil {
			log.Printf("core apply: trim configuration revisions failed: %v", err)
		}
	}
	if err := cleanupConfigRevisionSnapshots(ctx, cfg); err != nil {
		log.Printf("core apply: clean configuration snapshots failed: %v", err)
	}
}
func updateApplyRevision(ctx context.Context, cfg *routerConfig, id int64, core string, ok bool, hash, detail string) {
	if id == 0 || cfg == nil || cfg.store == nil {
		return
	}
	store, exists := cfg.store.(revisionStore)
	if !exists {
		return
	}
	defer func() {
		if err := cleanupConfigRevisionSnapshots(context.Background(), cfg); err != nil {
			log.Printf("core apply: clean configuration snapshots failed: %v", err)
		}
	}()
	cores := strings.Split(core, ",")
	if ok {
		for _, item := range cores {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			if err := saveRevisionAppliedConfig(ctx, cfg, id, item); err != nil {
				ok = false
				detail = "save applied revision snapshot: " + err.Error()
				break
			}
			_ = store.UpdateConfigRevisionCore(ctx, id, item, hash, "passed", "applied", "passed", "none", detail)
		}
	}
	if ok {
		_ = store.UpdateConfigRevision(ctx, id, "applied", detail)
		return
	}
	rollbackStatus := "none"
	if _, rollbackErr := restoreRevision(ctx, cfg, id); rollbackErr == nil {
		rollbackStatus = "restored"
	} else if rollbackErr.Error() != "revision has no previous config snapshots" {
		rollbackStatus = "failed"
		detail = strings.TrimSpace(detail + "\nrollback failed: " + rollbackErr.Error())
	}
	for _, item := range cores {
		item = strings.TrimSpace(item)
		if item != "" {
			_ = store.UpdateConfigRevisionCore(ctx, id, item, hash, "failed", "failed", "failed", rollbackStatus, detail)
		}
	}
	status := "failed"
	if rollbackStatus == "restored" {
		status = "rolled_back"
	} else if rollbackStatus == "failed" {
		status = "rollback_failed"
	}
	_ = store.UpdateConfigRevision(ctx, id, status, detail)
}

func coreApplyRevisionCores(ctx context.Context, cfg *routerConfig, requested string) string {
	if db.NormalizeCore(requested) != db.CoreXray || cfg == nil || cfg.store == nil {
		return requested
	}
	inbounds, err := cfg.store.ListInbounds(ctx)
	if err != nil || !singbox.HasEnabledSingboxInbound(inbounds) || !singbox.IsInstalled() {
		return db.CoreXray
	}
	return db.CoreXray + "," + db.CoreSingbox
}

func trackApplyAttempt(ctx context.Context, cfg *routerConfig, revisionID int64, cores, phase string, work func() (bool, string, string, string)) (bool, string, string, string) {
	store, ok := cfg.store.(revisionStore)
	if !ok || revisionID == 0 {
		return work()
	}
	attempts := make([]db.CoreApplyAttempt, 0, 2)
	for _, core := range strings.Split(cores, ",") {
		attempt, err := store.AddCoreApplyAttempt(ctx, revisionID, core, phase, "running", "")
		if err == nil {
			attempts = append(attempts, attempt)
		}
	}
	okResult, message, errCode, detail := work()
	status := "failed"
	if okResult {
		status = "succeeded"
	}
	for _, attempt := range attempts {
		_ = store.FinishCoreApplyAttempt(ctx, attempt.ID, status, detail)
	}
	return okResult, message, errCode, detail
}

func configRevisionRollbackHandler(cfg *routerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			methodNotAllowed(w)
			return
		}
		var payload coreActionPayload
		if err := decodeJSONBody(r, &payload); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid_json")
			return
		}
		if !payload.Confirm || !payload.AllowSystemChanges {
			writeJSONError(w, http.StatusForbidden, "confirmation_required")
			return
		}
		idText := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/config-revisions/"), "/rollback")
		id, err := strconv.ParseInt(strings.Trim(idText, "/"), 10, 64)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid_id")
			return
		}
		unlock, err := lockfile.TryAcquire(paths.ApplyLock)
		if err != nil {
			writeJSONError(w, http.StatusConflict, "apply_locked", map[string]interface{}{"detail": err.Error()})
			return
		}
		defer unlock()
		rollback, err := rollbackToRevision(r.Context(), cfg, id)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "rollback_failed", map[string]interface{}{"detail": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": rollback.Status, "revision_id": rollback.ID, "target_revision_id": id})
	}
}
func configRevisionsHandler(cfg *routerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		store, ok := cfg.store.(revisionStore)
		if !ok {
			writeJSONError(w, 503, "revision_store_unavailable")
			return
		}
		if r.Method != http.MethodGet {
			methodNotAllowed(w)
			return
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		items, err := store.ListConfigRevisions(r.Context(), limit)
		if err != nil {
			writeJSONError(w, 500, "list_revisions_failed")
			return
		}
		writeJSON(w, 200, items)
	}
}
func configRevisionHandler(cfg *routerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasSuffix(strings.TrimSuffix(r.URL.Path, "/"), "/rollback") {
			configRevisionRollbackHandler(cfg).ServeHTTP(w, r)
			return
		}
		if r.Method != http.MethodGet {
			methodNotAllowed(w)
			return
		}
		store, ok := cfg.store.(revisionStore)
		if !ok {
			writeJSONError(w, 503, "revision_store_unavailable")
			return
		}
		id, err := strconv.ParseInt(strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/config-revisions/"), "/"), 10, 64)
		if err != nil {
			writeJSONError(w, 400, "invalid_id")
			return
		}
		item, err := store.GetConfigRevision(r.Context(), id)
		if errors.Is(err, sql.ErrNoRows) {
			writeJSONError(w, 404, "not_found")
			return
		}
		if err != nil {
			writeJSONError(w, 500, "get_config_revision_failed")
			return
		}
		writeJSON(w, 200, item)
	}
}
func healthCenterHandler(cfg *routerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			methodNotAllowed(w)
			return
		}
		revisions := []db.ConfigRevision{}
		if store, ok := cfg.store.(revisionStore); ok {
			revisions, _ = store.ListConfigRevisions(r.Context(), 10)
		}
		xray := buildXrayDiagnostics(r.Context(), cfg)
		sing := buildSingboxDiagnostics(r.Context(), cfg)
		overall := "healthy"
		if !xray.ConfigValid || !sing.ConfigValid || xray.ServiceStatus != "running" || sing.ServiceStatus != "running" || len(xray.MissingListeners) > 0 || len(sing.MissingListeners) > 0 {
			overall = "attention"
		}
		writeJSON(w, 200, map[string]interface{}{"overall_status": overall, "xray": xray, "singbox": sing, "recent_revisions": revisions})
	}
}

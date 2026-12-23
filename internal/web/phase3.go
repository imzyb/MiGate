package web

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"

	"github.com/imzyb/MiGate/internal/db"
	"github.com/imzyb/MiGate/internal/logger"
)

type phase3Store interface {
	GetTOTPSettings(context.Context) (db.TOTPSettings, bool, error)
	SaveTOTPSettings(context.Context, string, bool, int64) error
	EnableTOTPWithRecoveryCodes(context.Context, string, int64, []string) error
	AdvanceTOTPStep(context.Context, int64) (bool, error)
	DisableTOTP(context.Context) error
	ReplaceTOTPRecoveryCodes(context.Context, []string) error
	ConsumeTOTPRecoveryCode(context.Context, string) (bool, error)
	CreateAuditEvent(context.Context, db.AuditEventParams) (db.AuditEvent, error)
	ListAuditEvents(context.Context, int) ([]db.AuditEvent, error)
	CreateMaintenanceOperation(context.Context, db.MaintenanceOperationParams) (db.MaintenanceOperation, error)
	UpdateMaintenanceOperation(context.Context, int64, string, string, int, string, string) error
	GetMaintenanceOperation(context.Context, int64) (db.MaintenanceOperation, error)
	ListMaintenanceOperations(context.Context, int) ([]db.MaintenanceOperation, error)
	CreateBackupArtifact(context.Context, string, string, string, int64) (db.BackupArtifact, error)
	ListBackupArtifacts(context.Context) ([]db.BackupArtifact, error)
	GetBackupArtifact(context.Context, int64) (db.BackupArtifact, string, error)
	DeleteBackupArtifact(context.Context, int64) (string, error)
}

func phase3StoreFor(cfg *routerConfig) (phase3Store, bool) {
	if cfg == nil || cfg.store == nil {
		return nil, false
	}
	s, ok := cfg.store.(phase3Store)
	return s, ok
}
func auditPhase3(ctx context.Context, cfg *routerConfig, r *http.Request, action, target, outcome, code, detail string) {
	s, ok := phase3StoreFor(cfg)
	if !ok {
		return
	}
	actor := "anonymous"
	if cfg != nil && cfg.authUsername != "" {
		actor = cfg.authUsername
	}
	if r != nil && r.URL.Path == "/api/login" {
		actor = "anonymous"
	}
	clientIPHash := ""
	if r != nil && cfg != nil {
		if key, err := getTOTPKey(cfg); err == nil {
			derivation := hmac.New(sha256.New, key)
			_, _ = derivation.Write([]byte("migate/audit/client-ip/v1"))
			mac := hmac.New(sha256.New, derivation.Sum(nil))
			_, _ = mac.Write([]byte(remoteIP(r, cfg.trustProxy)))
			clientIPHash = hex.EncodeToString(mac.Sum(nil))
		}
	}
	_, _ = s.CreateAuditEvent(ctx, db.AuditEventParams{Actor: actor, Action: action, Target: target, Outcome: outcome, RequestID: logger.RequestIDFromContext(ctx), ErrorCode: code, ClientIPHash: clientIPHash, Detail: detail})
}

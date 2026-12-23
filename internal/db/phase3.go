package db

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

type TOTPSettings struct {
	Enabled          bool
	SecretCiphertext string
	LastStep         int64
	UpdatedAt        string
}
type AuditEvent struct {
	ID                 int64  `json:"id"`
	Actor              string `json:"actor"`
	Action             string `json:"action"`
	Target             string `json:"target,omitempty"`
	Outcome            string `json:"outcome"`
	RequestID          string `json:"request_id,omitempty"`
	RelatedOperationID int64  `json:"related_operation_id,omitempty"`
	RelatedRevisionID  int64  `json:"related_revision_id,omitempty"`
	ErrorCode          string `json:"error_code,omitempty"`
	ClientIPHash       string `json:"client_ip_hash,omitempty"`
	Detail             string `json:"detail,omitempty"`
	CreatedAt          string `json:"created_at"`
}
type AuditEventParams struct {
	Actor, Action, Target, Outcome, RequestID string
	RelatedOperationID, RelatedRevisionID     int64
	ErrorCode, ClientIPHash, Detail           string
}
type MaintenanceOperation struct {
	ID                int64  `json:"id"`
	Type              string `json:"type"`
	Target            string `json:"target,omitempty"`
	RequestedBy       string `json:"requested_by,omitempty"`
	Status            string `json:"status"`
	Stage             string `json:"stage,omitempty"`
	Progress          int    `json:"progress"`
	Detail            string `json:"detail,omitempty"`
	ErrorCode         string `json:"error_code,omitempty"`
	RelatedRevisionID int64  `json:"related_revision_id,omitempty"`
	RetryCount        int    `json:"retry_count"`
	CreatedAt         string `json:"created_at"`
	StartedAt         string `json:"started_at,omitempty"`
	UpdatedAt         string `json:"updated_at"`
	FinishedAt        string `json:"finished_at,omitempty"`
}
type MaintenanceOperationParams struct {
	Type, Target, RequestedBy, Status, Stage, Detail, ErrorCode string
	Progress, RetryCount                                        int
	RelatedRevisionID                                           int64
}

const (
	// MaxAuditEventRetention is also the size of a full audit export.
	MaxAuditEventRetention           = 5000
	maxMaintenanceOperationRetention = 1000
	maxBackupArtifactRetention       = 30
)

func (s *Store) GetTOTPSettings(ctx context.Context) (TOTPSettings, bool, error) {
	var item TOTPSettings
	var enabled int
	err := s.db.QueryRowContext(ctx, "SELECT secret_ciphertext,enabled,last_step,updated_at FROM auth_totp WHERE id=1").Scan(&item.SecretCiphertext, &enabled, &item.LastStep, &item.UpdatedAt)
	if err == sql.ErrNoRows {
		return TOTPSettings{}, false, nil
	}
	if err != nil {
		return TOTPSettings{}, false, err
	}
	item.Enabled = enabled != 0
	return item, true, nil
}
func (s *Store) SaveTOTPSettings(ctx context.Context, secret string, enabled bool, lastStep int64) error {
	if strings.TrimSpace(secret) == "" {
		return fmt.Errorf("totp secret is required")
	}
	e := 0
	if enabled {
		e = 1
	}
	_, err := s.db.ExecContext(ctx, "INSERT INTO auth_totp (id,secret_ciphertext,enabled,last_step,updated_at) VALUES (1,?,?,?,?) ON CONFLICT(id) DO UPDATE SET secret_ciphertext=excluded.secret_ciphertext,enabled=excluded.enabled,last_step=excluded.last_step,updated_at=excluded.updated_at", secret, e, lastStep, time.Now().UTC().Format(time.RFC3339))
	return err
}
func (s *Store) EnableTOTPWithRecoveryCodes(ctx context.Context, secret string, lastStep int64, hashes []string) error {
	if strings.TrimSpace(secret) == "" {
		return fmt.Errorf("totp secret is required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "INSERT INTO auth_totp (id,secret_ciphertext,enabled,last_step,updated_at) VALUES (1,?,1,?,?) ON CONFLICT(id) DO UPDATE SET secret_ciphertext=excluded.secret_ciphertext,enabled=1,last_step=excluded.last_step,updated_at=excluded.updated_at", secret, lastStep, time.Now().UTC().Format(time.RFC3339)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM auth_totp_recovery_codes"); err != nil {
		return err
	}
	for _, hash := range hashes {
		if strings.TrimSpace(hash) == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO auth_totp_recovery_codes (code_hash) VALUES (?)", hash); err != nil {
			return err
		}
	}
	return tx.Commit()
}
func (s *Store) AdvanceTOTPStep(ctx context.Context, step int64) (bool, error) {
	r, err := s.db.ExecContext(ctx, "UPDATE auth_totp SET last_step=?,updated_at=? WHERE id=1 AND enabled=1 AND last_step<?", step, time.Now().UTC().Format(time.RFC3339), step)
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n == 1, err
}
func (s *Store) DisableTOTP(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "DELETE FROM auth_totp_recovery_codes"); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM auth_totp WHERE id=1"); err != nil {
		return err
	}
	return tx.Commit()
}
func (s *Store) ReplaceTOTPRecoveryCodes(ctx context.Context, hashes []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "DELETE FROM auth_totp_recovery_codes"); err != nil {
		return err
	}
	for _, h := range hashes {
		if h == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO auth_totp_recovery_codes (code_hash) VALUES (?)", h); err != nil {
			return err
		}
	}
	return tx.Commit()
}
func (s *Store) ConsumeTOTPRecoveryCode(ctx context.Context, hash string) (bool, error) {
	r, err := s.db.ExecContext(ctx, "UPDATE auth_totp_recovery_codes SET consumed_at=? WHERE code_hash=? AND consumed_at=''", time.Now().UTC().Format(time.RFC3339), hash)
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n > 0, err
}
func (s *Store) CreateAuditEvent(ctx context.Context, p AuditEventParams) (AuditEvent, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	r, err := s.db.ExecContext(ctx, "INSERT INTO audit_events (actor,action,target,outcome,request_id,related_operation_id,related_revision_id,error_code,client_ip_hash,detail,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)", strings.TrimSpace(p.Actor), strings.TrimSpace(p.Action), strings.TrimSpace(p.Target), strings.TrimSpace(p.Outcome), strings.TrimSpace(p.RequestID), p.RelatedOperationID, p.RelatedRevisionID, strings.TrimSpace(p.ErrorCode), strings.TrimSpace(p.ClientIPHash), strings.TrimSpace(p.Detail), now)
	if err != nil {
		return AuditEvent{}, err
	}
	id, err := r.LastInsertId()
	if err == nil {
		_, err = s.db.ExecContext(ctx, "DELETE FROM audit_events WHERE id NOT IN (SELECT id FROM audit_events ORDER BY created_at DESC, id DESC LIMIT ?)", MaxAuditEventRetention)
	}
	return AuditEvent{ID: id, Actor: p.Actor, Action: p.Action, Target: p.Target, Outcome: p.Outcome, RequestID: p.RequestID, RelatedOperationID: p.RelatedOperationID, RelatedRevisionID: p.RelatedRevisionID, ErrorCode: p.ErrorCode, ClientIPHash: p.ClientIPHash, Detail: p.Detail, CreatedAt: now}, err
}
func (s *Store) ListAuditEvents(ctx context.Context, limit int) ([]AuditEvent, error) {
	if limit <= 0 || limit > MaxAuditEventRetention {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, "SELECT id,actor,action,target,outcome,request_id,related_operation_id,related_revision_id,error_code,client_ip_hash,detail,created_at FROM audit_events ORDER BY id DESC LIMIT ?", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []AuditEvent{}
	for rows.Next() {
		i, err := scanAuditEvent(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, i)
	}
	return items, rows.Err()
}

func (s *Store) GetAuditEvent(ctx context.Context, id int64) (AuditEvent, error) {
	return scanAuditEvent(s.db.QueryRowContext(ctx, "SELECT id,actor,action,target,outcome,request_id,related_operation_id,related_revision_id,error_code,client_ip_hash,detail,created_at FROM audit_events WHERE id=?", id))
}

func scanAuditEvent(row interface{ Scan(...any) error }) (AuditEvent, error) {
	var i AuditEvent
	err := row.Scan(&i.ID, &i.Actor, &i.Action, &i.Target, &i.Outcome, &i.RequestID, &i.RelatedOperationID, &i.RelatedRevisionID, &i.ErrorCode, &i.ClientIPHash, &i.Detail, &i.CreatedAt)
	return i, err
}
func (s *Store) CreateMaintenanceOperation(ctx context.Context, p MaintenanceOperationParams) (MaintenanceOperation, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	startedAt := now
	if p.Status == "queued" {
		startedAt = ""
	}
	r, err := s.db.ExecContext(ctx, "INSERT INTO maintenance_operations (type,target,requested_by,status,stage,progress,detail,error_code,related_revision_id,retry_count,created_at,started_at,updated_at,finished_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", strings.TrimSpace(p.Type), strings.TrimSpace(p.Target), strings.TrimSpace(p.RequestedBy), strings.TrimSpace(p.Status), strings.TrimSpace(p.Stage), p.Progress, strings.TrimSpace(p.Detail), strings.TrimSpace(p.ErrorCode), p.RelatedRevisionID, p.RetryCount, now, startedAt, now, "")
	if err != nil {
		return MaintenanceOperation{}, err
	}
	id, err := r.LastInsertId()
	return MaintenanceOperation{ID: id, Type: p.Type, Target: p.Target, RequestedBy: p.RequestedBy, Status: p.Status, Stage: p.Stage, Progress: p.Progress, Detail: p.Detail, ErrorCode: p.ErrorCode, RelatedRevisionID: p.RelatedRevisionID, RetryCount: p.RetryCount, CreatedAt: now, StartedAt: startedAt, UpdatedAt: now}, err
}
func (s *Store) UpdateMaintenanceOperation(ctx context.Context, id int64, status, stage string, progress int, detail, errorCode string) error {
	finished := ""
	if status == "succeeded" || status == "failed" || status == "cancelled" {
		finished = time.Now().UTC().Format(time.RFC3339)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	cleanStatus := strings.TrimSpace(status)
	r, err := s.db.ExecContext(ctx, "UPDATE maintenance_operations SET status=?,stage=?,progress=?,detail=?,error_code=?,updated_at=?,started_at=CASE WHEN ?='running' AND started_at='' THEN ? ELSE started_at END,finished_at=CASE WHEN ?='' THEN finished_at ELSE ? END WHERE id=?", cleanStatus, strings.TrimSpace(stage), progress, strings.TrimSpace(detail), strings.TrimSpace(errorCode), now, cleanStatus, now, finished, finished, id)
	if err != nil {
		return err
	}
	updated, err := r.RowsAffected()
	if err != nil {
		return err
	}
	if updated == 0 {
		return sql.ErrNoRows
	}
	if cleanStatus == "succeeded" || cleanStatus == "failed" || cleanStatus == "cancelled" || cleanStatus == "interrupted" {
		_, err = s.db.ExecContext(ctx, "DELETE FROM maintenance_operations WHERE status IN ('succeeded','failed','cancelled','interrupted') AND id NOT IN (SELECT id FROM maintenance_operations WHERE status IN ('succeeded','failed','cancelled','interrupted') ORDER BY COALESCE(finished_at, updated_at) DESC, id DESC LIMIT ?)", maxMaintenanceOperationRetention)
		if err != nil {
			return err
		}
	}
	return nil
}
func (s *Store) GetMaintenanceOperation(ctx context.Context, id int64) (MaintenanceOperation, error) {
	var i MaintenanceOperation
	err := s.db.QueryRowContext(ctx, "SELECT id,type,target,requested_by,status,stage,progress,detail,error_code,related_revision_id,retry_count,created_at,started_at,updated_at,finished_at FROM maintenance_operations WHERE id=?", id).Scan(&i.ID, &i.Type, &i.Target, &i.RequestedBy, &i.Status, &i.Stage, &i.Progress, &i.Detail, &i.ErrorCode, &i.RelatedRevisionID, &i.RetryCount, &i.CreatedAt, &i.StartedAt, &i.UpdatedAt, &i.FinishedAt)
	return i, err
}
func (s *Store) ListMaintenanceOperations(ctx context.Context, limit int) ([]MaintenanceOperation, error) {
	if limit <= 0 || limit > maxMaintenanceOperationRetention {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, "SELECT id,type,target,requested_by,status,stage,progress,detail,error_code,related_revision_id,retry_count,created_at,started_at,updated_at,finished_at FROM maintenance_operations ORDER BY id DESC LIMIT ?", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []MaintenanceOperation{}
	for rows.Next() {
		var i MaintenanceOperation
		if err := rows.Scan(&i.ID, &i.Type, &i.Target, &i.RequestedBy, &i.Status, &i.Stage, &i.Progress, &i.Detail, &i.ErrorCode, &i.RelatedRevisionID, &i.RetryCount, &i.CreatedAt, &i.StartedAt, &i.UpdatedAt, &i.FinishedAt); err != nil {
			return nil, err
		}
		items = append(items, i)
	}
	return items, rows.Err()
}

type BackupArtifact struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Path      string `json:"-"`
	SizeBytes int64  `json:"size"`
	SHA256    string `json:"sha256"`
	Status    string `json:"status"`
	CreatedAt string `json:"created_at"`
}

func (s *Store) CreateBackupArtifact(ctx context.Context, name, path, sha string, size int64) (BackupArtifact, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	r, err := s.db.ExecContext(ctx, "INSERT INTO backup_artifacts (name,path,size_bytes,sha256,status,created_at) VALUES (?,?,?,?,?,?)", name, path, size, sha, "verified", now)
	if err != nil {
		return BackupArtifact{}, err
	}
	id, err := r.LastInsertId()
	return BackupArtifact{ID: id, Name: name, Path: path, SizeBytes: size, SHA256: sha, Status: "verified", CreatedAt: now}, err
}
func (s *Store) ListBackupArtifacts(ctx context.Context) ([]BackupArtifact, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id,name,path,size_bytes,sha256,status,created_at FROM backup_artifacts ORDER BY id DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []BackupArtifact{}
	for rows.Next() {
		var i BackupArtifact
		if err := rows.Scan(&i.ID, &i.Name, &i.Path, &i.SizeBytes, &i.SHA256, &i.Status, &i.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, i)
	}
	return items, rows.Err()
}

func (s *Store) BackupArtifactsToTrim(ctx context.Context, limit int, protectedPath string) ([]BackupArtifact, error) {
	if limit <= 0 {
		limit = maxBackupArtifactRetention
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	keepLimit := limit
	if protectedPath != "" {
		var protectedExists bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM backup_artifacts WHERE path=?)", protectedPath).Scan(&protectedExists); err != nil {
			return nil, err
		}
		if protectedExists {
			keepLimit--
		}
	}
	query := "SELECT id,name,path,size_bytes,sha256,status,created_at FROM backup_artifacts WHERE id NOT IN (SELECT id FROM backup_artifacts ORDER BY id DESC LIMIT ?) ORDER BY id"
	args := []any{keepLimit}
	if protectedPath != "" {
		query = "SELECT id,name,path,size_bytes,sha256,status,created_at FROM backup_artifacts WHERE path<>? AND id NOT IN (SELECT id FROM backup_artifacts WHERE path<>? ORDER BY id DESC LIMIT ?) ORDER BY id"
		args = []any{protectedPath, protectedPath, keepLimit}
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	var artifacts []BackupArtifact
	for rows.Next() {
		var artifact BackupArtifact
		if err := rows.Scan(&artifact.ID, &artifact.Name, &artifact.Path, &artifact.SizeBytes, &artifact.SHA256, &artifact.Status, &artifact.CreatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		artifacts = append(artifacts, artifact)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return artifacts, nil
}
func (s *Store) GetBackupArtifact(ctx context.Context, id int64) (BackupArtifact, string, error) {
	var i BackupArtifact
	var path string
	err := s.db.QueryRowContext(ctx, "SELECT id,name,path,size_bytes,sha256,status,created_at FROM backup_artifacts WHERE id=?", id).Scan(&i.ID, &i.Name, &path, &i.SizeBytes, &i.SHA256, &i.Status, &i.CreatedAt)
	i.Path = path
	return i, path, err
}

func (s *Store) DeleteBackupArtifact(ctx context.Context, id int64) (string, error) {
	var path string
	if err := s.db.QueryRowContext(ctx, "SELECT path FROM backup_artifacts WHERE id=?", id).Scan(&path); err != nil {
		return "", err
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM backup_artifacts WHERE id=?", id); err != nil {
		return "", err
	}
	return path, nil
}

func (s *Store) BackupDatabaseTo(ctx context.Context, path string) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("store unavailable")
	}
	_, err := s.db.ExecContext(ctx, "VACUUM INTO ?", path)
	return err
}

func (s *Store) RecoverStaleMaintenanceOperations(ctx context.Context, olderThan time.Duration) error {
	if olderThan <= 0 {
		olderThan = 15 * time.Minute
	}
	cutoff := time.Now().UTC().Add(-olderThan).Format(time.RFC3339)
	now := time.Now().UTC().Format(time.RFC3339)
	if _, err := s.db.ExecContext(ctx, "UPDATE maintenance_operations SET status='interrupted', stage='interrupted', error_code=CASE WHEN error_code='' THEN 'operation_interrupted' ELSE error_code END, detail=CASE WHEN detail='' THEN 'operation was interrupted while the panel was unavailable' ELSE detail END, updated_at=?, finished_at=? WHERE status IN ('queued','running') AND updated_at<?", now, now, cutoff); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, "DELETE FROM maintenance_operations WHERE status IN ('succeeded','failed','cancelled','interrupted') AND id NOT IN (SELECT id FROM maintenance_operations WHERE status IN ('succeeded','failed','cancelled','interrupted') ORDER BY COALESCE(finished_at, updated_at) DESC, id DESC LIMIT ?)", maxMaintenanceOperationRetention)
	return err
}

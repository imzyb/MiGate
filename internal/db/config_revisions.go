package db

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

type ConfigRevision struct {
	ID               int64                `json:"id"`
	ParentRevisionID int64                `json:"parent_revision_id,omitempty"`
	Reason           string               `json:"reason"`
	Source           string               `json:"source"`
	Status           string               `json:"status"`
	ConfigVersion    int64                `json:"config_version"`
	CreatedAt        string               `json:"created_at"`
	CompletedAt      string               `json:"completed_at,omitempty"`
	Error            string               `json:"error,omitempty"`
	Cores            []ConfigRevisionCore `json:"cores,omitempty"`
	Attempts         []CoreApplyAttempt   `json:"attempts,omitempty"`
}
type ConfigRevisionCore struct {
	ID                   int64  `json:"id"`
	RevisionID           int64  `json:"revision_id"`
	Core                 string `json:"core"`
	GeneratedHash        string `json:"generated_hash,omitempty"`
	SnapshotPath         string `json:"-"`
	PreviousSnapshotPath string `json:"-"`
	ValidationStatus     string `json:"validation_status"`
	ApplyStatus          string `json:"apply_status"`
	VerifyStatus         string `json:"verify_status"`
	RollbackStatus       string `json:"rollback_status"`
	Error                string `json:"error,omitempty"`
	CreatedAt            string `json:"created_at"`
	AppliedAt            string `json:"applied_at,omitempty"`
	CanRollback          bool   `json:"can_rollback"`
}
type CoreApplyAttempt struct {
	ID         int64  `json:"id"`
	RevisionID int64  `json:"revision_id"`
	Core       string `json:"core"`
	Phase      string `json:"phase"`
	Status     string `json:"status"`
	Detail     string `json:"detail,omitempty"`
	StartedAt  string `json:"started_at"`
	FinishedAt string `json:"finished_at,omitempty"`
}
type CreateConfigRevisionParams struct {
	Reason, Source string
	ConfigVersion  int64
	Cores          []string
}

func (s *Store) CreateConfigRevision(ctx context.Context, p CreateConfigRevisionParams) (ConfigRevision, error) {
	if s == nil || s.db == nil {
		return ConfigRevision{}, fmt.Errorf("store unavailable")
	}
	now := time.Now().UTC().Format(time.RFC3339)
	parent, _ := s.latestAppliedRevisionID(ctx)
	source := strings.TrimSpace(p.Source)
	if source == "" {
		source = "manual"
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ConfigRevision{}, err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, "INSERT INTO config_revisions (parent_revision_id,reason,source,status,config_version,created_at) VALUES (NULLIF(?,0),?,?,?, ?,?)", parent, strings.TrimSpace(p.Reason), source, "created", p.ConfigVersion, now)
	if err != nil {
		return ConfigRevision{}, err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return ConfigRevision{}, err
	}
	seen := map[string]bool{}
	for _, core := range p.Cores {
		core = NormalizeCore(core)
		if core == "" || seen[core] {
			continue
		}
		seen[core] = true
		if _, err := tx.ExecContext(ctx, "INSERT INTO config_revision_cores (revision_id,core,created_at) VALUES (?,?,?)", id, core, now); err != nil {
			return ConfigRevision{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return ConfigRevision{}, err
	}
	return s.GetConfigRevision(ctx, id)
}
func (s *Store) latestAppliedRevisionID(ctx context.Context) (int64, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, "SELECT id FROM config_revisions WHERE status='applied' ORDER BY id DESC LIMIT 1").Scan(&id)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return id, err
}
func (s *Store) UpdateConfigRevision(ctx context.Context, id int64, status, detail string) error {
	completed := ""
	if status == "applied" || status == "failed" || status == "rolled_back" || status == "rollback_failed" {
		completed = time.Now().UTC().Format(time.RFC3339)
	}
	_, err := s.db.ExecContext(ctx, "UPDATE config_revisions SET status=?,completed_at=CASE WHEN ?='' THEN completed_at ELSE ? END,error=? WHERE id=?", status, completed, completed, strings.TrimSpace(detail), id)
	if err == nil && status == "applied" {
		_, err = s.db.ExecContext(ctx, "UPDATE config_revisions SET status='superseded' WHERE status='applied' AND id<>?", id)
	}
	if err == nil && (status == "applied" || status == "failed" || status == "rolled_back" || status == "rollback_failed" || status == "interrupted") {
		err = s.TrimConfigRevisions(ctx, 100)
	}
	return err
}

// TrimConfigRevisions bounds historical configuration records while preserving
// versions that can still be used by an in-flight or rollback operation.
func (s *Store) TrimConfigRevisions(ctx context.Context, limit int) error {
	if limit <= 0 {
		limit = 100
	}
	_, err := s.db.ExecContext(ctx, "DELETE FROM config_revisions WHERE status IN ('superseded','failed','rolled_back','rollback_failed','interrupted') AND id NOT IN (SELECT id FROM config_revisions WHERE status IN ('superseded','failed','rolled_back','rollback_failed','interrupted') ORDER BY created_at DESC, id DESC LIMIT ?) AND id NOT IN (SELECT MAX(crc.revision_id) FROM config_revision_cores crc JOIN config_revisions cr ON cr.id=crc.revision_id WHERE cr.status IN ('applied','superseded') AND crc.snapshot_path<>'' GROUP BY crc.core)", limit)
	return err
}
func (s *Store) UpdateConfigRevisionCore(ctx context.Context, id int64, core, generated, validation, apply, verify, rollback, detail string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE config_revision_cores SET generated_hash=COALESCE(NULLIF(?,''),generated_hash),validation_status=COALESCE(NULLIF(?,''),validation_status),apply_status=COALESCE(NULLIF(?,''),apply_status),verify_status=COALESCE(NULLIF(?,''),verify_status),rollback_status=COALESCE(NULLIF(?,''),rollback_status),error=?,applied_at=CASE WHEN ?='applied' THEN ? ELSE applied_at END WHERE revision_id=? AND core=?", generated, validation, apply, verify, rollback, strings.TrimSpace(detail), apply, time.Now().UTC().Format(time.RFC3339), id, NormalizeCore(core))
	return err
}
func (s *Store) AddCoreApplyAttempt(ctx context.Context, revision int64, core, phase, status, detail string) (CoreApplyAttempt, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	r, err := s.db.ExecContext(ctx, "INSERT INTO core_apply_attempts (revision_id,core,phase,status,detail,started_at) VALUES (?,?,?,?,?,?)", revision, NormalizeCore(core), phase, status, detail, now)
	if err != nil {
		return CoreApplyAttempt{}, err
	}
	id, err := r.LastInsertId()
	return CoreApplyAttempt{ID: id, RevisionID: revision, Core: NormalizeCore(core), Phase: phase, Status: status, Detail: detail, StartedAt: now}, err
}
func (s *Store) FinishCoreApplyAttempt(ctx context.Context, id int64, status, detail string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE core_apply_attempts SET status=?,detail=?,finished_at=? WHERE id=?", status, detail, time.Now().UTC().Format(time.RFC3339), id)
	return err
}

func (s *Store) RecoverInterruptedConfigRevisions(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	detail := "panel restarted before core apply completed"
	if _, err := tx.ExecContext(ctx, "UPDATE config_revisions SET status='interrupted', completed_at=?, error=? WHERE status IN ('created','applying','rolling_back')", time.Now().UTC().Format(time.RFC3339), detail); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE config_revision_cores SET apply_status='interrupted', error=CASE WHEN error='' THEN ? ELSE error END WHERE revision_id IN (SELECT id FROM config_revisions WHERE status='interrupted') AND apply_status IN ('pending','applying')", detail); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE core_apply_attempts SET status='interrupted', detail=?, finished_at=? WHERE status='running'", detail, time.Now().UTC().Format(time.RFC3339)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) SetConfigRevisionSnapshot(ctx context.Context, revisionID int64, core, snapshotPath string) error {
	return s.SetConfigRevisionSnapshots(ctx, revisionID, core, snapshotPath, "")
}

func (s *Store) SetConfigRevisionSnapshots(ctx context.Context, revisionID int64, core, snapshotPath, previousSnapshotPath string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE config_revision_cores SET snapshot_path=CASE WHEN ?='' THEN snapshot_path ELSE ? END, previous_snapshot_path=CASE WHEN ?='' THEN previous_snapshot_path ELSE ? END WHERE revision_id=? AND core=?", strings.TrimSpace(snapshotPath), strings.TrimSpace(snapshotPath), strings.TrimSpace(previousSnapshotPath), strings.TrimSpace(previousSnapshotPath), revisionID, NormalizeCore(core))
	return err
}

func (s *Store) ConfigRevisionSnapshot(ctx context.Context, revisionID int64, core string) (string, error) {
	var path string
	err := s.db.QueryRowContext(ctx, "SELECT snapshot_path FROM config_revision_cores WHERE revision_id=? AND core=?", revisionID, NormalizeCore(core)).Scan(&path)
	return path, err
}
func (s *Store) ListConfigRevisions(ctx context.Context, limit int) ([]ConfigRevision, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, "SELECT id,COALESCE(parent_revision_id,0),reason,source,status,config_version,created_at,completed_at,error FROM config_revisions ORDER BY id DESC LIMIT ?", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ConfigRevision{}
	for rows.Next() {
		var v ConfigRevision
		if err := rows.Scan(&v.ID, &v.ParentRevisionID, &v.Reason, &v.Source, &v.Status, &v.ConfigVersion, &v.CreatedAt, &v.CompletedAt, &v.Error); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	for index := range out {
		detail, err := s.GetConfigRevision(ctx, out[index].ID)
		if err != nil {
			return nil, err
		}
		out[index].Cores = detail.Cores
	}
	return out, nil
}
func (s *Store) GetConfigRevision(ctx context.Context, id int64) (ConfigRevision, error) {
	var revision ConfigRevision
	err := s.db.QueryRowContext(ctx, `SELECT id, COALESCE(parent_revision_id, 0), reason, source, status, config_version, created_at, completed_at, error FROM config_revisions WHERE id=?`, id).Scan(
		&revision.ID, &revision.ParentRevisionID, &revision.Reason, &revision.Source, &revision.Status,
		&revision.ConfigVersion, &revision.CreatedAt, &revision.CompletedAt, &revision.Error,
	)
	if err != nil {
		return revision, err
	}

	coreRows, err := s.db.QueryContext(ctx, `SELECT id, revision_id, core, generated_hash, snapshot_path, previous_snapshot_path, validation_status, apply_status, verify_status, rollback_status, error, created_at, applied_at FROM config_revision_cores WHERE revision_id=? ORDER BY id`, id)
	if err != nil {
		return ConfigRevision{}, err
	}
	for coreRows.Next() {
		var core ConfigRevisionCore
		if err := coreRows.Scan(&core.ID, &core.RevisionID, &core.Core, &core.GeneratedHash, &core.SnapshotPath, &core.PreviousSnapshotPath, &core.ValidationStatus, &core.ApplyStatus, &core.VerifyStatus, &core.RollbackStatus, &core.Error, &core.CreatedAt, &core.AppliedAt); err != nil {
			coreRows.Close()
			return ConfigRevision{}, err
		}
		core.CanRollback = core.SnapshotPath != ""
		revision.Cores = append(revision.Cores, core)
	}
	if err := coreRows.Err(); err != nil {
		coreRows.Close()
		return ConfigRevision{}, err
	}
	if err := coreRows.Close(); err != nil {
		return ConfigRevision{}, err
	}

	attemptRows, err := s.db.QueryContext(ctx, `SELECT id, revision_id, core, phase, status, detail, started_at, finished_at FROM core_apply_attempts WHERE revision_id=? ORDER BY id`, id)
	if err != nil {
		return ConfigRevision{}, err
	}
	defer attemptRows.Close()
	for attemptRows.Next() {
		var attempt CoreApplyAttempt
		if err := attemptRows.Scan(&attempt.ID, &attempt.RevisionID, &attempt.Core, &attempt.Phase, &attempt.Status, &attempt.Detail, &attempt.StartedAt, &attempt.FinishedAt); err != nil {
			return ConfigRevision{}, err
		}
		revision.Attempts = append(revision.Attempts, attempt)
	}
	return revision, attemptRows.Err()
}

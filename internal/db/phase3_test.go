package db_test

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/imzyb/MiGate/internal/db"
)

func TestPhaseThreeSecurityAuditAndOperationPersistence(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.SaveTOTPSettings(ctx, "encrypted-secret", true, 41); err != nil {
		t.Fatal(err)
	}
	setting, found, err := store.GetTOTPSettings(ctx)
	if err != nil || !found || !setting.Enabled || setting.SecretCiphertext != "encrypted-secret" || setting.LastStep != 41 {
		t.Fatalf("unexpected totp settings %+v found=%v err=%v", setting, found, err)
	}
	if advanced, err := store.AdvanceTOTPStep(ctx, 41); err != nil || advanced {
		t.Fatalf("same step should be rejected: advanced=%v err=%v", advanced, err)
	}
	if advanced, err := store.AdvanceTOTPStep(ctx, 42); err != nil || !advanced {
		t.Fatalf("new step should be accepted: advanced=%v err=%v", advanced, err)
	}
	if err := store.ReplaceTOTPRecoveryCodes(ctx, []string{"hash-a", "hash-b"}); err != nil {
		t.Fatal(err)
	}
	if used, err := store.ConsumeTOTPRecoveryCode(ctx, "hash-a"); err != nil || !used {
		t.Fatalf("recovery code consume failed: used=%v err=%v", used, err)
	}
	if used, err := store.ConsumeTOTPRecoveryCode(ctx, "hash-a"); err != nil || used {
		t.Fatalf("recovery code was reusable: used=%v err=%v", used, err)
	}
	event, err := store.CreateAuditEvent(ctx, db.AuditEventParams{Actor: "admin", Action: "backup.create", Outcome: "succeeded", RelatedOperationID: 7})
	if err != nil {
		t.Fatal(err)
	}
	events, err := store.ListAuditEvents(ctx, 10)
	if err != nil || len(events) != 1 || events[0].ID != event.ID || events[0].RelatedOperationID != 7 {
		t.Fatalf("unexpected audit events %+v err=%v", events, err)
	}
	operation, err := store.CreateMaintenanceOperation(ctx, db.MaintenanceOperationParams{Type: "backup.create", Status: "running", Stage: "creating"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateMaintenanceOperation(ctx, operation.ID, "succeeded", "completed", 100, "done", ""); err != nil {
		t.Fatal(err)
	}
	saved, err := store.GetMaintenanceOperation(ctx, operation.ID)
	if err != nil || saved.Status != "succeeded" || saved.Progress != 100 || saved.FinishedAt == "" {
		t.Fatalf("unexpected operation %+v err=%v", saved, err)
	}
	queued, err := store.CreateMaintenanceOperation(ctx, db.MaintenanceOperationParams{Type: "backup.restore", Status: "queued", Stage: "protecting"})
	if err != nil || queued.StartedAt != "" {
		t.Fatalf("queued operation should not have a start time: %+v err=%v", queued, err)
	}
	if err := store.UpdateMaintenanceOperation(ctx, queued.ID, "running", "starting", 0, "", ""); err != nil {
		t.Fatal(err)
	}
	started, err := store.GetMaintenanceOperation(ctx, queued.ID)
	if err != nil || started.StartedAt == "" {
		t.Fatalf("running operation should have a start time: %+v err=%v", started, err)
	}
	if err := store.UpdateMaintenanceOperation(ctx, queued.ID+100, "failed", "failed", 0, "", ""); err == nil {
		t.Fatal("updating a missing operation should report an error")
	}
	backupPath := filepath.Join(t.TempDir(), "snapshot.sqlite")
	if err := store.BackupDatabaseTo(ctx, backupPath); err != nil {
		t.Fatalf("backup database: %v", err)
	}
	backup, err := db.Open(ctx, backupPath)
	if err != nil {
		t.Fatalf("open database backup: %v", err)
	}
	defer backup.Close()
	copied, found, err := backup.GetTOTPSettings(ctx)
	if err != nil || !found || copied.LastStep != 42 {
		t.Fatalf("database backup lost state: %+v found=%v err=%v", copied, found, err)
	}
}

func TestBackupArtifactsToTrimReturnsOldestArtifacts(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for index := 0; index < 31; index++ {
		name := fmt.Sprintf("backup-%02d.tar.gz", index)
		if _, err := store.CreateBackupArtifact(ctx, name, filepath.Join("/backups", name), "hash", int64(index)); err != nil {
			t.Fatal(err)
		}
	}
	removed, err := store.BackupArtifactsToTrim(ctx, 30, "/backups/backup-00.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	beforeDelete, err := store.ListBackupArtifacts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(beforeDelete) != 31 {
		t.Fatalf("trim candidate query deleted artifact indexes prematurely: %d", len(beforeDelete))
	}
	for _, artifact := range removed {
		if _, err := store.DeleteBackupArtifact(ctx, artifact.ID); err != nil {
			t.Fatal(err)
		}
	}
	items, err := store.ListBackupArtifacts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 30 || len(removed) != 1 || removed[0].Path != "/backups/backup-01.tar.gz" {
		t.Fatalf("unexpected backup retention result items=%d removed=%v", len(items), removed)
	}
}

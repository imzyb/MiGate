package db_test

import (
	"context"
	"testing"

	"github.com/imzyb/MiGate/internal/db"
)

func TestConfigRevisionPersistsCoreAttemptsSnapshotsAndParent(t *testing.T) {
	store, err := db.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	first, err := store.CreateConfigRevision(context.Background(), db.CreateConfigRevisionParams{
		Reason: "first apply", Source: "manual", ConfigVersion: 4, Cores: []string{db.CoreXray, db.CoreSingbox},
	})
	if err != nil {
		t.Fatalf("create revision: %v", err)
	}
	if err := store.SetConfigRevisionSnapshots(context.Background(), first.ID, db.CoreXray, "/private/current.json", "/private/previous.json"); err != nil {
		t.Fatalf("save snapshots: %v", err)
	}
	attempt, err := store.AddCoreApplyAttempt(context.Background(), first.ID, db.CoreXray, "apply", "running", "")
	if err != nil {
		t.Fatalf("add apply attempt: %v", err)
	}
	if err := store.FinishCoreApplyAttempt(context.Background(), attempt.ID, "succeeded", "validated and restarted"); err != nil {
		t.Fatalf("finish apply attempt: %v", err)
	}
	if err := store.UpdateConfigRevisionCore(context.Background(), first.ID, db.CoreXray, "hash-a", "passed", "applied", "passed", "none", ""); err != nil {
		t.Fatalf("update revision core: %v", err)
	}
	if err := store.UpdateConfigRevision(context.Background(), first.ID, "applied", ""); err != nil {
		t.Fatalf("mark revision applied: %v", err)
	}
	second, err := store.CreateConfigRevision(context.Background(), db.CreateConfigRevisionParams{Reason: "second apply", Source: "manual", ConfigVersion: 5, Cores: []string{db.CoreXray}})
	if err != nil {
		t.Fatalf("create child revision: %v", err)
	}
	if second.ParentRevisionID != first.ID {
		t.Fatalf("expected revision %d to parent to %d, got %d", second.ID, first.ID, second.ParentRevisionID)
	}
	detail, err := store.GetConfigRevision(context.Background(), first.ID)
	if err != nil {
		t.Fatalf("get revision detail: %v", err)
	}
	if len(detail.Cores) != 2 || len(detail.Attempts) != 1 || detail.Cores[0].GeneratedHash != "hash-a" || !detail.Cores[0].CanRollback {
		t.Fatalf("revision detail lost core state or attempts: %+v", detail)
	}
	if detail.Cores[0].SnapshotPath != "/private/current.json" || detail.Cores[0].PreviousSnapshotPath != "/private/previous.json" {
		t.Fatalf("revision snapshot paths were not persisted: %+v", detail.Cores[0])
	}
}

func TestRecoverInterruptedConfigRevisionMarksRunningAttempt(t *testing.T) {
	store, err := db.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	revision, err := store.CreateConfigRevision(context.Background(), db.CreateConfigRevisionParams{Reason: "interrupted", Cores: []string{db.CoreXray, db.CoreSingbox}})
	if err != nil {
		t.Fatalf("create revision: %v", err)
	}
	if err := store.UpdateConfigRevisionCore(context.Background(), revision.ID, db.CoreXray, "", "passed", "applied", "passed", "none", ""); err != nil {
		t.Fatalf("mark xray apply complete: %v", err)
	}
	if err := store.UpdateConfigRevision(context.Background(), revision.ID, "applying", ""); err != nil {
		t.Fatalf("mark revision applying: %v", err)
	}
	attempt, err := store.AddCoreApplyAttempt(context.Background(), revision.ID, db.CoreXray, "apply", "running", "")
	if err != nil {
		t.Fatalf("add attempt: %v", err)
	}
	if err := store.RecoverInterruptedConfigRevisions(context.Background()); err != nil {
		t.Fatalf("recover interrupted revisions: %v", err)
	}
	detail, err := store.GetConfigRevision(context.Background(), revision.ID)
	if err != nil {
		t.Fatalf("get revision: %v", err)
	}
	if detail.Status != "interrupted" || len(detail.Attempts) != 1 || detail.Attempts[0].Status != "interrupted" || detail.Attempts[0].ID != attempt.ID {
		t.Fatalf("expected interrupted status to survive restart: %+v", detail)
	}
	if len(detail.Cores) != 2 || detail.Cores[0].ApplyStatus != "applied" || detail.Cores[1].ApplyStatus != "interrupted" {
		t.Fatalf("completed cores should remain applied while unfinished cores become interrupted, got %+v", detail.Cores)
	}
}

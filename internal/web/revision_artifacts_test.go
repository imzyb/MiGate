package web

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/imzyb/MiGate/internal/db"
	"github.com/imzyb/MiGate/internal/paths"
)

func TestRollbackToRevisionValidatesInstallsAndCreatesNewRevision(t *testing.T) {
	store, err := db.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	directory := t.TempDir()
	configPath := filepath.Join(directory, "xray.json")
	targetConfig := []byte("{\"log\":{\"loglevel\":\"warning\"}}")
	if err := os.WriteFile(configPath, []byte("{\"log\":{\"loglevel\":\"error\"}}"), 0600); err != nil {
		t.Fatalf("write current config: %v", err)
	}
	target, err := store.CreateConfigRevision(context.Background(), db.CreateConfigRevisionParams{Reason: "known working config", Source: "manual", Cores: []string{db.CoreXray}})
	if err != nil {
		t.Fatalf("create target revision: %v", err)
	}
	targetSnapshot := filepath.Join(directory, "target-xray.json")
	if err := os.WriteFile(targetSnapshot, targetConfig, 0600); err != nil {
		t.Fatalf("write target snapshot: %v", err)
	}
	if err := store.SetConfigRevisionSnapshots(context.Background(), target.ID, db.CoreXray, targetSnapshot, ""); err != nil {
		t.Fatalf("set target snapshot: %v", err)
	}
	if err := store.UpdateConfigRevision(context.Background(), target.ID, "applied", ""); err != nil {
		t.Fatalf("mark target applied: %v", err)
	}
	validator := filepath.Join(directory, "xray-validator")
	if err := os.WriteFile(validator, []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatalf("create validator: %v", err)
	}
	previousBinary := paths.XrayBinary
	paths.XrayBinary = validator
	t.Cleanup(func() { paths.XrayBinary = previousBinary })
	restarts := 0
	cfg := &routerConfig{
		store:             store,
		xrayConfigPath:    configPath,
		revisionBackupDir: filepath.Join(directory, "backups"),
		coreScriptRunner:  func(script string) ([]byte, error) { restarts++; return nil, nil },
	}
	rollback, err := rollbackToRevision(context.Background(), cfg, target.ID)
	if err != nil {
		t.Fatalf("rollback to target revision: %v", err)
	}
	if rollback.ID == target.ID || rollback.Status != "applied" || rollback.Source != "rollback" || restarts != 1 {
		t.Fatalf("unexpected rollback revision or restart count: %+v restarts=%d", rollback, restarts)
	}
	data, err := os.ReadFile(configPath)
	if err != nil || string(data) != string(targetConfig) {
		t.Fatalf("target config was not installed: %s (%v)", data, err)
	}
	if len(rollback.Cores) != 1 || !rollback.Cores[0].CanRollback || rollback.Cores[0].RollbackStatus != "none" {
		t.Fatalf("new rollback revision did not keep a snapshot: %+v", rollback.Cores)
	}
}

func TestRestoreRevisionUsesPreviousSnapshotAndRecordsRollback(t *testing.T) {
	store, err := db.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	directory := t.TempDir()
	configPath := filepath.Join(directory, "xray.json")
	if err := os.WriteFile(configPath, []byte("candidate"), 0600); err != nil {
		t.Fatalf("write candidate: %v", err)
	}
	previousPath := filepath.Join(directory, "previous.json")
	if err := os.WriteFile(previousPath, []byte("previous"), 0600); err != nil {
		t.Fatalf("write previous snapshot: %v", err)
	}
	revision, err := store.CreateConfigRevision(context.Background(), db.CreateConfigRevisionParams{Reason: "failed apply", Cores: []string{db.CoreXray}})
	if err != nil {
		t.Fatalf("create revision: %v", err)
	}
	if err := store.SetConfigRevisionSnapshots(context.Background(), revision.ID, db.CoreXray, "", previousPath); err != nil {
		t.Fatalf("set previous snapshot: %v", err)
	}
	restarts := 0
	cfg := &routerConfig{store: store, xrayConfigPath: configPath, coreScriptRunner: func(string) ([]byte, error) { restarts++; return nil, nil }}
	status, err := restoreRevision(context.Background(), cfg, revision.ID)
	if err != nil || status != "restored" || restarts != 1 {
		t.Fatalf("restore previous snapshot failed: status=%q restarts=%d err=%v", status, restarts, err)
	}
	data, err := os.ReadFile(configPath)
	if err != nil || string(data) != "previous" {
		t.Fatalf("previous config not restored: %q (%v)", data, err)
	}
	updated, err := store.GetConfigRevision(context.Background(), revision.ID)
	if err != nil || updated.Status != "rolled_back" || updated.Cores[0].RollbackStatus != "restored" {
		t.Fatalf("rollback state was not recorded: %+v (%v)", updated, err)
	}
}

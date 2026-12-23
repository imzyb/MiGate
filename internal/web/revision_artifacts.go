package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/imzyb/MiGate/internal/db"
	"github.com/imzyb/MiGate/internal/paths"
	runtimecmd "github.com/imzyb/MiGate/internal/runtime/command"
	"github.com/imzyb/MiGate/internal/singbox"
)

type revisionSnapshotStore interface {
	SetConfigRevisionSnapshots(context.Context, int64, string, string, string) error
	GetConfigRevision(context.Context, int64) (db.ConfigRevision, error)
	UpdateConfigRevisionCore(context.Context, int64, string, string, string, string, string, string, string) error
	UpdateConfigRevision(context.Context, int64, string, string) error
}

func snapshotRevisionInputs(ctx context.Context, cfg *routerConfig, revisionID int64, cores []string) error {
	if cfg == nil || cfg.store == nil || revisionID <= 0 {
		return nil
	}
	cfg.revisionSnapshotMu.Lock()
	defer cfg.revisionSnapshotMu.Unlock()
	store, ok := cfg.store.(revisionSnapshotStore)
	if !ok {
		return nil
	}
	for _, core := range cores {
		path := revisionCoreConfigPath(cfg, core)
		data, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read %s config before apply: %w", core, err)
		}
		directory := filepath.Join(revisionBackupDir(cfg), "revisions", strconv.FormatInt(revisionID, 10))
		if err := os.MkdirAll(directory, 0700); err != nil {
			return err
		}
		snapshotPath := filepath.Join(directory, core+"-previous.json")
		if err := writeSnapshot(snapshotPath, data); err != nil {
			return fmt.Errorf("write %s previous snapshot: %w", core, err)
		}
		if err := store.SetConfigRevisionSnapshots(ctx, revisionID, core, "", snapshotPath); err != nil {
			return err
		}
	}
	return nil
}

func snapshotRevisionPrevious(ctx context.Context, cfg *routerConfig, revisionID int64, core string) error {
	return snapshotRevisionInputs(ctx, cfg, revisionID, []string{core})
}

func saveRevisionAppliedConfig(ctx context.Context, cfg *routerConfig, revisionID int64, core string) error {
	if revisionID <= 0 || cfg == nil || cfg.store == nil {
		return nil
	}
	cfg.revisionSnapshotMu.Lock()
	defer cfg.revisionSnapshotMu.Unlock()
	store, ok := cfg.store.(revisionSnapshotStore)
	if !ok {
		return nil
	}
	path := revisionCoreConfigPath(cfg, core)
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		var candidate interface{}
		if db.NormalizeCore(core) == db.CoreXray {
			candidate = buildXrayGeneratedConfigPreview(ctx, cfg, path).Config
		} else {
			candidate = buildSingboxGeneratedConfigPreview(ctx, cfg).Config
		}
		if candidate == nil {
			return fmt.Errorf("generated %s config snapshot is unavailable", core)
		}
		data, err = json.MarshalIndent(candidate, "", "  ")
	}
	if err != nil {
		return err
	}
	directory := filepath.Join(revisionBackupDir(cfg), "revisions", strconv.FormatInt(revisionID, 10))
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	snapshotPath := filepath.Join(directory, core+"-applied.json")
	if err := writeSnapshot(snapshotPath, data); err != nil {
		return err
	}
	return store.SetConfigRevisionSnapshots(ctx, revisionID, core, snapshotPath, "")
}

func revisionBackupDir(cfg *routerConfig) string {
	if cfg != nil && cfg.revisionBackupDir != "" {
		return cfg.revisionBackupDir
	}
	return paths.BackupDir
}

func cleanupConfigRevisionSnapshots(ctx context.Context, cfg *routerConfig) error {
	if cfg == nil || cfg.store == nil {
		return nil
	}
	cfg.revisionSnapshotMu.Lock()
	defer cfg.revisionSnapshotMu.Unlock()
	store, ok := cfg.store.(interface {
		ListConfigRevisions(context.Context, int) ([]db.ConfigRevision, error)
	})
	if !ok {
		return nil
	}
	revisions, err := store.ListConfigRevisions(ctx, 200)
	if err != nil {
		return err
	}
	keep := map[string]bool{}
	for _, revision := range revisions {
		for _, core := range revision.Cores {
			if core.SnapshotPath != "" {
				keep[filepath.Clean(core.SnapshotPath)] = true
			}
			if core.PreviousSnapshotPath != "" {
				keep[filepath.Clean(core.PreviousSnapshotPath)] = true
			}
		}
	}
	root, err := filepath.Abs(filepath.Join(revisionBackupDir(cfg), "revisions"))
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(root)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		directory := filepath.Join(root, entry.Name())
		files, err := os.ReadDir(directory)
		if err != nil {
			return err
		}
		for _, file := range files {
			path := filepath.Join(directory, file.Name())
			if !file.IsDir() && !keep[filepath.Clean(path)] {
				if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
					return err
				}
			}
		}
		_ = os.Remove(directory)
	}
	return nil
}

func writeSnapshot(path string, data []byte) error {
	directory := filepath.Dir(path)
	temporary, err := os.CreateTemp(directory, ".snapshot-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	if err := temporary.Chmod(0600); err != nil {
		temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporary.Name(), path)
}

func revisionCoreConfigPath(cfg *routerConfig, core string) string {
	if db.NormalizeCore(core) == db.CoreXray {
		return xrayConfigPath(cfg)
	}
	return singbox.DefaultConfigPath
}

func restoreRevision(ctx context.Context, cfg *routerConfig, revisionID int64) (string, error) {
	if cfg == nil || cfg.store == nil {
		return "", fmt.Errorf("store unavailable")
	}
	store, ok := cfg.store.(revisionSnapshotStore)
	if !ok {
		return "", fmt.Errorf("revision store unavailable")
	}
	revision, err := store.GetConfigRevision(ctx, revisionID)
	if err != nil {
		return "", err
	}
	restored := 0
	for _, core := range revision.Cores {
		if core.PreviousSnapshotPath == "" {
			continue
		}
		data, err := os.ReadFile(core.PreviousSnapshotPath)
		if err != nil {
			_ = store.UpdateConfigRevisionCore(ctx, revisionID, core.Core, "", "", "", "", "failed", err.Error())
			return "", fmt.Errorf("read %s rollback snapshot: %w", core.Core, err)
		}
		target := revisionCoreConfigPath(cfg, core.Core)
		if err := restoreConfigFile(target, data); err != nil {
			_ = store.UpdateConfigRevisionCore(ctx, revisionID, core.Core, "", "", "", "", "failed", err.Error())
			return "", err
		}
		service := paths.XrayService
		if db.NormalizeCore(core.Core) == db.CoreSingbox {
			service = singbox.ServiceName()
		}
		if runner := cfg.coreScriptRunner; runner != nil {
			if _, err := runner("systemctl restart " + service); err != nil {
				_ = store.UpdateConfigRevisionCore(ctx, revisionID, core.Core, "", "", "", "", "failed", err.Error())
				return "", fmt.Errorf("restart %s after restoring snapshot: %w", core.Core, err)
			}
		} else if _, err := runtimecmd.RunOutput(ctx, "systemctl", "restart", service); err != nil {
			_ = store.UpdateConfigRevisionCore(ctx, revisionID, core.Core, "", "", "", "", "failed", err.Error())
			return "", fmt.Errorf("restart %s after restoring snapshot: %w", core.Core, err)
		}
		if err := store.UpdateConfigRevisionCore(ctx, revisionID, core.Core, "", "", "", "", "restored", ""); err != nil {
			return "", err
		}
		restored++
	}
	if restored == 0 {
		return "", fmt.Errorf("revision has no previous config snapshots")
	}
	if err := store.UpdateConfigRevision(ctx, revisionID, "rolled_back", "restored previous core config snapshots"); err != nil {
		return "", err
	}
	if cfg.coreCache != nil {
		cfg.coreCache.invalidate("xray-status", "singbox-status", "xray-version", "singbox-version")
	}
	return "restored", nil
}

func rollbackToRevision(ctx context.Context, cfg *routerConfig, targetID int64) (db.ConfigRevision, error) {
	defer func() {
		if err := cleanupConfigRevisionSnapshots(context.Background(), cfg); err != nil {
			log.Printf("core apply: clean configuration snapshots failed: %v", err)
		}
	}()
	if cfg == nil || cfg.store == nil {
		return db.ConfigRevision{}, fmt.Errorf("store unavailable")
	}
	store, ok := cfg.store.(revisionStore)
	if !ok {
		return db.ConfigRevision{}, fmt.Errorf("revision store unavailable")
	}
	target, err := store.GetConfigRevision(ctx, targetID)
	if err != nil {
		return db.ConfigRevision{}, err
	}
	cores := make([]string, 0, len(target.Cores))
	for _, core := range target.Cores {
		if core.SnapshotPath == "" {
			continue
		}
		cores = append(cores, core.Core)
	}
	if len(cores) == 0 {
		return db.ConfigRevision{}, fmt.Errorf("revision has no applied config snapshots")
	}
	version, err := cfg.store.ValidationConfigVersion(ctx)
	if err != nil {
		return db.ConfigRevision{}, err
	}
	rollback, err := store.CreateConfigRevision(ctx, db.CreateConfigRevisionParams{Reason: "回滚到 revision " + strconv.FormatInt(targetID, 10), Source: "rollback", ConfigVersion: version, Cores: cores})
	if err != nil {
		return db.ConfigRevision{}, err
	}
	if err := snapshotRevisionInputs(ctx, cfg, rollback.ID, cores); err != nil {
		_ = store.UpdateConfigRevision(ctx, rollback.ID, "failed", err.Error())
		return db.ConfigRevision{}, err
	}
	_ = store.UpdateConfigRevision(ctx, rollback.ID, "applying", "")
	for _, core := range target.Cores {
		if core.SnapshotPath == "" {
			continue
		}
		data, err := os.ReadFile(core.SnapshotPath)
		if err != nil {
			return failRevisionRollback(ctx, cfg, rollback.ID, core.Core, err)
		}
		if err := validateRevisionConfig(ctx, cfg, core.Core, data); err != nil {
			return failRevisionRollback(ctx, cfg, rollback.ID, core.Core, err)
		}
		if err := installRevisionConfig(ctx, cfg, core.Core, data); err != nil {
			return failRevisionRollback(ctx, cfg, rollback.ID, core.Core, err)
		}
		if err := saveRevisionAppliedConfig(ctx, cfg, rollback.ID, core.Core); err != nil {
			return failRevisionRollback(ctx, cfg, rollback.ID, core.Core, err)
		}
		_ = store.UpdateConfigRevisionCore(ctx, rollback.ID, core.Core, revisionHash(data), "passed", "applied", "passed", "none", "")
	}
	if err := store.UpdateConfigRevision(ctx, rollback.ID, "applied", ""); err != nil {
		return db.ConfigRevision{}, err
	}
	if cfg.coreCache != nil {
		cfg.coreCache.invalidate("xray-status", "singbox-status", "xray-version", "singbox-version")
	}
	return store.GetConfigRevision(ctx, rollback.ID)
}

func validateRevisionConfig(ctx context.Context, cfg *routerConfig, core string, data []byte) error {
	directory := filepath.Dir(revisionCoreConfigPath(cfg, core))
	temporary, err := os.CreateTemp(directory, ".rollback-check-*.json")
	if err != nil {
		return err
	}
	path := temporary.Name()
	defer os.Remove(path)
	if _, err := temporary.Write(data); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if db.NormalizeCore(core) == db.CoreSingbox {
		return singbox.CheckConfigPath(path)
	}
	output, err := runtimecmd.RunOutput(ctx, paths.XrayBinary, "run", "-test", "-c", path)
	if err != nil {
		return fmt.Errorf("Xray rejected the saved revision: %s", strings.TrimSpace(string(output)))
	}
	return nil
}

func installRevisionConfig(ctx context.Context, cfg *routerConfig, core string, data []byte) error {
	if db.NormalizeCore(core) == db.CoreSingbox {
		return singbox.ApplyConfig(data)
	}
	path := revisionCoreConfigPath(cfg, core)
	if err := restoreConfigFile(path, data); err != nil {
		return err
	}
	if runner := cfg.coreScriptRunner; runner != nil {
		_, err := runner("systemctl restart " + paths.XrayService)
		return err
	}
	_, err := runtimecmd.RunOutput(ctx, "systemctl", "restart", paths.XrayService)
	return err
}

func failRevisionRollback(ctx context.Context, cfg *routerConfig, revisionID int64, core string, cause error) (db.ConfigRevision, error) {
	store := cfg.store.(revisionStore)
	_ = store.UpdateConfigRevisionCore(ctx, revisionID, core, "", "passed", "failed", "failed", "none", cause.Error())
	rollbackStatus := "failed"
	if _, restoreErr := restoreRevision(ctx, cfg, revisionID); restoreErr == nil {
		rollbackStatus = "restored"
	} else if restoreErr.Error() == "revision has no previous config snapshots" {
		rollbackStatus = "none"
	} else {
		_ = store.UpdateConfigRevision(ctx, revisionID, "rollback_failed", cause.Error()+"\nrestore failed: "+restoreErr.Error())
		return db.ConfigRevision{}, fmt.Errorf("%w. restoring the previously running config also failed: %v", cause, restoreErr)
	}
	_ = store.UpdateConfigRevisionCore(ctx, revisionID, core, "", "passed", "failed", "failed", rollbackStatus, cause.Error())
	_ = store.UpdateConfigRevision(ctx, revisionID, "failed", cause.Error())
	return db.ConfigRevision{}, cause
}

func revisionHash(data []byte) string {
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

func restoreConfigFile(path string, data []byte) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0750); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(directory, ".rollback-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	if err := temporary.Chmod(0640); err != nil {
		temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporary.Name(), path)
}

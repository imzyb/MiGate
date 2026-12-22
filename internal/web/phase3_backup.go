package web

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/imzyb/MiGate/internal/db"
	"github.com/imzyb/MiGate/internal/paths"
	runtimecmd "github.com/imzyb/MiGate/internal/runtime/command"
)

func backupsHandler(cfg *routerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			indexExistingBackupArtifacts(r.Context(), cfg)
			writeJSON(w, 200, listBackupFiles(cfg))
			return
		}
		if r.Method != http.MethodPost {
			methodNotAllowed(w)
			return
		}
		if _, ok := decodeCoreActionPayload(w, r); !ok {
			return
		}
		s, ok := phase3StoreFor(cfg)
		if !ok {
			writeJSONError(w, 503, "operation_store_unavailable")
			return
		}
		op, err := s.CreateMaintenanceOperation(r.Context(), db.MaintenanceOperationParams{Type: "backup.create", Target: "migate", RequestedBy: cfg.authUsername, Status: "running", Stage: "creating"})
		if err != nil {
			writeJSONError(w, 500, "create_operation_failed")
			return
		}
		startTrackedOperation(cfg, op.ID, func(ctx context.Context) { runBackupOperation(ctx, cfg, op.ID) })
		writeJSON(w, 202, map[string]any{"operation_id": op.ID, "status": "accepted"})
	}
}
func listBackupFiles(cfg *routerConfig) []map[string]any {
	indexed := map[string]db.BackupArtifact{}
	if store, ok := phase3StoreFor(cfg); ok {
		items, err := store.ListBackupArtifacts(context.Background())
		if err == nil {
			for _, item := range items {
				indexed[item.Name] = item
			}
		}
	}
	entries, _ := os.ReadDir(revisionBackupDir(cfg))
	out := []map[string]any{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".tar.gz") {
			continue
		}
		i, err := e.Info()
		if err != nil {
			continue
		}
		if item, ok := indexed[e.Name()]; ok {
			if !i.Mode().IsRegular() {
				continue
			}
			out = append(out, map[string]any{"id": item.ID, "name": item.Name, "size": item.SizeBytes, "sha256": item.SHA256, "status": item.Status, "created_at": item.CreatedAt})
		} else {
			if !i.Mode().IsRegular() {
				continue
			}
			out = append(out, map[string]any{"id": int64(0), "name": e.Name(), "size": i.Size(), "sha256": "", "status": "legacy", "created_at": i.ModTime().UTC().Format(time.RFC3339)})
		}
	}
	return out
}

func indexExistingBackupArtifacts(ctx context.Context, cfg *routerConfig) {
	if cfg == nil {
		return
	}
	cfg.backupIndexOnce.Do(func() {
		cfg.maintenanceMu.Lock()
		defer cfg.maintenanceMu.Unlock()
		store, ok := phase3StoreFor(cfg)
		if !ok {
			return
		}
		known, err := store.ListBackupArtifacts(ctx)
		if err != nil {
			return
		}
		seen := map[string]bool{}
		for _, item := range known {
			seen[item.Name] = true
		}
		entries, err := os.ReadDir(revisionBackupDir(cfg))
		if err != nil {
			return
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".tar.gz") || seen[entry.Name()] {
				continue
			}
			path := filepath.Join(revisionBackupDir(cfg), entry.Name())
			info, err := entry.Info()
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			if _, err := inspectBackup(path); err != nil {
				continue
			}
			file, err := os.Open(path)
			if err != nil {
				continue
			}
			hasher := sha256.New()
			size, hashErr := io.Copy(hasher, file)
			closeErr := file.Close()
			if hashErr != nil || closeErr != nil {
				continue
			}
			_, _ = store.CreateBackupArtifact(ctx, entry.Name(), path, hex.EncodeToString(hasher.Sum(nil)), size)
		}
		_ = trimBackupArtifactFiles(ctx, cfg, "")
	})
}

func trimBackupArtifactFiles(ctx context.Context, cfg *routerConfig, protectedPath string) error {
	store, ok := cfg.store.(interface {
		BackupArtifactsToTrim(context.Context, int, string) ([]db.BackupArtifact, error)
		DeleteBackupArtifact(context.Context, int64) (string, error)
	})
	if !ok {
		return nil
	}
	paths, err := store.BackupArtifactsToTrim(ctx, 30, protectedPath)
	if err != nil {
		return err
	}
	root, err := filepath.Abs(revisionBackupDir(cfg))
	if err != nil {
		return err
	}
	for _, artifact := range paths {
		absolutePath, err := filepath.Abs(artifact.Path)
		if err != nil {
			return err
		}
		relativePath, err := filepath.Rel(root, absolutePath)
		if err != nil || relativePath == ".." || strings.HasPrefix(relativePath, ".."+string(filepath.Separator)) {
			return fmt.Errorf("backup artifact path is outside the backup directory")
		}
		if _, err := os.Lstat(absolutePath); err == nil {
			if !isBackupArtifactPath(cfg, absolutePath) {
				return fmt.Errorf("backup artifact path is not a regular file in the backup directory")
			}
			if err := os.Remove(absolutePath); err != nil && !os.IsNotExist(err) {
				return err
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		if _, err := store.DeleteBackupArtifact(ctx, artifact.ID); err != nil {
			return err
		}
	}
	return nil
}
func runBackupOperation(ctx context.Context, cfg *routerConfig, id int64) {
	cfg.maintenanceMu.Lock()
	defer cfg.maintenanceMu.Unlock()
	runBackupOperationLocked(ctx, cfg, id)
}

func runBackupOperationLocked(ctx context.Context, cfg *routerConfig, id int64, protectedPaths ...string) {
	store, ok := phase3StoreFor(cfg)
	if !ok {
		return
	}
	protectedPath := ""
	if len(protectedPaths) > 0 {
		protectedPath = protectedPaths[0]
	}
	if err := os.MkdirAll(revisionBackupDir(cfg), 0700); err != nil {
		_ = store.UpdateMaintenanceOperation(ctx, id, "failed", "creating", 0, err.Error(), "backup_dir_failed")
		return
	}
	path := filepath.Join(revisionBackupDir(cfg), "migate-backup-"+time.Now().UTC().Format("20060102-150405.000000000")+".tar.gz")
	staging, err := os.CreateTemp(filepath.Dir(path), ".migate-db-*.sqlite")
	if err != nil {
		_ = store.UpdateMaintenanceOperation(ctx, id, "failed", "snapshot", 0, err.Error(), "database_snapshot_failed")
		return
	}
	stagingPath := staging.Name()
	_ = staging.Close()
	_ = os.Remove(stagingPath)
	defer os.Remove(stagingPath)
	databaseStore, ok := cfg.store.(interface {
		BackupDatabaseTo(context.Context, string) error
		DatabasePath() string
	})
	if !ok {
		_ = store.UpdateMaintenanceOperation(ctx, id, "failed", "snapshot", 0, "database snapshot is unavailable", "database_snapshot_failed")
		return
	}
	if ctx.Err() != nil {
		_ = store.UpdateMaintenanceOperation(context.Background(), id, "cancelled", "cancelled", 0, "operation cancelled", "operation_cancelled")
		return
	}
	if err := databaseStore.BackupDatabaseTo(ctx, stagingPath); err != nil {
		if ctx.Err() != nil {
			_ = store.UpdateMaintenanceOperation(context.Background(), id, "cancelled", "cancelled", 0, "operation cancelled", "operation_cancelled")
			return
		}
		_ = store.UpdateMaintenanceOperation(ctx, id, "failed", "snapshot", 0, err.Error(), "database_snapshot_failed")
		return
	}
	databasePath := databaseStore.DatabasePath()
	if databasePath == "" {
		databasePath = paths.Database
	}
	databaseRelative, err := filepath.Rel(paths.DataDir, databasePath)
	if err != nil || databaseRelative == ".." || strings.HasPrefix(databaseRelative, ".."+string(filepath.Separator)) {
		_ = store.UpdateMaintenanceOperation(ctx, id, "failed", "snapshot", 0, "database path is outside the supported backup directory", "unsupported_database_path")
		return
	}
	if ctx.Err() != nil {
		_ = store.UpdateMaintenanceOperation(context.Background(), id, "cancelled", "cancelled", 0, "operation cancelled", "operation_cancelled")
		return
	}
	if err := writeBackupArchive(path, cfg.configDir, stagingPath, databasePath, paths.VersionsFile, cfg.totpKeyPath); err != nil {
		_ = store.UpdateMaintenanceOperation(ctx, id, "failed", "creating", 0, err.Error(), "backup_failed")
		return
	}
	if _, err := inspectBackup(path); err != nil {
		_ = os.Remove(path)
		_ = store.UpdateMaintenanceOperation(ctx, id, "failed", "verify", 0, err.Error(), "backup_invalid")
		return
	}
	if ctx.Err() != nil {
		_ = os.Remove(path)
		_ = store.UpdateMaintenanceOperation(context.Background(), id, "cancelled", "cancelled", 0, "operation cancelled", "operation_cancelled")
		return
	}
	file, err := os.Open(path)
	if err != nil {
		_ = os.Remove(path)
		_ = store.UpdateMaintenanceOperation(ctx, id, "failed", "verify", 0, err.Error(), "backup_read_failed")
		return
	}
	hasher := sha256.New()
	size, hashErr := io.Copy(hasher, file)
	closeErr := file.Close()
	if hashErr != nil || closeErr != nil {
		_ = os.Remove(path)
		_ = store.UpdateMaintenanceOperation(ctx, id, "failed", "verify", 0, "could not hash backup", "backup_hash_failed")
		return
	}
	name := filepath.Base(path)
	if _, err := store.CreateBackupArtifact(ctx, name, path, hex.EncodeToString(hasher.Sum(nil)), size); err != nil {
		_ = os.Remove(path)
		_ = store.UpdateMaintenanceOperation(ctx, id, "failed", "record", 0, err.Error(), "backup_record_failed")
		return
	}
	if err := trimBackupArtifactFiles(ctx, cfg, protectedPath); err != nil {
		_ = store.UpdateMaintenanceOperation(ctx, id, "succeeded", "completed", 100, name+"; retention cleanup failed: "+err.Error(), "backup_retention_failed")
		return
	}
	_ = store.UpdateMaintenanceOperation(ctx, id, "succeeded", "completed", 100, name, "")
}

func writeBackupArchive(destination, configDirectory, databaseCopy, databasePath, versionsFile, totpKeyFile string) error {
	databaseRelative, err := filepath.Rel(paths.DataDir, databasePath)
	if err != nil || databaseRelative == ".." || strings.HasPrefix(databaseRelative, ".."+string(filepath.Separator)) {
		return fmt.Errorf("database path is outside the supported backup directory")
	}
	file, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	compressed := gzip.NewWriter(file)
	archive := tar.NewWriter(compressed)
	writeErr := error(nil)
	configInfo, err := os.Stat(configDirectory)
	if err != nil {
		writeErr = fmt.Errorf("panel configuration is unavailable: %w", err)
	} else if !configInfo.IsDir() {
		writeErr = fmt.Errorf("panel configuration path is not a directory")
	} else {
		writeErr = addBackupTree(archive, configDirectory, "etc/migate")
	}
	if writeErr == nil {
		archiveName := filepath.ToSlash(filepath.Join("var/lib/migate", databaseRelative))
		writeErr = addBackupFile(archive, databaseCopy, archiveName)
	}
	if writeErr == nil {
		if _, err := os.Stat(versionsFile); err == nil {
			writeErr = addBackupFile(archive, versionsFile, "var/lib/migate/versions.json")
		}
	}
	if writeErr == nil && totpKeyFile != "" {
		if _, err := os.Lstat(totpKeyFile); err == nil {
			writeErr = addBackupFile(archive, totpKeyFile, "var/lib/migate/totp.key")
		} else if !os.IsNotExist(err) {
			writeErr = fmt.Errorf("TOTP encryption key is unavailable: %w", err)
		}
	}
	archiveErr := archive.Close()
	gzipErr := compressed.Close()
	fileErr := file.Close()
	if writeErr != nil {
		_ = os.Remove(destination)
		return writeErr
	}
	if archiveErr != nil {
		_ = os.Remove(destination)
		return archiveErr
	}
	if gzipErr != nil {
		_ = os.Remove(destination)
		return gzipErr
	}
	if fileErr != nil {
		_ = os.Remove(destination)
		return fileErr
	}
	return nil
}

func addBackupTree(archive *tar.Writer, source, archiveRoot string) error {
	return filepath.WalkDir(source, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("backup source contains a symbolic link")
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			return fmt.Errorf("backup source contains a non-regular file")
		}
		relative, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		name := archiveRoot
		if relative != "." {
			name = filepath.ToSlash(filepath.Join(archiveRoot, relative))
		}
		header, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		header.Name = name
		if err := archive.WriteHeader(header); err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(archive, file)
		closeErr := file.Close()
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	})
}

func addBackupFile(archive *tar.Writer, source, name string) error {
	info, err := os.Lstat(source)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("backup input is not a regular file")
	}
	file, err := os.Open(source)
	if err != nil {
		return err
	}
	header, err := tar.FileInfoHeader(info, "")
	if err != nil {
		_ = file.Close()
		return err
	}
	header.Name = name
	if err := archive.WriteHeader(header); err != nil {
		_ = file.Close()
		return err
	}
	_, copyErr := io.Copy(archive, file)
	closeErr := file.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}
func backupChildrenHandler(cfg *routerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			methodNotAllowed(w)
			return
		}
		parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/backups/"), "/"), "/")
		if len(parts) == 2 && parts[1] == "delete" && r.Method == http.MethodPost {
			if _, ok := decodeCoreActionPayload(w, r); !ok {
				return
			}
			id, err := strconv.ParseInt(parts[0], 10, 64)
			if err != nil {
				writeJSONError(w, 400, "invalid_backup_id")
				return
			}
			store, ok := phase3StoreFor(cfg)
			if !ok {
				writeJSONError(w, 503, "backup_store_unavailable")
				return
			}
			cfg.maintenanceMu.Lock()
			defer cfg.maintenanceMu.Unlock()
			_, path, err := store.GetBackupArtifact(r.Context(), id)
			if err != nil {
				writeJSONError(w, 404, "backup_not_found")
				return
			}
			if !isBackupArtifactPath(cfg, path) {
				writeJSONError(w, 400, "invalid_backup_path")
				return
			}
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				writeJSONError(w, 500, "backup_delete_failed")
				return
			}
			if _, err := store.DeleteBackupArtifact(r.Context(), id); err != nil {
				writeJSONError(w, 500, "backup_delete_failed")
				return
			}
			writeJSON(w, 200, map[string]string{"status": "deleted"})
			return
		}
		if len(parts) < 2 {
			writeJSONError(w, 404, "backup_action_not_found")
			return
		}
		id, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil {
			writeJSONError(w, 400, "invalid_backup_id")
			return
		}
		store, ok := phase3StoreFor(cfg)
		if !ok {
			writeJSONError(w, 503, "backup_store_unavailable")
			return
		}
		artifact, path, err := store.GetBackupArtifact(r.Context(), id)
		if err != nil {
			writeJSONError(w, 404, "backup_not_found")
			return
		}
		if !isBackupArtifactPath(cfg, path) {
			writeJSONError(w, 400, "invalid_backup_path")
			return
		}
		action := strings.Join(parts[1:], "/")
		switch action {
		case "verify", "restore/preview":
			if r.Method != http.MethodGet {
				methodNotAllowed(w)
				return
			}
			if err := verifyBackupDigest(path, artifact.SHA256); err != nil {
				writeJSONError(w, 400, "backup_checksum_failed", map[string]any{"detail": err.Error()})
				return
			}
			entries, err := inspectBackup(path)
			if err != nil {
				writeJSONError(w, 400, "backup_invalid", map[string]any{"detail": err.Error()})
				return
			}
			writeJSON(w, 200, map[string]any{"backup": artifact, "entries": entries, "restorable": true})
		case "restore":
			if r.Method != http.MethodPost {
				methodNotAllowed(w)
				return
			}
			if _, ok := decodeCoreActionPayload(w, r); !ok {
				return
			}
			if err := verifyBackupDigest(path, artifact.SHA256); err != nil {
				writeJSONError(w, 400, "backup_checksum_failed", map[string]any{"detail": err.Error()})
				return
			}
			if _, err := inspectBackup(path); err != nil {
				writeJSONError(w, 400, "backup_invalid", map[string]any{"detail": err.Error()})
				return
			}
			op, err := store.CreateMaintenanceOperation(r.Context(), db.MaintenanceOperationParams{Type: "backup.restore", Target: artifact.Name, RequestedBy: cfg.authUsername, Status: "queued", Stage: "protecting"})
			if err != nil {
				writeJSONError(w, 500, "create_operation_failed")
				return
			}
			startTrackedOperation(cfg, op.ID, func(ctx context.Context) { runRestoreOperation(ctx, cfg, op.ID, path) })
			writeJSON(w, 202, map[string]any{"operation_id": op.ID, "status": "accepted"})
		default:
			writeJSONError(w, 400, "unknown_backup_action")
		}
	}
}

func isBackupArtifactPath(cfg *routerConfig, path string) bool {
	root, err := filepath.Abs(revisionBackupDir(cfg))
	if err != nil {
		return false
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return false
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return false
	}
	info, err := os.Lstat(absolute)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	relative, err := filepath.Rel(root, resolved)
	return err == nil && relative != "." && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

func verifyBackupDigest(path, expected string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return err
	}
	if hex.EncodeToString(hasher.Sum(nil)) != expected {
		return fmt.Errorf("backup checksum does not match")
	}
	return nil
}

func inspectBackup(path string) ([]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	compressed, err := gzip.NewReader(file)
	if err != nil {
		return nil, err
	}
	defer compressed.Close()
	reader := tar.NewReader(compressed)
	entries := []string{}
	seen := map[string]bool{}
	var totalSize int64
	databaseFound := false
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		name := strings.TrimPrefix(filepath.ToSlash(header.Name), "./")
		if strings.HasPrefix(name, "/") || filepath.IsAbs(name) {
			return nil, fmt.Errorf("absolute archive path")
		}
		clean := filepath.ToSlash(filepath.Clean(name))
		if seen[clean] {
			return nil, fmt.Errorf("duplicate archive entry %s", clean)
		}
		seen[clean] = true
		isDatabaseFile := false
		if strings.HasPrefix(clean, "var/lib/migate/") && header.Typeflag == tar.TypeReg {
			isDatabaseFile = isSQLiteDatabaseEntry(reader, header.Size)
		}
		if isDatabaseFile {
			if databaseFound {
				return nil, fmt.Errorf("archive contains multiple database files")
			}
			databaseFound = true
		}
		if header.Size < 0 || header.Size > 2<<30 || totalSize > (4<<30)-header.Size {
			return nil, fmt.Errorf("archive exceeds size limit")
		}
		totalSize += header.Size
		if len(entries) >= 100000 {
			return nil, fmt.Errorf("archive contains too many entries")
		}
		if clean == ".." || strings.HasPrefix(clean, "../") {
			return nil, fmt.Errorf("archive path escapes root")
		}
		isDataDirectory := clean == "var/lib/migate" || strings.HasPrefix(clean, "var/lib/migate/") && (header.Typeflag == tar.TypeDir || isDatabaseFile || filepath.Ext(clean) == ".db" || clean == "var/lib/migate/versions.json" || clean == "var/lib/migate/totp.key")
		allowed := strings.HasPrefix(clean, "etc/migate/") || clean == "etc/migate" || isDataDirectory
		if !allowed {
			return nil, fmt.Errorf("unexpected archive entry %s", clean)
		}
		if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeDir {
			return nil, fmt.Errorf("unsupported archive entry type")
		}
		entries = append(entries, clean)
	}
	if !databaseFound {
		return nil, fmt.Errorf("database file is missing")
	}
	return entries, nil
}

func extractBackup(path, root string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	compressed, err := gzip.NewReader(file)
	if err != nil {
		return err
	}
	defer compressed.Close()
	reader := tar.NewReader(compressed)
	for {
		header, err := reader.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		name := filepath.Clean(filepath.FromSlash(strings.TrimPrefix(filepath.ToSlash(header.Name), "./")))
		destination := filepath.Join(root, name)
		relative, err := filepath.Rel(root, destination)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return fmt.Errorf("archive path escapes restore root")
		}
		if header.Typeflag == tar.TypeDir {
			if err := os.MkdirAll(destination, 0750); err != nil {
				return err
			}
			continue
		}
		if header.Typeflag != tar.TypeReg {
			return fmt.Errorf("unsupported archive entry type")
		}
		if err := os.MkdirAll(filepath.Dir(destination), 0750); err != nil {
			return err
		}
		fileMode := os.FileMode(header.Mode).Perm() & 0640
		if fileMode == 0 {
			fileMode = 0600
		}
		target, err := os.OpenFile(destination, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, fileMode)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(target, reader)
		closeErr := target.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		if err := os.Chmod(destination, fileMode); err != nil {
			return err
		}
	}
}

func runRestoreOperation(ctx context.Context, cfg *routerConfig, id int64, source string) {
	cfg.maintenanceMu.Lock()
	defer cfg.maintenanceMu.Unlock()
	store, ok := phase3StoreFor(cfg)
	if !ok {
		return
	}
	if err := verifyTrackedRestoreBackup(ctx, store, cfg, source); err != nil {
		_ = store.UpdateMaintenanceOperation(ctx, id, "failed", "verify", 0, err.Error(), "backup_validation_failed")
		return
	}
	protect, err := store.CreateMaintenanceOperation(ctx, db.MaintenanceOperationParams{Type: "backup.protection", Target: "restore", RequestedBy: cfg.authUsername, Status: "running", Stage: "protecting"})
	if err != nil {
		_ = store.UpdateMaintenanceOperation(ctx, id, "failed", "protecting", 0, err.Error(), "protection_backup_failed")
		return
	}
	runBackupOperationLocked(ctx, cfg, protect.ID, source)
	status, err := store.GetMaintenanceOperation(ctx, protect.ID)
	if err != nil || status.Status != "succeeded" {
		_ = store.UpdateMaintenanceOperation(ctx, id, "failed", "protecting", 0, "protective backup failed", "protection_backup_failed")
		return
	}
	artifacts, err := store.ListBackupArtifacts(ctx)
	if err != nil {
		_ = store.UpdateMaintenanceOperation(ctx, id, "failed", "protecting", 0, err.Error(), "protection_backup_failed")
		return
	}
	protectivePath := ""
	for _, artifact := range artifacts {
		if artifact.Name == status.Detail {
			_, protectivePath, err = store.GetBackupArtifact(ctx, artifact.ID)
			break
		}
	}
	if err != nil || protectivePath == "" {
		_ = store.UpdateMaintenanceOperation(ctx, id, "failed", "protecting", 0, "protective backup artifact was not recorded", "protection_backup_failed")
		return
	}
	databaseCloser, ok := cfg.store.(interface{ Close() error })
	if !ok {
		_ = store.UpdateMaintenanceOperation(ctx, id, "failed", "protecting", 0, "database cannot be closed safely for restore", "restore_database_close_unavailable")
		return
	}
	if err := databaseCloser.Close(); err != nil {
		_ = store.UpdateMaintenanceOperation(ctx, id, "failed", "protecting", 0, err.Error(), "restore_database_close_failed")
		return
	}
	if err := extractBackup(source, "/"); err != nil {
		failRestoreOperation(ctx, cfg, id, protectivePath, "restoring", err)
		return
	}
	databasePath, err := backupDatabasePath(source)
	if err != nil {
		failRestoreOperation(ctx, cfg, id, protectivePath, "locating_database", err)
		return
	}
	restoredStore, err := db.Open(ctx, databasePath)
	if err != nil {
		failRestoreOperation(ctx, cfg, id, protectivePath, "opening_restored_database", err)
		return
	}
	restoredOperation, err := restoredStore.CreateMaintenanceOperation(ctx, db.MaintenanceOperationParams{Type: "backup.restore", Target: filepath.Base(source), RequestedBy: cfg.authUsername, Status: "running", Stage: "restarting"})
	if err == nil {
		err = restoredStore.UpdateMaintenanceOperation(ctx, restoredOperation.ID, "succeeded", "completed", 100, "restore completed and panel restarting", "")
	}
	_ = restoredStore.Close()
	if err != nil {
		failRestoreOperation(ctx, cfg, id, protectivePath, "recording", err)
		return
	}
	if _, err := runtimecmd.RunOutput(ctx, "systemctl", "restart", paths.PanelService); err != nil {
		failRestoreOperation(ctx, cfg, id, protectivePath, "restarting", err)
		return
	}
	if output, err := runtimecmd.RunOutput(ctx, "systemctl", "is-active", paths.PanelService); err != nil || strings.TrimSpace(string(output)) != "active" {
		if err == nil {
			err = fmt.Errorf("MiGate service health check returned %s", strings.TrimSpace(string(output)))
		}
		failRestoreOperation(ctx, cfg, id, protectivePath, "health_check", err)
	}
}

func verifyTrackedRestoreBackup(ctx context.Context, store phase3Store, cfg *routerConfig, source string) error {
	if !isBackupArtifactPath(cfg, source) {
		return fmt.Errorf("backup path is outside the managed backup directory")
	}
	items, err := store.ListBackupArtifacts(ctx)
	if err != nil {
		return err
	}
	for _, item := range items {
		if item.Name != filepath.Base(source) {
			continue
		}
		_, storedPath, err := store.GetBackupArtifact(ctx, item.ID)
		if err != nil {
			return err
		}
		if filepath.Clean(storedPath) != filepath.Clean(source) {
			continue
		}
		if err := verifyBackupDigest(source, item.SHA256); err != nil {
			return err
		}
		_, err = inspectBackup(source)
		return err
	}
	return fmt.Errorf("backup artifact is not registered")
}

func backupDatabasePath(source string) (string, error) {
	file, err := os.Open(source)
	if err != nil {
		return "", err
	}
	defer file.Close()
	compressed, err := gzip.NewReader(file)
	if err != nil {
		return "", err
	}
	defer compressed.Close()
	reader := tar.NewReader(compressed)
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
		name := filepath.ToSlash(filepath.Clean(header.Name))
		if header.Typeflag == tar.TypeReg && strings.HasPrefix(name, "var/lib/migate/") && isSQLiteDatabaseEntry(reader, header.Size) {
			relative := strings.TrimPrefix(name, "var/lib/migate/")
			return filepath.Join(paths.DataDir, filepath.FromSlash(relative)), nil
		}
	}
	return "", fmt.Errorf("backup database path is missing")
}

func isSQLiteDatabaseEntry(reader io.Reader, size int64) bool {
	const sqliteHeader = "SQLite format 3\x00"
	if size < int64(len(sqliteHeader)) {
		return false
	}
	header := make([]byte, len(sqliteHeader))
	if _, err := io.ReadFull(reader, header); err != nil {
		return false
	}
	return string(header) == sqliteHeader
}

func failRestoreOperation(ctx context.Context, cfg *routerConfig, id int64, protectivePath, stage string, cause error) {
	recoveryErr := extractBackup(protectivePath, "/")
	if recoveryErr == nil {
		_, recoveryErr = runtimecmd.RunOutput(ctx, "systemctl", "restart", paths.PanelService)
	}
	databasePath := paths.Database
	if databaseStore, ok := cfg.store.(interface{ DatabasePath() string }); ok && databaseStore.DatabasePath() != "" {
		databasePath = databaseStore.DatabasePath()
	}
	store, err := db.Open(ctx, databasePath)
	if err != nil {
		return
	}
	defer store.Close()
	message := cause.Error()
	code := "restore_failed"
	if recoveryErr != nil {
		message += "; protective restore failed: " + recoveryErr.Error()
		code = "restore_rollback_failed"
	}
	_ = store.UpdateMaintenanceOperation(ctx, id, "failed", stage, 0, message, code)
}

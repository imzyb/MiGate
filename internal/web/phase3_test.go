package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/imzyb/MiGate/internal/db"
	"github.com/imzyb/MiGate/internal/paths"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPhaseThreeTOTPEncryptsAndRejectsReplay(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	cfg := &routerConfig{store: store, authEnabled: true, authUsername: "admin", authPassword: "stable-test-password", totpKeyPath: filepath.Join(t.TempDir(), "totp.key")}
	secret, err := randomTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := encryptTOTPSecret(cfg, secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfg.totpKeyPath, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := getTOTPKey(cfg); err != nil {
		t.Fatalf("read existing TOTP encryption key: %v", err)
	}
	keyInfo, err := os.Stat(cfg.totpKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	if keyInfo.Mode().Perm() != 0600 {
		t.Fatalf("TOTP encryption key mode=%v", keyInfo.Mode().Perm())
	}
	if err := store.SaveTOTPSettings(ctx, encrypted, true, time.Now().Unix()/30-1); err != nil {
		t.Fatal(err)
	}
	item, found, err := store.GetTOTPSettings(ctx)
	if err != nil || !found {
		t.Fatalf("read totp settings found=%v err=%v", found, err)
	}
	if strings.Contains(item.SecretCiphertext, secret) {
		t.Fatal("TOTP secret was stored in plaintext")
	}
	uri := totpURI("ops&engineering", secret)
	if strings.Contains(uri, "ops&engineering") || !strings.Contains(uri, "ops%26engineering") {
		t.Fatalf("TOTP account label was not escaped in URI: %s", uri)
	}
	code := totpCode(secret, time.Now().Unix()/30)
	if !verifyConfiguredTOTP(ctx, cfg, code) {
		t.Fatal("valid TOTP code was rejected")
	}
	if verifyConfiguredTOTP(ctx, cfg, code) {
		t.Fatal("TOTP code replay was accepted")
	}
}

func TestPhaseThreeRejectsSymbolicLinkForTOTPKey(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.WriteFile(target, make([]byte, 32), 0600); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(root, "totp.key")
	if err := os.Symlink(target, keyPath); err != nil {
		t.Fatal(err)
	}
	cfg := &routerConfig{authUsername: "admin", authPassword: "stable-test-password", totpKeyPath: keyPath}
	if _, err := getTOTPKey(cfg); err == nil {
		t.Fatal("TOTP encryption key symbolic link was accepted")
	}
}

func TestPhaseThreeTOTPLoginAndProtectedWrites(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	router := NewRouter(WithAuth("admin", "secret"), WithStore(store), WithTOTPKeyPath(filepath.Join(t.TempDir(), "totp.key")))
	request := func(method, path string, body []byte, cookies []*http.Cookie, code string) *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		req.Host = "panel.example.test"
		req.Header.Set("Origin", "http://panel.example.test")
		req.Header.Set("Content-Type", "application/json")
		if code != "" {
			req.Header.Set("X-MiGate-TOTP", code)
		}
		for _, cookie := range cookies {
			req.AddCookie(cookie)
		}
		router.ServeHTTP(response, req)
		return response
	}
	loginBody, _ := json.Marshal(map[string]string{"username": "admin", "password": "secret"})
	login := request(http.MethodPost, "/api/login", loginBody, nil, "")
	if login.Code != http.StatusOK {
		t.Fatalf("initial login status=%d body=%s", login.Code, login.Body.String())
	}
	setup := request(http.MethodPost, "/api/auth/totp/setup", []byte("{}"), login.Result().Cookies(), "")
	var setupPayload map[string]string
	if err := json.Unmarshal(setup.Body.Bytes(), &setupPayload); err != nil || setupPayload["secret"] == "" {
		t.Fatalf("setup response %s err=%v", setup.Body.String(), err)
	}
	code := totpCode(setupPayload["secret"], time.Now().Unix()/30)
	confirmBody, _ := json.Marshal(map[string]string{"code": code})
	confirm := request(http.MethodPost, "/api/auth/totp/confirm", confirmBody, login.Result().Cookies(), "")
	if confirm.Code != http.StatusOK {
		t.Fatalf("confirm status=%d body=%s", confirm.Code, confirm.Body.String())
	}
	totp, found, err := store.GetTOTPSettings(ctx)
	if err != nil || !found {
		t.Fatalf("read TOTP settings found=%v err=%v", found, err)
	}
	step := time.Now().Unix() / 30
	if err := store.SaveTOTPSettings(ctx, totp.SecretCiphertext, true, step-1); err != nil {
		t.Fatal(err)
	}
	withoutCode := request(http.MethodPut, "/api/settings", []byte("{}"), login.Result().Cookies(), "")
	if withoutCode.Code != http.StatusForbidden || !strings.Contains(withoutCode.Body.String(), "totp_required") {
		t.Fatalf("settings write without TOTP status=%d body=%s", withoutCode.Code, withoutCode.Body.String())
	}
	withCode := request(http.MethodPut, "/api/settings", []byte("{}"), login.Result().Cookies(), totpCode(setupPayload["secret"], step))
	if withCode.Code != http.StatusNotFound {
		t.Fatalf("TOTP-verified request did not reach handler, status=%d body=%s", withCode.Code, withCode.Body.String())
	}
}

func TestPhaseThreeTOTPFailuresUseLoginRateLimit(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	keyPath := filepath.Join(t.TempDir(), "totp.key")
	cfg := &routerConfig{store: store, authEnabled: true, authUsername: "admin", authPassword: "secret", totpKeyPath: keyPath}
	secret, err := randomTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := encryptTOTPSecret(cfg, secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveTOTPSettings(ctx, encrypted, true, time.Now().Unix()/30-1); err != nil {
		t.Fatal(err)
	}
	router := NewRouter(WithAuth("admin", "secret"), WithLoginRateLimit(1, time.Minute), WithStore(store), WithTOTPKeyPath(keyPath))
	body, err := json.Marshal(map[string]string{"username": "admin", "password": "secret"})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewReader(body))
	request.Host = "panel.example.test"
	request.Header.Set("Origin", "http://panel.example.test")
	first := httptest.NewRecorder()
	router.ServeHTTP(first, request)
	if first.Code != http.StatusUnauthorized || !strings.Contains(first.Body.String(), "totp_required") {
		t.Fatalf("first missing-code login status=%d body=%s", first.Code, first.Body.String())
	}
	second := httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewReader(body))
	request.Host = "panel.example.test"
	request.Header.Set("Origin", "http://panel.example.test")
	router.ServeHTTP(second, request)
	if second.Code != http.StatusTooManyRequests {
		t.Fatalf("second missing-code login status=%d body=%s", second.Code, second.Body.String())
	}
}

func TestPhaseThreeTOTPProtectsHighRiskRequests(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	cfg := &routerConfig{store: store, authEnabled: true, authUsername: "admin", authPassword: "stable-test-password", totpKeyPath: filepath.Join(t.TempDir(), "totp.key")}
	secret, _ := randomTOTPSecret()
	step := time.Now().Unix() / 30
	encrypted, err := encryptTOTPSecret(cfg, secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveTOTPSettings(ctx, encrypted, true, step-1); err != nil {
		t.Fatal(err)
	}
	protected := totpMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }), cfg)
	first := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/update", nil)
	request.Header.Set("X-MiGate-TOTP", totpCode(secret, step))
	protected.ServeHTTP(first, request)
	if first.Code != http.StatusNoContent {
		t.Fatalf("valid TOTP request status=%d body=%s", first.Code, first.Body.String())
	}
	replay := httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodPost, "/api/update", nil)
	request.Header.Set("X-MiGate-TOTP", totpCode(secret, step))
	protected.ServeHTTP(replay, request)
	if replay.Code != http.StatusForbidden {
		t.Fatalf("replayed TOTP request status=%d body=%s", replay.Code, replay.Body.String())
	}
}

func TestPhaseThreeHighRiskTOTPFailuresUseLoginRateLimit(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	cfg := &routerConfig{store: store, authEnabled: true, authUsername: "admin", authPassword: "secret", loginLimiter: newLoginLimiter(1, time.Minute), totpKeyPath: filepath.Join(t.TempDir(), "totp.key")}
	secret, err := randomTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := encryptTOTPSecret(cfg, secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveTOTPSettings(ctx, encrypted, true, time.Now().Unix()/30-1); err != nil {
		t.Fatal(err)
	}
	handler := totpMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }), cfg)
	request := httptest.NewRequest(http.MethodPost, "/api/settings", nil)
	request.Header.Set("X-MiGate-TOTP", "bad-code")
	first := httptest.NewRecorder()
	handler.ServeHTTP(first, request)
	if first.Code != http.StatusForbidden {
		t.Fatalf("first invalid TOTP status=%d body=%s", first.Code, first.Body.String())
	}
	second := httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodPost, "/api/settings", nil)
	request.Header.Set("X-MiGate-TOTP", "bad-code")
	handler.ServeHTTP(second, request)
	if second.Code != http.StatusTooManyRequests {
		t.Fatalf("second invalid TOTP status=%d body=%s", second.Code, second.Body.String())
	}
}

func TestPhaseThreeRecoveryCodeProtectsHighRiskRequests(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	cfg := &routerConfig{store: store, authEnabled: true, authUsername: "admin", authPassword: "stable-test-password", totpKeyPath: filepath.Join(t.TempDir(), "totp.key")}
	secret, err := randomTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := encryptTOTPSecret(cfg, secret)
	if err != nil {
		t.Fatal(err)
	}
	recoveryCode := "0123456789ABCDEF0123"
	if err := store.EnableTOTPWithRecoveryCodes(ctx, encrypted, time.Now().Unix()/30-1, []string{hashRecoveryCode(recoveryCode)}); err != nil {
		t.Fatal(err)
	}
	protected := totpMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }), cfg)
	request := httptest.NewRequest(http.MethodPost, "/api/health-center/actions", nil)
	request.Header.Set("X-MiGate-TOTP", strings.ToLower(recoveryCode))
	first := httptest.NewRecorder()
	protected.ServeHTTP(first, request)
	if first.Code != http.StatusNoContent {
		t.Fatalf("recovery code status=%d body=%s", first.Code, first.Body.String())
	}
	replay := httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodPost, "/api/health-center/actions", nil)
	request.Header.Set("X-MiGate-TOTP", recoveryCode)
	protected.ServeHTTP(replay, request)
	if replay.Code != http.StatusForbidden {
		t.Fatalf("replayed recovery code status=%d body=%s", replay.Code, replay.Body.String())
	}
	if hashRecoveryCode("0123456789abcdef0123") != hashRecoveryCode(recoveryCode) {
		t.Fatal("recovery code normalization is not case-insensitive")
	}
}

func TestPhaseThreeCSRFFailureDoesNotConsumeTOTP(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	cfg := &routerConfig{store: store, authEnabled: true, authUsername: "admin", authPassword: "stable-test-password", totpKeyPath: filepath.Join(t.TempDir(), "totp.key")}
	secret, err := randomTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := encryptTOTPSecret(cfg, secret)
	if err != nil {
		t.Fatal(err)
	}
	step := time.Now().Unix() / 30
	if err := store.SaveTOTPSettings(ctx, encrypted, true, step-1); err != nil {
		t.Fatal(err)
	}
	handler := csrfMiddleware(totpMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }), cfg), cfg)
	code := totpCode(secret, step)
	request := httptest.NewRequest(http.MethodPost, "/api/health-center/actions", nil)
	request.Header.Set("X-MiGate-TOTP", code)
	failedCSRF := httptest.NewRecorder()
	handler.ServeHTTP(failedCSRF, request)
	if failedCSRF.Code != http.StatusForbidden || !strings.Contains(failedCSRF.Body.String(), "csrf_origin_mismatch") {
		t.Fatalf("CSRF rejection status=%d body=%s", failedCSRF.Code, failedCSRF.Body.String())
	}
	request = httptest.NewRequest(http.MethodPost, "/api/health-center/actions", nil)
	request.Host = "panel.example.test"
	request.Header.Set("Origin", "http://panel.example.test")
	request.Header.Set("X-MiGate-TOTP", code)
	accepted := httptest.NewRecorder()
	handler.ServeHTTP(accepted, request)
	if accepted.Code != http.StatusNoContent {
		t.Fatalf("valid TOTP after CSRF rejection status=%d body=%s", accepted.Code, accepted.Body.String())
	}
}

func TestPhaseThreeBackupArchiveDigestAndSafeRestore(t *testing.T) {
	root := t.TempDir()
	config := filepath.Join(root, "config")
	if err := os.MkdirAll(config, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(config, "panel.json"), []byte("panel"), 0600); err != nil {
		t.Fatal(err)
	}
	database := filepath.Join(root, "snapshot.sqlite")
	sourceDB, err := db.Open(context.Background(), filepath.Join(root, "source.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	if err := sourceDB.BackupDatabaseTo(context.Background(), database); err != nil {
		_ = sourceDB.Close()
		t.Fatal(err)
	}
	if err := sourceDB.Close(); err != nil {
		t.Fatal(err)
	}
	versions := filepath.Join(root, "versions.json")
	if err := os.WriteFile(versions, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	totp := filepath.Join(root, "totp.key")
	if err := os.WriteFile(totp, []byte("secret-key"), 0600); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(root, "backup.tar.gz")
	if err := writeBackupArchive(backup, config, database, paths.Database, versions, totp); err != nil {
		t.Fatalf("write archive: %v", err)
	}
	if err := verifyBackupDigest(backup, digestFile(t, backup)); err != nil {
		t.Fatalf("valid checksum rejected: %v", err)
	}
	entries, err := inspectBackup(backup)
	if err != nil {
		t.Fatalf("inspect backup: %v", err)
	}
	if !containsPhase3String(entries, "etc/migate/panel.json") || !containsPhase3String(entries, "var/lib/migate/migate.db") || !containsPhase3String(entries, "var/lib/migate/totp.key") {
		t.Fatalf("backup entries missing required data: %v", entries)
	}
	restored := filepath.Join(root, "restore")
	if err := os.MkdirAll(restored, 0700); err != nil {
		t.Fatal(err)
	}
	if err := extractBackup(backup, restored); err != nil {
		t.Fatalf("extract backup: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(restored, "etc/migate/panel.json"))
	if err != nil || string(data) != "panel" {
		t.Fatalf("restored config=%q err=%v", data, err)
	}
	customDatabasePath := filepath.Join(paths.DataDir, "migate-custom.sqlite")
	customBackup := filepath.Join(root, "custom-backup.tar.gz")
	if err := writeBackupArchive(customBackup, config, database, customDatabasePath, versions, totp); err != nil {
		t.Fatalf("write custom database path archive: %v", err)
	}
	if _, err := inspectBackup(customBackup); err != nil {
		t.Fatalf("inspect custom database path archive: %v", err)
	}
	if got, err := backupDatabasePath(customBackup); err != nil || got != customDatabasePath {
		t.Fatalf("custom database path=%q err=%v", got, err)
	}
}

func TestPhaseThreeAuditCSVFormulaFieldsAreEscaped(t *testing.T) {
	for _, value := range []string{"=1+1", " +SUM(A1:A2)"} {
		if escaped := auditCSVField(value); !strings.HasPrefix(escaped, "'") {
			t.Fatalf("CSV formula value %q was not escaped: %q", value, escaped)
		}
	}
	if plain := auditCSVField("normal action"); plain != "normal action" {
		t.Fatalf("ordinary audit field changed to %q", plain)
	}
}

func digestFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
func containsPhase3String(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}

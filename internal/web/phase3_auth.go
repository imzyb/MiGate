package web

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/imzyb/MiGate/internal/metrics"
)

type totpPayload struct {
	Code         string `json:"code"`
	RecoveryCode string `json:"recovery_code"`
	Password     string `json:"password"`
}

type auditResponseWriter struct {
	http.ResponseWriter
	status int
}

func (w *auditResponseWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}
func (w *auditResponseWriter) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(data)
}
func (w *auditResponseWriter) Flush() {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}
func (w *auditResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func auditMiddleware(next http.Handler, cfg *routerConfig) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") || !isAPIWriteRequest(r) || r.URL.Path == "/api/login" {
			next.ServeHTTP(w, r)
			return
		}
		recorder := &auditResponseWriter{ResponseWriter: w}
		next.ServeHTTP(recorder, r)
		status := recorder.status
		if status == 0 {
			status = http.StatusOK
		}
		outcome := "succeeded"
		code := ""
		switch {
		case status == http.StatusAccepted:
			outcome = "accepted"
		case status >= 400:
			outcome = "failed"
			code = "http_" + strconv.Itoa(status)
		}
		auditPhase3(r.Context(), cfg, r, strings.ToLower(r.Method)+" "+r.URL.Path, r.URL.Path, outcome, code, "")
	})
}

func totpStatusHandler(cfg *routerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			methodNotAllowed(w)
			return
		}
		s, ok := phase3StoreFor(cfg)
		if !ok {
			writeJSON(w, 200, map[string]any{"enabled": false})
			return
		}
		item, exists, err := s.GetTOTPSettings(r.Context())
		if err != nil {
			writeJSONError(w, 500, "totp_status_failed")
			return
		}
		writeJSON(w, 200, map[string]any{"enabled": exists && item.Enabled, "updated_at": item.UpdatedAt})
	}
}
func totpSetupHandler(cfg *routerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			methodNotAllowed(w)
			return
		}
		secret, err := randomTOTPSecret()
		if err != nil {
			writeJSONError(w, 500, "totp_setup_failed")
			return
		}
		cfg.totpSetupMu.Lock()
		cfg.totpSetupSecret = secret
		cfg.totpSetupMu.Unlock()
		auditPhase3(r.Context(), cfg, r, "totp.setup", "auth", "accepted", "", "")
		writeJSON(w, 200, map[string]string{"secret": secret, "otpauth_uri": totpURI(cfg.authUsername, secret)})
	}
}
func totpConfirmHandler(cfg *routerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			methodNotAllowed(w)
			return
		}
		if totpRequestRateLimited(cfg, r) {
			writeJSONError(w, http.StatusTooManyRequests, "login_rate_limited")
			return
		}
		var p totpPayload
		if err := decodeJSONBody(r, &p); err != nil {
			writeJSONError(w, 400, "invalid_json")
			return
		}
		cfg.totpSetupMu.Lock()
		secret := cfg.totpSetupSecret
		cfg.totpSetupMu.Unlock()
		if secret == "" || !validTOTP(secret, p.Code, time.Now()) {
			recordTOTPFailure(cfg, r)
			writeJSONError(w, 403, "invalid_totp")
			return
		}
		s, ok := phase3StoreFor(cfg)
		if !ok {
			writeJSONError(w, 503, "totp_store_unavailable")
			return
		}
		codes, err := makeRecoveryCodes(8)
		if err != nil {
			writeJSONError(w, 500, "recovery_codes_generate_failed")
			return
		}
		hashes := make([]string, len(codes))
		for i, c := range codes {
			hashes[i] = hashRecoveryCode(c)
		}
		encrypted, err := encryptTOTPSecret(cfg, secret)
		if err != nil {
			writeJSONError(w, 500, "totp_key_unavailable")
			return
		}
		if err := s.EnableTOTPWithRecoveryCodes(r.Context(), encrypted, time.Now().Unix()/30, hashes); err != nil {
			writeJSONError(w, 500, "recovery_codes_save_failed")
			return
		}
		cfg.totpSetupMu.Lock()
		cfg.totpSetupSecret = ""
		cfg.totpSetupMu.Unlock()
		writeJSON(w, 200, map[string]any{"enabled": true, "recovery_codes": codes})
	}
}
func totpDisableHandler(cfg *routerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			methodNotAllowed(w)
			return
		}
		if totpRequestRateLimited(cfg, r) {
			writeJSONError(w, http.StatusTooManyRequests, "login_rate_limited")
			return
		}
		var p totpPayload
		if err := decodeJSONBody(r, &p); err != nil {
			writeJSONError(w, 400, "invalid_json")
			return
		}
		s, ok := phase3StoreFor(cfg)
		if !ok {
			writeJSONError(w, 503, "totp_store_unavailable")
			return
		}
		if !verifyConfiguredTOTP(r.Context(), cfg, p.Code) {
			recovered := false
			if p.RecoveryCode != "" {
				recovered, _ = s.ConsumeTOTPRecoveryCode(r.Context(), hashRecoveryCode(p.RecoveryCode))
			}
			if !recovered && p.Code != "" {
				recovered, _ = s.ConsumeTOTPRecoveryCode(r.Context(), hashRecoveryCode(p.Code))
			}
			if !recovered {
				recordTOTPFailure(cfg, r)
				writeJSONError(w, 403, "invalid_totp")
				return
			}
		}
		if err := s.DisableTOTP(r.Context()); err != nil {
			writeJSONError(w, 500, "totp_disable_failed")
			return
		}
		writeJSON(w, 200, map[string]string{"status": "disabled"})
	}
}
func totpRecoveryCodesHandler(cfg *routerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			methodNotAllowed(w)
			return
		}
		if totpRequestRateLimited(cfg, r) {
			writeJSONError(w, http.StatusTooManyRequests, "login_rate_limited")
			return
		}
		var p totpPayload
		if err := decodeJSONBody(r, &p); err != nil {
			writeJSONError(w, 400, "invalid_json")
			return
		}
		s, ok := phase3StoreFor(cfg)
		if !ok {
			writeJSONError(w, 503, "totp_store_unavailable")
			return
		}
		if !verifyConfiguredTOTP(r.Context(), cfg, p.Code) {
			recovered := false
			if p.RecoveryCode != "" {
				recovered, _ = s.ConsumeTOTPRecoveryCode(r.Context(), hashRecoveryCode(p.RecoveryCode))
			}
			if !recovered && p.Code != "" {
				recovered, _ = s.ConsumeTOTPRecoveryCode(r.Context(), hashRecoveryCode(p.Code))
			}
			if !recovered {
				recordTOTPFailure(cfg, r)
				writeJSONError(w, 403, "invalid_totp")
				return
			}
		}
		codes, err := makeRecoveryCodes(8)
		if err != nil {
			writeJSONError(w, 500, "recovery_codes_generate_failed")
			return
		}
		hashes := make([]string, len(codes))
		for i, c := range codes {
			hashes[i] = hashRecoveryCode(c)
		}
		if err := s.ReplaceTOTPRecoveryCodes(r.Context(), hashes); err != nil {
			writeJSONError(w, 500, "recovery_codes_save_failed")
			return
		}
		writeJSON(w, 200, map[string]any{"recovery_codes": codes})
	}
}
func verifyConfiguredTOTP(ctx context.Context, cfg *routerConfig, code string) bool {
	s, ok := phase3StoreFor(cfg)
	if !ok {
		return false
	}
	item, exists, err := s.GetTOTPSettings(ctx)
	if err != nil || !exists || !item.Enabled {
		return false
	}
	secret, err := decryptTOTPSecret(cfg, item.SecretCiphertext)
	step := matchingTOTPStep(secret, code, time.Now())
	if err != nil || step <= item.LastStep {
		return false
	}
	accepted, err := s.AdvanceTOTPStep(ctx, step)
	return err == nil && accepted
}
func verifyConfiguredTOTPWithoutReplay(ctx context.Context, cfg *routerConfig, code string) bool {
	s, ok := phase3StoreFor(cfg)
	if !ok {
		return false
	}
	item, exists, err := s.GetTOTPSettings(ctx)
	if err != nil || !exists || !item.Enabled {
		return false
	}
	secret, err := decryptTOTPSecret(cfg, item.SecretCiphertext)
	return err == nil && validTOTP(secret, code, time.Now())
}
func totpMiddleware(next http.Handler, cfg *routerConfig) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isAPIWriteRequest(r) || cfg == nil || !cfg.authEnabled || !totpRouteRequiresCode(r.Method, r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		s, ok := phase3StoreFor(cfg)
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		item, exists, err := s.GetTOTPSettings(r.Context())
		if err != nil {
			writeJSONError(w, 503, "totp_status_unavailable")
			return
		}
		if !exists || !item.Enabled {
			next.ServeHTTP(w, r)
			return
		}
		keys := loginRateLimitKeys(r, cfg.authUsername, cfg.trustProxy)
		if cfg.loginLimiter != nil && !cfg.loginLimiter.allow(keys...) {
			metrics.RecordRateLimitBlock("login")
			writeJSONError(w, http.StatusTooManyRequests, "login_rate_limited")
			return
		}
		code := strings.TrimSpace(r.Header.Get("X-MiGate-TOTP"))
		verified := verifyConfiguredTOTP(r.Context(), cfg, code)
		if !verified {
			used, consumeErr := s.ConsumeTOTPRecoveryCode(r.Context(), hashRecoveryCode(code))
			verified = consumeErr == nil && used
		}
		if !verified {
			recordTOTPFailure(cfg, r)
			writeJSONError(w, 403, "totp_required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func recordTOTPFailure(cfg *routerConfig, r *http.Request) {
	if cfg == nil || cfg.loginLimiter == nil {
		return
	}
	keys := loginRateLimitKeys(r, cfg.authUsername, cfg.trustProxy)
	if cfg.loginLimiter.recordFailure(keys...) {
		metrics.RecordRateLimitBlock("login")
	}
}

func totpRequestRateLimited(cfg *routerConfig, r *http.Request) bool {
	if cfg == nil || cfg.loginLimiter == nil {
		return false
	}
	keys := loginRateLimitKeys(r, cfg.authUsername, cfg.trustProxy)
	if cfg.loginLimiter.allow(keys...) {
		return false
	}
	metrics.RecordRateLimitBlock("login")
	return true
}

func totpRouteRequiresCode(method, path string) bool {
	if method == http.MethodGet || method == http.MethodHead {
		return false
	}
	switch path {
	case "/api/certificates/preflight", "/api/outbounds/import/preview", "/api/outbounds/speedtest-all", "/api/outbound-subscriptions/preview":
		return false
	}
	if strings.HasSuffix(path, "/ping") {
		return false
	}
	return strings.HasPrefix(path, "/api/xray/") || strings.HasPrefix(path, "/api/singbox/") || strings.HasPrefix(path, "/api/update") || strings.HasPrefix(path, "/api/certificates") || strings.HasPrefix(path, "/api/config-revisions/") || path == "/api/health-center/actions" || strings.HasPrefix(path, "/api/inbounds") || strings.HasPrefix(path, "/api/outbounds") || strings.HasPrefix(path, "/api/outbound-subscriptions") || strings.HasPrefix(path, "/api/routing-rules") || strings.HasPrefix(path, "/api/sessions/") || strings.HasPrefix(path, "/api/operations/") || path == "/api/auth/password/change" || path == "/api/settings" || path == "/api/restart" || path == "/api/backups" || strings.HasPrefix(path, "/api/backups/")
}

func makeRecoveryCodes(n int) ([]string, error) {
	out := make([]string, n)
	for i := range out {
		b := make([]byte, 10)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		out[i] = strings.ToUpper(hex.EncodeToString(b))
	}
	return out, nil
}
func hashRecoveryCode(c string) string {
	s := sha256.Sum256([]byte(strings.ToUpper(strings.TrimSpace(c))))
	return hex.EncodeToString(s[:])
}
func randomTOTPSecret() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b), nil
}
func totpURI(account, secret string) string {
	label := strings.ReplaceAll(url.QueryEscape(account), "+", "%20")
	return "otpauth://totp/MiGate:" + label + "?secret=" + secret + "&issuer=MiGate&algorithm=SHA1&digits=6&period=30"
}
func validTOTP(secret, code string, now time.Time) bool {
	return matchingTOTPStep(secret, code, now) >= 0
}

func matchingTOTPStep(secret, code string, now time.Time) int64 {
	if len(strings.TrimSpace(code)) != 6 {
		return -1
	}
	current := now.Unix() / 30
	for step := current + 1; step >= current-1; step-- {
		if totpCode(secret, step) == strings.TrimSpace(code) {
			return step
		}
	}
	return -1
}
func totpCode(secret string, counter int64) string {
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil {
		return ""
	}
	msg := make([]byte, 8)
	binary.BigEndian.PutUint64(msg, uint64(counter))
	mac := hmac.New(sha1.New, raw)
	_, _ = mac.Write(msg)
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 15
	v := (uint32(sum[off])&127)<<24 | uint32(sum[off+1])<<16 | uint32(sum[off+2])<<8 | uint32(sum[off+3])
	return fmt.Sprintf("%06d", v%1000000)
}
func getTOTPKey(cfg *routerConfig) ([]byte, error) {
	if cfg == nil {
		return nil, fmt.Errorf("TOTP configuration unavailable")
	}
	cfg.totpSetupMu.Lock()
	defer cfg.totpSetupMu.Unlock()
	if cfg.totpKeyPath != "" {
		key, err := readTOTPKey(cfg.totpKeyPath)
		if err == nil {
			return key, nil
		}
		if !os.IsNotExist(err) {
			return nil, err
		}
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(cfg.totpKeyPath), 0700); err != nil {
			return nil, err
		}
		file, err := os.OpenFile(cfg.totpKeyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			if os.IsExist(err) {
				return readTOTPKey(cfg.totpKeyPath)
			}
			return nil, err
		}
		if _, err := file.Write(key); err != nil {
			_ = file.Close()
			_ = os.Remove(cfg.totpKeyPath)
			return nil, err
		}
		if err := file.Close(); err != nil {
			return nil, err
		}
		return key, nil
	}
	s := sha256.Sum256([]byte("migate-totp:" + cfg.authUsername + ":" + cfg.currentPanelPassword()))
	return s[:], nil
}

func readTOTPKey(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("TOTP encryption key is not a regular file")
	}
	if err := os.Chmod(path, 0600); err != nil {
		return nil, err
	}
	key, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("invalid TOTP encryption key")
	}
	return key, nil
}

func encryptTOTPSecret(cfg *routerConfig, secret string) (string, error) {
	key, err := getTOTPKey(cfg)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.RawStdEncoding.EncodeToString(g.Seal(nonce, nonce, []byte(secret), nil)), nil
}
func decryptTOTPSecret(cfg *routerConfig, value string) (string, error) {
	data, err := base64.RawStdEncoding.DecodeString(value)
	if err != nil {
		return "", err
	}
	key, err := getTOTPKey(cfg)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	g, err := cipher.NewGCM(block)
	if err != nil || len(data) < g.NonceSize() {
		return "", fmt.Errorf("invalid totp secret")
	}
	plain, err := g.Open(nil, data[:g.NonceSize()], data[g.NonceSize():], nil)
	return string(plain), err
}

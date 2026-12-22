package web

import (
	"net/http"
	"path/filepath"
	"strings"

	settingssvc "github.com/imzyb/MiGate/internal/service/settings"
)

func settingsHandler(cfg *routerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cfg.configDir == "" {
			writeJSONError(w, http.StatusNotFound, "settings_not_available")
			return
		}
		configPath := filepath.Join(cfg.configDir, "panel.json")
		service := settingsService(configPath)
		switch r.Method {
		case http.MethodGet:
			settings, err := service.Get()
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, "read_config_failed")
				return
			}
			writeJSON(w, http.StatusOK, settings)
		case http.MethodPut:
			var req settingssvc.Request
			if err := decodeJSONBody(r, &req); err != nil {
				writeJSONError(w, http.StatusBadRequest, "invalid_json")
				return
			}
			if err := service.Update(req); err != nil {
				writeJSONError(w, http.StatusInternalServerError, panelSettingsErrorCode(err))
				return
			}
			writeJSON(w, http.StatusOK, StatusResponse{Status: "ok"})
		default:
			methodNotAllowed(w)
		}
	}
}

func panelSettingsErrorCode(err error) string {
	if err != nil && strings.Contains(err.Error(), "hash password") {
		return "hash_password_failed"
	}
	return "write_config_failed"
}

func settingsService(configPath string) settingssvc.Service {
	return settingssvc.Service{
		ConfigPath:     configPath,
		HashPassword:   HashPanelPassword,
		IsPasswordHash: IsPanelPasswordHash,
	}
}

func writePanelPasswordToConfig(configPath, hashedPassword string) error {
	return settingsService(configPath).SetPasswordHash(hashedPassword)
}

func passwordChangeHandler(cfg *routerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			methodNotAllowed(w)
			return
		}
		var payload struct {
			CurrentPassword string `json:"current_password"`
			NewPassword     string `json:"new_password"`
		}
		if err := decodeJSONBody(r, &payload); err != nil {
			writeJSONError(w, 400, "invalid_json")
			return
		}
		if !cfg.verifyPanelPassword(payload.CurrentPassword) {
			auditPhase3(r.Context(), cfg, r, "auth.password.change", "auth", "rejected", "invalid_password", "")
			writeJSONError(w, 403, "invalid_credentials")
			return
		}
		if len(payload.NewPassword) < 12 {
			writeJSONError(w, 400, "password_too_short")
			return
		}
		if cfg.configDir == "" {
			writeJSONError(w, 503, "password_change_unavailable")
			return
		}
		hash, err := HashPanelPassword(payload.NewPassword)
		if err != nil {
			writeJSONError(w, 500, "hash_password_failed")
			return
		}
		if err := writePanelPasswordToConfig(panelConfigPath(cfg.configDir), hash); err != nil {
			writeJSONError(w, 500, "write_config_failed")
			return
		}
		cfg.setPanelPassword(hash)
		if cfg.store != nil {
			if cookie, err := r.Cookie("migate_session"); err == nil {
				_, _ = cfg.store.RevokeOtherSessions(r.Context(), hashToken(cookie.Value))
			}
		}
		auditPhase3(r.Context(), cfg, r, "auth.password.change", "auth", "succeeded", "", "")
		writeJSON(w, 200, map[string]string{"status": "changed"})
	}
}

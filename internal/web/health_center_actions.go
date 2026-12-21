package web

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/imzyb/MiGate/internal/db"
)

type healthCenterActionRequest struct {
	Core    string `json:"core"`
	Action  string `json:"action"`
	Confirm bool   `json:"confirm"`
}

func healthCenterActionHandler(cfg *routerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			methodNotAllowed(w)
			return
		}
		var request healthCenterActionRequest
		if err := decodeJSONBody(r, &request); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid_json")
			return
		}
		requestedCore := strings.ToLower(strings.TrimSpace(request.Core))
		if requestedCore != db.CoreXray && requestedCore != db.CoreSingbox && requestedCore != "singbox" {
			writeJSONError(w, http.StatusBadRequest, "unknown_core")
			return
		}
		core := db.NormalizeCore(requestedCore)
		switch strings.ToLower(strings.TrimSpace(request.Action)) {
		case "validate":
			if core == db.CoreXray {
				writeJSON(w, http.StatusOK, validateXrayConfig(r.Context(), cfg))
			} else {
				writeJSON(w, http.StatusOK, validateSingboxConfig(r.Context(), cfg))
			}
		case "apply", "restart":
			if !request.Confirm {
				writeJSONError(w, http.StatusForbidden, "confirmation_required")
				return
			}
			body, _ := json.Marshal(map[string]bool{"confirm": true, "allow_system_changes": true})
			cloned := r.Clone(r.Context())
			cloned.Body = io.NopCloser(bytes.NewReader(body))
			cloned.Header.Set("Content-Type", "application/json")
			if request.Action == "apply" && core == db.CoreXray {
				xrayApplyHandler(cfg).ServeHTTP(w, cloned)
				return
			}
			if request.Action == "apply" {
				singboxApplyHandler(cfg).ServeHTTP(w, cloned)
				return
			}
			coreServiceControlHandler(core, "restart", cfg.coreScriptRunner).ServeHTTP(w, cloned)
		default:
			writeJSONError(w, http.StatusBadRequest, "unknown_action")
		}
	}
}

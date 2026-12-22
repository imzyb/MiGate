package web

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/imzyb/MiGate/internal/paths"
)

func NewRouter(options ...Option) http.Handler {
	cfg := routerConfig{
		xrayController:    defaultXrayController{},
		singboxRuntime:    defaultSingboxRuntime{},
		socks5PoolURL:     defaultSocks5PoolURL,
		httpPoolURL:       defaultHTTPPoolURL,
		httpsPoolURL:      defaultHTTPSPoolURL,
		updateCheckURL:    defaultUpdateCheckURL,
		revisionBackupDir: paths.BackupDir,
		totpKeyPath:       paths.DataDir + "/totp.key",
		loginLimiter:      newLoginLimiter(defaultLoginFailureLimit, defaultLoginCooldown),
		loginFailureLimit: defaultLoginFailureLimit,
		loginCooldown:     defaultLoginCooldown,
		coreScriptRunner:  runCoreScript,
		singboxApplier:    tryApplySingboxWithRuntime,
		autoCoreApply:     true,
	}
	for _, option := range options {
		option(&cfg)
	}
	// A store that can persist login blocks (the real *db.Store) keeps them across restarts.
	if store, ok := cfg.store.(loginRateLimitStore); ok {
		cfg.loginLimiter = newPersistentLoginLimiter(store, cfg.loginFailureLimit, cfg.loginCooldown)
	}
	mux := http.NewServeMux()
	trafficCache := newTrafficViewCache(2 * time.Second)
	trafficAnalyticsCache := newTrafficAnalyticsCache(trafficAnalyticsCacheTTL)
	coreCache := newCoreStatusCache(3 * time.Second)
	cfg.coreCache = coreCache
	if cfg.applyJobs == nil {
		cfg.applyJobs = newCoreApplyJobManager()
	}
	if cfg.operationCancels == nil {
		cfg.operationCancels = map[int64]context.CancelFunc{}
	}
	if cfg.coreApplyTimeout <= 0 {
		cfg.coreApplyTimeout = 2 * time.Minute
	}
	recoverInterruptedRevisions(context.Background(), &cfg)
	if store, ok := cfg.store.(interface {
		RecoverStaleMaintenanceOperations(context.Context, time.Duration) error
	}); ok {
		_ = store.RecoverStaleMaintenanceOperations(context.Background(), 15*time.Minute)
	}
	go indexExistingBackupArtifacts(context.Background(), &cfg)
	mux.Handle("/assets/", staticAssetsHandler())
	mux.Handle("/favicon.svg", staticRootAssetHandler("/favicon.svg"))
	mux.Handle("/favicon.ico", staticRootAssetHandler("/favicon.ico"))
	mux.HandleFunc("/login", loginPageHandler(&cfg))
	registerAPIRoutes(mux, &cfg, trafficCache, trafficAnalyticsCache, coreCache)
	mux.HandleFunc("/sub/", subscriptionHandler(&cfg))
	mux.HandleFunc("/", spaHandler(cfg.basePath))
	handler := totpMiddleware(mux, &cfg)
	handler = csrfMiddleware(handler, &cfg)
	handler = auditMiddleware(handler, &cfg)
	handler = authMiddleware(handler, &cfg)
	handler = requestIDMiddleware(handler)
	handler = metricsMiddleware(handler)
	handler = securityHeadersMiddleware(handler, &cfg)
	if cfg.basePath != "" {
		return basePathMiddleware(handler, cfg.basePath)
	}
	return handler
}

func normalizeBasePath(basePath string) string {
	basePath = strings.TrimSpace(basePath)
	if basePath == "" || basePath == "/" {
		return ""
	}
	if !strings.HasPrefix(basePath, "/") {
		basePath = "/" + basePath
	}
	return strings.TrimRight(basePath, "/")
}

func basePathMiddleware(next http.Handler, basePath string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isRootStaticAsset(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == basePath {
			target := basePath + "/"
			if r.URL.RawQuery != "" {
				target += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, target, http.StatusPermanentRedirect)
			return
		}
		if r.URL.Path != basePath && !strings.HasPrefix(r.URL.Path, basePath+"/") {
			http.NotFound(w, r)
			return
		}
		cloned := r.Clone(r.Context())
		cloned.URL.Path = strings.TrimPrefix(r.URL.Path, basePath)
		if cloned.URL.Path == "" {
			cloned.URL.Path = "/"
		}
		cloned.URL.RawPath = ""
		next.ServeHTTP(w, cloned)
	})
}

func isRootStaticAsset(path string) bool {
	return path == "/favicon.svg" || path == "/favicon.ico"
}

func invalidateCoreCacheAfter(cache *coreStatusCache, keys []string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		next(w, r)
		if r.Method == http.MethodPost {
			cache.invalidate(keys...)
		}
	}
}

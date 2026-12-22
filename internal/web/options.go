package web

import (
	"context"
	"net"
	"strings"
	"time"

	certsvc "github.com/imzyb/MiGate/internal/service/cert"
	"github.com/imzyb/MiGate/internal/singbox"
	"github.com/imzyb/MiGate/internal/xray"
)

type Option func(*routerConfig)

func WithStore(store Store) Option {
	return func(cfg *routerConfig) {
		cfg.store = store
	}
}

func WithVersion(version string) Option {
	return func(cfg *routerConfig) {
		cfg.version = version
	}
}

func WithXrayController(controller XrayController) Option {
	return func(cfg *routerConfig) {
		cfg.xrayController = controller
	}
}

func WithSingboxRuntime(runtime SingboxRuntime) Option {
	return func(cfg *routerConfig) {
		if runtime != nil {
			cfg.singboxRuntime = runtime
		}
	}
}

func WithConfigDir(dir string) Option {
	return func(cfg *routerConfig) {
		cfg.configDir = dir
	}
}

func WithCertDir(dir string) Option {
	return func(cfg *routerConfig) {
		cfg.certDir = strings.TrimSpace(dir)
	}
}

func WithCertPreflightHooks(lookupIP func(context.Context, string) ([]net.IP, error), listenTCP func(string, string) (net.Listener, error)) Option {
	return func(cfg *routerConfig) {
		cfg.certLookupIP = lookupIP
		cfg.certListenTCP = listenTCP
	}
}

func WithCertIssuer(issuer certsvc.Issuer) Option {
	return func(cfg *routerConfig) {
		cfg.certIssuer = issuer
	}
}

func WithXrayConfigPath(path string) Option {
	return func(cfg *routerConfig) {
		path = strings.TrimSpace(path)
		if path != "" {
			cfg.xrayConfigPath = path
		}
	}
}

func WithBasePath(basePath string) Option {
	return func(cfg *routerConfig) {
		cfg.basePath = normalizeBasePath(basePath)
	}
}

func WithSocks5PoolURL(poolURL string) Option {
	return func(cfg *routerConfig) {
		cfg.socks5PoolURL = strings.TrimSpace(poolURL)
	}
}

func WithHTTPPoolURL(poolURL string) Option {
	return func(cfg *routerConfig) {
		cfg.httpPoolURL = strings.TrimSpace(poolURL)
	}
}

func WithHTTPSPoolURL(poolURL string) Option {
	return func(cfg *routerConfig) {
		cfg.httpsPoolURL = strings.TrimSpace(poolURL)
	}
}

func WithUpdateCheckURL(checkURL string) Option {
	return func(cfg *routerConfig) {
		cfg.updateCheckURL = strings.TrimSpace(checkURL)
	}
}

func WithUpdateStatusPath(statusPath string) Option {
	return func(cfg *routerConfig) {
		cfg.updateStatusPath = strings.TrimSpace(statusPath)
	}
}

func WithPublicHost(publicHost string) Option {
	return func(cfg *routerConfig) {
		cfg.publicHost = strings.TrimSpace(publicHost)
	}
}

func WithTrustedProxyHeaders(enabled bool) Option {
	return func(cfg *routerConfig) {
		cfg.trustProxy = enabled
	}
}

func WithLoginRateLimit(failureLimit int, cooldown time.Duration) Option {
	return func(cfg *routerConfig) {
		if failureLimit <= 0 {
			failureLimit = defaultLoginFailureLimit
		}
		if cooldown <= 0 {
			cooldown = defaultLoginCooldown
		}
		cfg.loginFailureLimit = failureLimit
		cfg.loginCooldown = cooldown
		cfg.loginLimiter = newLoginLimiter(failureLimit, cooldown)
	}
}

// WithStatsClient sets the stats client for traffic statistics.
func WithStatsClient(client xray.StatsClient) Option {
	return func(cfg *routerConfig) {
		cfg.statsClient = client
	}
}

func WithSingboxStatsClient(client singbox.StatsClient) Option {
	return func(cfg *routerConfig) {
		cfg.singboxStatsClient = client
	}
}

// WithCoreScriptRunner injects the executor used by core install/uninstall
// endpoints. Tests use this to avoid running privileged system changes.
func WithCoreScriptRunner(runner func(script string) ([]byte, error)) Option {
	return func(cfg *routerConfig) {
		cfg.coreScriptRunner = runner
	}
}

func WithSingboxApplier(applier func(ctx context.Context, store Store, runtime SingboxRuntime, strict bool) SingboxApplySummary) Option {
	return func(cfg *routerConfig) {
		if applier != nil {
			cfg.singboxApplier = applier
			cfg.singboxApplierSet = true
		}
	}
}

func WithSingboxProbe(probe SingboxProbe) Option {
	return func(cfg *routerConfig) {
		if probe != nil {
			cfg.singboxProbe = probe
		}
	}
}

func WithCoreSingboxListenerDiagnostics(listeners func(context.Context) []CoreListenerDiagnostic) Option {
	return func(cfg *routerConfig) {
		if listeners != nil {
			cfg.singboxListeners = func(ctx context.Context, _ *routerConfig) []CoreListenerDiagnostic {
				return listeners(ctx)
			}
		}
	}
}

func WithSingboxListenerDiagnostics(listeners func(context.Context) []SingboxListenerDiagnostic) Option {
	if listeners == nil {
		return func(*routerConfig) {}
	}
	return WithCoreSingboxListenerDiagnostics(func(ctx context.Context) []CoreListenerDiagnostic {
		return listeners(ctx)
	})
}

func WithXrayProbe(probe XrayProbe) Option {
	return func(cfg *routerConfig) {
		if probe != nil {
			cfg.xrayProbe = probe
		}
	}
}

func WithCoreXrayListenerDiagnostics(listeners func(context.Context) []CoreListenerDiagnostic) Option {
	return func(cfg *routerConfig) {
		if listeners != nil {
			cfg.xrayListeners = func(ctx context.Context, _ *routerConfig) []CoreListenerDiagnostic {
				return listeners(ctx)
			}
		}
	}
}

func WithXrayListenerDiagnostics(listeners func(context.Context) []CoreListenerDiagnostic) Option {
	return WithCoreXrayListenerDiagnostics(listeners)
}

func WithCoreApplyTimeout(timeout time.Duration) Option {
	return func(cfg *routerConfig) {
		cfg.coreApplyTimeout = timeout
	}
}

func WithCoreApplyRetryDelay(delay func(int) time.Duration) Option {
	return func(cfg *routerConfig) {
		cfg.coreApplyRetryDelay = delay
	}
}

func WithAutoCoreApply(enabled bool) Option {
	return func(cfg *routerConfig) {
		cfg.autoCoreApply = enabled
	}
}

func WithRevisionBackupDir(directory string) Option {
	return func(cfg *routerConfig) {
		if strings.TrimSpace(directory) != "" {
			cfg.revisionBackupDir = strings.TrimSpace(directory)
		}
	}
}

func WithTOTPKeyPath(path string) Option {
	return func(cfg *routerConfig) {
		if strings.TrimSpace(path) != "" {
			cfg.totpKeyPath = strings.TrimSpace(path)
		}
	}
}

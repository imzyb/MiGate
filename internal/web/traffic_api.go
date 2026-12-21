package web

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/imzyb/MiGate/internal/db"
	"golang.org/x/sync/singleflight"
)

const trafficStreamInterval = 5 * time.Second

type trafficView struct {
	inbounds         []db.Inbound
	trafficByInbound map[int64]inboundTrafficSummary
	trafficByClient  map[int64]clientTrafficSummary
}

type trafficViewCache struct {
	ttl       time.Duration
	mu        sync.Mutex
	expiresAt time.Time
	value     trafficView
	hasValue  bool
	now       func() time.Time
}

func newTrafficViewCache(ttl time.Duration) *trafficViewCache {
	return &trafficViewCache{ttl: ttl, now: time.Now}
}

const (
	trafficAnalyticsCacheTTL        = 10 * time.Second
	trafficAnalyticsCacheMaxEntries = 16
	trafficAnalyticsLoadTimeout     = 30 * time.Second
)

type trafficAnalyticsCacheKey struct {
	rangeKey string
	metric   string
	scope    string
	top      int
}

func (key trafficAnalyticsCacheKey) string() string {
	return fmt.Sprintf("%s/%s/%s/%d", key.rangeKey, key.metric, key.scope, key.top)
}

type trafficAnalyticsCacheEntry struct {
	response  TrafficV2AnalyticsResponse
	expiresAt time.Time
}

type trafficAnalyticsCache struct {
	ttl     time.Duration
	now     func() time.Time
	mu      sync.Mutex
	entries map[trafficAnalyticsCacheKey]trafficAnalyticsCacheEntry
	flight  singleflight.Group
}

func newTrafficAnalyticsCache(ttl time.Duration) *trafficAnalyticsCache {
	return &trafficAnalyticsCache{
		ttl:     ttl,
		now:     time.Now,
		entries: make(map[trafficAnalyticsCacheKey]trafficAnalyticsCacheEntry),
	}
}

func (c *trafficAnalyticsCache) get(ctx context.Context, key trafficAnalyticsCacheKey, load func(context.Context) (TrafficV2AnalyticsResponse, error)) (TrafficV2AnalyticsResponse, error) {
	if c == nil || c.ttl <= 0 {
		return load(ctx)
	}
	if response, ok := c.cached(key); ok {
		return response, nil
	}

	result := c.flight.DoChan(key.string(), func() (any, error) {
		if response, ok := c.cached(key); ok {
			return response, nil
		}
		loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), trafficAnalyticsLoadTimeout)
		defer cancel()
		response, err := load(loadCtx)
		if err != nil {
			return nil, err
		}
		c.store(key, response)
		return response, nil
	})
	select {
	case <-ctx.Done():
		return TrafficV2AnalyticsResponse{}, ctx.Err()
	case result := <-result:
		if result.Err != nil {
			return TrafficV2AnalyticsResponse{}, result.Err
		}
		return result.Val.(TrafficV2AnalyticsResponse), nil
	}
}

func (c *trafficAnalyticsCache) cached(key trafficAnalyticsCacheKey) (TrafficV2AnalyticsResponse, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok || !c.now().Before(entry.expiresAt) {
		delete(c.entries, key)
		return TrafficV2AnalyticsResponse{}, false
	}
	return entry.response, true
}

func (c *trafficAnalyticsCache) store(key trafficAnalyticsCacheKey, response TrafficV2AnalyticsResponse) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for existingKey, entry := range c.entries {
		if !now.Before(entry.expiresAt) {
			delete(c.entries, existingKey)
		}
	}
	if _, exists := c.entries[key]; !exists && len(c.entries) >= trafficAnalyticsCacheMaxEntries {
		var oldestKey trafficAnalyticsCacheKey
		var oldestExpiry time.Time
		for existingKey, entry := range c.entries {
			if oldestExpiry.IsZero() || entry.expiresAt.Before(oldestExpiry) {
				oldestKey = existingKey
				oldestExpiry = entry.expiresAt
			}
		}
		delete(c.entries, oldestKey)
	}
	c.entries[key] = trafficAnalyticsCacheEntry{response: response, expiresAt: now.Add(c.ttl)}
}

func (c *trafficViewCache) get(ctx context.Context, store Store) (trafficView, error) {
	if store == nil {
		return trafficView{}, fmt.Errorf("store_unavailable")
	}
	if c == nil || c.ttl <= 0 {
		return buildTrafficView(ctx, store)
	}
	now := c.now()
	c.mu.Lock()
	if c.hasValue && now.Before(c.expiresAt) {
		value := c.value
		c.mu.Unlock()
		return value, nil
	}
	c.mu.Unlock()

	value, err := buildTrafficView(ctx, store)
	if err != nil {
		return trafficView{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hasValue && c.now().Before(c.expiresAt) {
		return c.value, nil
	}
	c.value = value
	c.hasValue = true
	c.expiresAt = c.now().Add(c.ttl)
	return value, nil
}

func buildTrafficView(ctx context.Context, store Store) (trafficView, error) {
	inbounds, err := store.ListInboundTraffic(ctx)
	if err != nil {
		return trafficView{}, fmt.Errorf("list_inbounds_failed")
	}
	states, err := store.ListTrafficStates(ctx)
	if err != nil {
		return trafficView{}, fmt.Errorf("list_traffic_states_failed")
	}
	trafficByInbound, trafficByClient := summarizeTrafficFromStates(states, inbounds)
	return trafficView{inbounds: inbounds, trafficByInbound: trafficByInbound, trafficByClient: trafficByClient}, nil
}

func writeTrafficViewError(w http.ResponseWriter, err error) {
	switch err.Error() {
	case "store_unavailable":
		writeJSONError(w, http.StatusServiceUnavailable, err.Error())
	default:
		writeJSONError(w, http.StatusInternalServerError, err.Error())
	}
}

func selectedTrafficSeriesEngines(samples []db.TrafficSample, scopeType string, inbounds []db.Inbound) map[string]map[string]struct{} {
	expectedByScope := expectedTrafficSeriesEngines(scopeType, inbounds)
	sampleEngines := map[string]map[string]struct{}{}
	for _, sample := range samples {
		if strings.TrimSpace(sample.ScopeKey) == "" {
			continue
		}
		engine := normalizeTrafficEngine(sample.Engine)
		if engine == "" {
			continue
		}
		engines := sampleEngines[sample.ScopeKey]
		if engines == nil {
			engines = map[string]struct{}{}
			sampleEngines[sample.ScopeKey] = engines
		}
		engines[engine] = struct{}{}
	}
	selected := map[string]map[string]struct{}{}
	for scopeKey, expectedEngines := range expectedByScope {
		if len(expectedEngines) == 0 {
			continue
		}
		engines := sampleEngines[scopeKey]
		matched := map[string]struct{}{}
		for expectedEngine := range expectedEngines {
			if _, ok := engines[expectedEngine]; ok {
				matched[expectedEngine] = struct{}{}
			}
		}
		if len(matched) > 0 {
			selected[scopeKey] = matched
		}
	}
	return selected
}

func expectedTrafficSeriesEngines(scopeType string, inbounds []db.Inbound) map[string]map[string]struct{} {
	allowed := map[string]map[string]struct{}{}
	add := func(scopeKey, engine string) {
		scopeKey = strings.TrimSpace(scopeKey)
		engine = normalizeTrafficEngine(engine)
		if scopeKey == "" || engine == "" {
			return
		}
		engines := allowed[scopeKey]
		if engines == nil {
			engines = map[string]struct{}{}
			allowed[scopeKey] = engines
		}
		engines[engine] = struct{}{}
	}
	switch scopeType {
	case "client":
		for _, inbound := range inbounds {
			engine := expectedTrafficEngine(inbound.Protocol)
			for _, client := range inbound.Clients {
				add(clientTrafficStatsKey(client), engine)
			}
		}
	case "inbound":
		for _, inbound := range inbounds {
			add(inboundStatsKey(inbound), expectedTrafficEngine(inbound.Protocol))
		}
	}
	return allowed
}

package web

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/imzyb/MiGate/internal/db"
	"github.com/imzyb/MiGate/internal/singbox"
)

type fixedSingboxRuntime struct {
	capability singbox.Capability
}

func (r fixedSingboxRuntime) Capability(ctx context.Context) singbox.Capability {
	return r.capability
}

type countingSummaryStore struct {
	mu                       sync.Mutex
	inbounds                 []db.Inbound
	outbounds                []db.Outbound
	rules                    []db.RoutingRule
	states                   []db.TrafficState
	samples                  []db.TrafficSample
	trafficSampleLimits      []int
	trafficSampleWindowUntil []time.Time
	trafficAnalyticsBuckets  []int
	listInboundsErr          error
	listOutboundsErr         error
	listRulesErr             error
	listInboundsCalls        int
	listInboundTrafficCalls  int
	validationHashCalls      int
	validationVersionCalls   int
	validationVersion        int64
	listTrafficStatesCalls   int
	listTrafficSamplesCalls  int
}

func (s *countingSummaryStore) ListInbounds(ctx context.Context) ([]db.Inbound, error) {
	s.listInboundsCalls++
	if s.listInboundsErr != nil {
		return nil, s.listInboundsErr
	}
	return s.inbounds, nil
}

func (s *countingSummaryStore) ListInboundTraffic(ctx context.Context) ([]db.Inbound, error) {
	s.listInboundTrafficCalls++
	if s.listInboundsErr != nil {
		return nil, s.listInboundsErr
	}
	return s.inbounds, nil
}

func (s *countingSummaryStore) ValidationConfigHash(ctx context.Context) (string, error) {
	s.validationHashCalls++
	if s.listInboundsErr != nil {
		return "", s.listInboundsErr
	}
	return (validationSnapshot{inbounds: s.inbounds, outbounds: s.outbounds, rules: s.rules}).cacheKey(), nil
}

func (s *countingSummaryStore) ValidationConfigVersion(ctx context.Context) (int64, error) {
	s.validationVersionCalls++
	if s.listInboundsErr != nil {
		return 0, s.listInboundsErr
	}
	if s.validationVersion == 0 {
		s.validationVersion = 1
	}
	return s.validationVersion, nil
}

func (s *countingSummaryStore) InboundExists(ctx context.Context, id int64) (bool, error) {
	for _, inbound := range s.inbounds {
		if inbound.ID == id {
			return true, nil
		}
	}
	return false, nil
}

func (s *countingSummaryStore) FindInboundByPort(ctx context.Context, port int, excludeID int64) (db.Inbound, bool, error) {
	for _, inbound := range s.inbounds {
		if inbound.Port == port && inbound.ID != excludeID {
			return inbound, true, nil
		}
	}
	return db.Inbound{}, false, nil
}

func (s *countingSummaryStore) ListOutbounds(ctx context.Context) ([]db.Outbound, error) {
	if s.listOutboundsErr != nil {
		return nil, s.listOutboundsErr
	}
	return s.outbounds, nil
}

func (s *countingSummaryStore) ListRoutingRules(ctx context.Context) ([]db.RoutingRule, error) {
	if s.listRulesErr != nil {
		return nil, s.listRulesErr
	}
	return s.rules, nil
}

func (s *countingSummaryStore) GetSubscriptionByClientUUID(ctx context.Context, uuid string) (db.Inbound, db.Client, bool, error) {
	return db.Inbound{}, db.Client{}, false, nil
}
func (s *countingSummaryStore) GetSubscriptionByToken(ctx context.Context, token string) (db.Inbound, db.Client, bool, error) {
	return db.Inbound{}, db.Client{}, false, nil
}

func (s *countingSummaryStore) CreateInbound(ctx context.Context, params db.CreateInboundParams) (db.Inbound, error) {
	return db.Inbound{}, errors.New("not implemented")
}

func (s *countingSummaryStore) CreateOutbound(ctx context.Context, params db.CreateOutboundParams) (db.Outbound, error) {
	return db.Outbound{}, errors.New("not implemented")
}

func (s *countingSummaryStore) UpdateOutbound(ctx context.Context, id int64, params db.UpdateOutboundParams) (db.Outbound, error) {
	return db.Outbound{}, errors.New("not implemented")
}

func (s *countingSummaryStore) DeleteOutbound(ctx context.Context, id int64) error {
	return errors.New("not implemented")
}

func (s *countingSummaryStore) ReorderOutbounds(ctx context.Context, ids []int64) error {
	return errors.New("not implemented")
}

func (s *countingSummaryStore) ListOutboundSubscriptions(ctx context.Context) ([]db.OutboundSubscription, error) {
	return nil, nil
}

func (s *countingSummaryStore) GetOutboundSubscription(ctx context.Context, id int64) (db.OutboundSubscription, bool, error) {
	return db.OutboundSubscription{}, false, nil
}

func (s *countingSummaryStore) CreateOutboundSubscription(ctx context.Context, params db.CreateOutboundSubscriptionParams) (db.OutboundSubscription, error) {
	return db.OutboundSubscription{}, errors.New("not implemented")
}

func (s *countingSummaryStore) UpdateOutboundSubscription(ctx context.Context, id int64, params db.UpdateOutboundSubscriptionParams) (db.OutboundSubscription, error) {
	return db.OutboundSubscription{}, errors.New("not implemented")
}

func (s *countingSummaryStore) DeleteOutboundSubscription(ctx context.Context, id int64) error {
	return errors.New("not implemented")
}

func (s *countingSummaryStore) ReorderOutboundSubscriptions(ctx context.Context, ids []int64) error {
	return errors.New("not implemented")
}

func (s *countingSummaryStore) MarkOutboundSubscriptionFetch(ctx context.Context, id int64, fetchedAt time.Time, lastErr string, identities []string) error {
	return errors.New("not implemented")
}

func (s *countingSummaryStore) MaterializeSubscriptionOutbounds(ctx context.Context, subscriptionID int64, nodes []db.MaterializedSubscriptionOutbound, identities []string) ([]db.Outbound, error) {
	return nil, errors.New("not implemented")
}

func (s *countingSummaryStore) CreateRoutingRule(ctx context.Context, params db.CreateRoutingRuleParams) (db.RoutingRule, error) {
	return db.RoutingRule{}, errors.New("not implemented")
}

func (s *countingSummaryStore) UpdateRoutingRule(ctx context.Context, id int64, params db.UpdateRoutingRuleParams) (db.RoutingRule, error) {
	return db.RoutingRule{}, errors.New("not implemented")
}

func (s *countingSummaryStore) DeleteRoutingRule(ctx context.Context, id int64) error {
	return errors.New("not implemented")
}

func (s *countingSummaryStore) ReorderRoutingRules(ctx context.Context, ids []int64, expectedOrder ...int64) error {
	return errors.New("not implemented")
}

func (s *countingSummaryStore) CreateClient(ctx context.Context, params db.CreateClientParams) (db.Client, error) {
	return db.Client{}, errors.New("not implemented")
}

func (s *countingSummaryStore) DeleteInbound(ctx context.Context, id int64) error {
	return errors.New("not implemented")
}

func (s *countingSummaryStore) DeleteClient(ctx context.Context, id int64) error {
	return errors.New("not implemented")
}

func (s *countingSummaryStore) UpdateInbound(ctx context.Context, id int64, params db.UpdateInboundParams) (db.Inbound, error) {
	return db.Inbound{}, errors.New("not implemented")
}

func (s *countingSummaryStore) UpdateClient(ctx context.Context, id int64, params db.UpdateClientParams) (db.Client, error) {
	return db.Client{}, errors.New("not implemented")
}

func (s *countingSummaryStore) SetInboundEnabled(ctx context.Context, id int64, enabled bool) (db.Inbound, error) {
	return db.Inbound{}, errors.New("not implemented")
}

func (s *countingSummaryStore) SetOutboundEnabled(ctx context.Context, id int64, enabled bool) (db.Outbound, error) {
	return db.Outbound{}, errors.New("not implemented")
}

func (s *countingSummaryStore) SetClientEnabled(ctx context.Context, inboundID int64, id int64, enabled bool) (db.Client, error) {
	return db.Client{}, errors.New("not implemented")
}

func (s *countingSummaryStore) ResetClientTraffic(ctx context.Context, id int64) (db.Client, error) {
	return db.Client{}, errors.New("not implemented")
}

func (s *countingSummaryStore) ResetClientTrafficBaseline(ctx context.Context, id int64, baselines []db.TrafficRawStat) (db.Client, error) {
	return db.Client{}, errors.New("not implemented")
}

func (s *countingSummaryStore) GetClientTrafficUsage(ctx context.Context, statsKey string) (db.ClientTrafficUsage, bool, error) {
	return db.ClientTrafficUsage{}, false, nil
}

func (s *countingSummaryStore) GetClientTrafficUsageForClient(ctx context.Context, clientID int64) (db.ClientTrafficUsage, bool, error) {
	return db.ClientTrafficUsage{}, false, nil
}

func (s *countingSummaryStore) ListTrafficStates(ctx context.Context) ([]db.TrafficState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.listTrafficStatesCalls++
	return append([]db.TrafficState(nil), s.states...), nil
}

func (s *countingSummaryStore) ListTrafficSamples(ctx context.Context, scopeType string, since time.Time, limit int) ([]db.TrafficSample, error) {
	return s.ListTrafficSamplesWindow(ctx, scopeType, since, time.Time{}, limit)
}

func (s *countingSummaryStore) ListTrafficSamplesWindow(ctx context.Context, scopeType string, since time.Time, until time.Time, limit int) ([]db.TrafficSample, error) {
	s.listTrafficSamplesCalls++
	s.trafficSampleLimits = append(s.trafficSampleLimits, limit)
	s.trafficSampleWindowUntil = append(s.trafficSampleWindowUntil, until)
	filtered := []db.TrafficSample{}
	for _, sample := range s.samples {
		if sample.ScopeType == scopeType {
			filtered = append(filtered, sample)
		}
	}
	return filtered, nil
}

func (s *countingSummaryStore) ListTrafficAnalyticsSamples(ctx context.Context, params db.TrafficAnalyticsSampleParams) ([]db.TrafficSample, error) {
	s.listTrafficSamplesCalls++
	s.trafficSampleLimits = append(s.trafficSampleLimits, 0)
	s.trafficSampleWindowUntil = append(s.trafficSampleWindowUntil, params.Until)
	s.trafficAnalyticsBuckets = append(s.trafficAnalyticsBuckets, params.BucketSeconds)
	filtered := []db.TrafficSample{}
	for _, sample := range s.samples {
		if sample.ScopeType != params.ScopeType {
			continue
		}
		sampledAt, err := time.Parse(time.RFC3339Nano, sample.SampledAt)
		if err != nil {
			sampledAt, err = time.Parse(time.RFC3339, sample.SampledAt)
		}
		if err == nil {
			if !params.Since.IsZero() && sampledAt.Before(params.Since) {
				continue
			}
			if !params.Until.IsZero() && sampledAt.After(params.Until) {
				continue
			}
		}
		filtered = append(filtered, sample)
	}
	return filtered, nil
}

func (s *countingSummaryStore) setTrafficStates(states []db.TrafficState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.states = append([]db.TrafficState(nil), states...)
}

func readSSEFrame(t *testing.T, reader *bufio.Reader) string {
	t.Helper()
	frameCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		var b strings.Builder
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				errCh <- err
				return
			}
			if line == "\n" || line == "\r\n" {
				frameCh <- b.String()
				return
			}
			b.WriteString(line)
		}
	}()
	select {
	case frame := <-frameCh:
		return frame
	case err := <-errCh:
		t.Fatalf("read SSE frame: %v", err)
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for SSE frame")
	}
	return ""
}

func TestTrafficViewCacheSharesInboundsAndStatesAcrossHandlers(t *testing.T) {
	store := &countingSummaryStore{
		inbounds: []db.Inbound{{
			ID:       1,
			Protocol: "vless",
			Enabled:  true,
			Clients:  []db.Client{{ID: 10, StatsKey: "c_state", Email: "user@example.com", Enabled: true}},
		}},
		states: []db.TrafficState{
			{Engine: "xray", ScopeType: "client", ScopeKey: "c_state", TotalUp: 10, TotalDown: 20, Status: "ok", LastSeenAt: "2026-06-17T00:00:00Z"},
		},
	}
	cache := newTrafficViewCache(5 * time.Second)
	now := time.Unix(100, 0)
	cache.now = func() time.Time { return now }

	first, err := cache.get(context.Background(), store)
	if err != nil {
		t.Fatalf("first traffic view: %v", err)
	}
	second, err := cache.get(context.Background(), store)
	if err != nil {
		t.Fatalf("cached traffic view: %v", err)
	}
	if store.listInboundTrafficCalls != 1 || store.listInboundsCalls != 0 || store.listTrafficStatesCalls != 1 {
		t.Fatalf("expected cache hit to avoid repeated scans, traffic_inbounds=%d inbounds=%d states=%d", store.listInboundTrafficCalls, store.listInboundsCalls, store.listTrafficStatesCalls)
	}
	if first.trafficByInbound[1].Up != 0 || second.trafficByClient[10].Down != 20 {
		t.Fatalf("unexpected cached traffic view: first=%+v second=%+v", first, second)
	}

	now = now.Add(6 * time.Second)
	if _, err := cache.get(context.Background(), store); err != nil {
		t.Fatalf("expired traffic view: %v", err)
	}
	if store.listInboundTrafficCalls != 2 || store.listInboundsCalls != 0 || store.listTrafficStatesCalls != 2 {
		t.Fatalf("expected cache expiry to refresh lightweight scans, traffic_inbounds=%d inbounds=%d states=%d", store.listInboundTrafficCalls, store.listInboundsCalls, store.listTrafficStatesCalls)
	}
}

func TestOutboundStatsByProfileIDMapsGeneratedCoreTags(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339)
	states := []db.TrafficState{
		{Engine: "xray", ScopeType: "outbound", ScopeKey: "xray-out-42", TotalUp: 10, TotalDown: 20, RateUp: 1, RateDown: 2, Status: "ok", LastSeenAt: now},
		{Engine: "sing-box", ScopeType: "outbound", ScopeKey: "singbox-out-42", TotalUp: 30, TotalDown: 40, RateUp: 3, RateDown: 4, Status: "ok", LastSeenAt: now},
		{Engine: "xray", ScopeType: "outbound", ScopeKey: "xray-out-44-extra", TotalUp: 99, TotalDown: 99, LastSeenAt: now},
		{Engine: "xray", ScopeType: "outbound", ScopeKey: "direct", TotalUp: 88, TotalDown: 88, LastSeenAt: now},
	}
	mapped := outboundStatsByProfileID(states)
	if len(mapped) != 1 {
		t.Fatalf("expected one generated outbound profile stat, got %+v", mapped)
	}
	if got := mapped[42]; got.Up != 40 || got.Down != 60 || got.RateUp != 4 || got.RateDown != 6 || got.LastSeenAt != now || len(got.Engines) != 2 {
		t.Fatalf("unexpected aggregated outbound profile mapping: %+v", got)
	}
}

func TestOutboundStatsByProfileIDMarksStaleRates(t *testing.T) {
	staleSample := time.Now().UTC().Add(-trafficStateStaleAfter - time.Minute).Format(time.RFC3339)
	stats := outboundStatsByProfileID([]db.TrafficState{
		{Engine: "xray", ScopeType: "outbound", ScopeKey: "xray-out-42", TotalUp: 10, TotalDown: 20, RateUp: 3, RateDown: 4, Status: "ok", LastSeenAt: staleSample},
	})
	got := stats[42]
	if got.Up != 10 || got.Down != 20 || got.RateUp != 0 || got.RateDown != 0 || got.Status != "stale" {
		t.Fatalf("expected stale outbound rates to be zero while keeping totals, got %+v", got)
	}
}

func TestOutboundTrafficDetailsUsesLogicalOutboundTags(t *testing.T) {
	outbounds := []db.Outbound{{ID: 42, Tag: "proxy-a", Remark: "Proxy A", Protocol: "socks", Enabled: true}}
	stats := outboundStatsByProfileID([]db.TrafficState{
		{Engine: "xray", ScopeType: "outbound", ScopeKey: "xray-out-42", TotalUp: 10, TotalDown: 20, RateUp: 1.5, RateDown: 2.5, Status: "ok", LastSeenAt: "2026-06-17T00:00:00Z"},
	})
	details := outboundTrafficDetails(outbounds, stats)
	if len(details) != 1 {
		t.Fatalf("expected one outbound detail, got %+v", details)
	}
	got := details[0]
	if got["id"] != int64(42) || got["tag"] != "proxy-a" || got["traffic_up"] != int64(10) || got["traffic_down"] != int64(20) || got["traffic_engine"] != "xray" || got["traffic_last_seen_at"] != "2026-06-17T00:00:00Z" {
		t.Fatalf("unexpected outbound traffic detail: %+v", got)
	}
}

func TestOutboundTrafficDetailsShowsMixedEnginesForSharedProfile(t *testing.T) {
	outbounds := []db.Outbound{{ID: 42, Tag: "proxy-a", Remark: "Proxy A", Protocol: "socks", Enabled: true}}
	stats := outboundStatsByProfileID([]db.TrafficState{
		{Engine: "xray", ScopeType: "outbound", ScopeKey: "xray-out-42", TotalUp: 10, TotalDown: 20, Status: "ok", LastSeenAt: "2026-06-17T00:00:00Z"},
		{Engine: "singbox", ScopeType: "outbound", ScopeKey: "singbox-out-42", TotalUp: 30, TotalDown: 40, Status: "ok", LastSeenAt: "2026-06-17T00:01:00Z"},
	})
	details := outboundTrafficDetails(outbounds, stats)
	got := details[0]
	if got["traffic_up"] != int64(40) || got["traffic_down"] != int64(60) || got["traffic_total"] != int64(100) || got["traffic_engine"] != "mixed" {
		t.Fatalf("unexpected mixed outbound detail: %+v", got)
	}
	engines, ok := got["traffic_engines"].([]string)
	if !ok || len(engines) != 2 || engines[0] != "xray" || engines[1] != "singbox" {
		t.Fatalf("expected both engines in mixed outbound detail, got %+v", got["traffic_engines"])
	}
}

func TestBuildStatsResponseLoadsTrafficStatesOnceForDetails(t *testing.T) {
	store := &countingSummaryStore{
		inbounds: []db.Inbound{{
			ID:       1,
			Protocol: "vless",
			Clients:  []db.Client{{ID: 10, StatsKey: "c_state", Enabled: true}},
		}},
		outbounds: []db.Outbound{{ID: 42, Tag: "proxy-a", Protocol: "socks", Enabled: true}},
		states: []db.TrafficState{
			{Engine: "xray", ScopeType: "client", ScopeKey: "c_state", TotalUp: 10, TotalDown: 20, Status: "ok", LastSeenAt: "2026-06-17T00:00:00Z"},
			{Engine: "xray", ScopeType: "outbound", ScopeKey: "xray-out-42", TotalUp: 30, TotalDown: 40, Status: "ok", LastSeenAt: "2026-06-17T00:00:00Z"},
		},
	}
	response, err := buildStatsResponse(context.Background(), store, nil, true)
	if err != nil {
		t.Fatalf("build stats response: %v", err)
	}
	if store.listTrafficStatesCalls != 1 {
		t.Fatalf("expected detail response to load traffic states once, got %d", store.listTrafficStatesCalls)
	}
	if response["outbound_details"] == nil {
		t.Fatalf("expected outbound details in detail response: %+v", response)
	}
}

func TestBuildDashboardSummaryLoadsTrafficStatesForBusinessUsage(t *testing.T) {
	store := &countingSummaryStore{
		inbounds: []db.Inbound{{
			ID:       1,
			Protocol: "vless",
			Clients:  []db.Client{{ID: 10, StatsKey: "c_state", Enabled: true}},
		}},
		outbounds: []db.Outbound{{ID: 42, Tag: "proxy-a", Protocol: "socks", Enabled: true}},
		states: []db.TrafficState{
			{Engine: "xray", ScopeType: "client", ScopeKey: "c_state", TotalUp: 10, TotalDown: 20, Status: "ok", LastSeenAt: "2026-06-17T00:00:00Z"},
			{Engine: "xray", ScopeType: "outbound", ScopeKey: "xray-out-42", TotalUp: 30, TotalDown: 40, Status: "ok", LastSeenAt: "2026-06-17T00:00:00Z"},
		},
	}
	cfg := &routerConfig{store: store, singboxRuntime: fixedSingboxRuntime{capability: singbox.Capability{V2RayAPIStats: true, Checked: true}}}
	summary, err := buildDashboardSummary(context.Background(), cfg)
	if err != nil {
		t.Fatalf("build dashboard summary: %v", err)
	}
	if store.listTrafficStatesCalls != 1 {
		t.Fatalf("dashboard summary should load traffic states once, got %d calls", store.listTrafficStatesCalls)
	}
	if _, ok := summary["outbound_traffic"]; ok {
		t.Fatalf("dashboard summary should not include outbound_traffic: %+v", summary)
	}
}

func (s *countingSummaryStore) ApplyTrafficRawStats(ctx context.Context, stats []db.TrafficRawStat, observedAt time.Time) error {
	return errors.New("not implemented")
}

func (s *countingSummaryStore) MarkTrafficUnavailable(ctx context.Context, engine, status, message string, observedAt time.Time) error {
	return errors.New("not implemented")
}

func (s *countingSummaryStore) AddToBlacklist(ctx context.Context, tokenHash string, expiresAt time.Time, revoked bool) error {
	return errors.New("not implemented")
}

func (s *countingSummaryStore) IsBlacklisted(ctx context.Context, tokenHash string) (bool, error) {
	return false, errors.New("not implemented")
}

func (s *countingSummaryStore) RecordSessionTouch(ctx context.Context, tokenHash string) error {
	return errors.New("not implemented")
}

func (s *countingSummaryStore) PruneActiveSessions(ctx context.Context, maxActive int) error {
	return errors.New("not implemented")
}

func (s *countingSummaryStore) ListActiveSessions(ctx context.Context) ([]db.BlacklistedSession, error) {
	return nil, errors.New("not implemented")
}

func (s *countingSummaryStore) RevokeSession(ctx context.Context, id int64) error {
	return errors.New("not implemented")
}

func (s *countingSummaryStore) RevokeOtherSessions(ctx context.Context, currentTokenHash string) (int64, error) {
	return 0, errors.New("not implemented")
}

func TestDashboardSummaryCacheHitsExpiresAndRetriesErrors(t *testing.T) {
	store := &countingSummaryStore{
		inbounds: []db.Inbound{{
			ID:       1,
			Remark:   "cached",
			Protocol: "vless",
			Port:     443,
			Network:  "tcp",
			Security: "none",
			Enabled:  true,
			Clients:  []db.Client{{ID: 10, InboundID: 1, UUID: "uuid", Email: "a@example.com", Enabled: true}},
		}},
		outbounds: []db.Outbound{{ID: 1, Tag: "direct", Protocol: "freedom", Enabled: true}},
	}
	cache := newDashboardSummaryCache(5*time.Second, 30*time.Second)
	cfg := &routerConfig{store: store, singboxRuntime: fixedSingboxRuntime{capability: singbox.Capability{V2RayAPIStats: true, Checked: true}}}
	now := time.Unix(100, 0)
	cache.now = func() time.Time { return now }

	first, err := cache.get(context.Background(), cfg)
	if err != nil {
		t.Fatalf("first summary: %v", err)
	}
	second, err := cache.get(context.Background(), cfg)
	if err != nil {
		t.Fatalf("cached summary: %v", err)
	}
	if store.listInboundsCalls != 1 || store.listInboundTrafficCalls != 1 || store.validationVersionCalls != 1 || store.validationHashCalls != 0 {
		t.Fatalf("expected first build to read version, full validation, and lightweight summary once, full=%d light=%d version=%d hash=%d", store.listInboundsCalls, store.listInboundTrafficCalls, store.validationVersionCalls, store.validationHashCalls)
	}
	if first["generated_at"] != second["generated_at"] {
		t.Fatalf("expected cached generated_at to be reused: first=%v second=%v", first["generated_at"], second["generated_at"])
	}

	now = now.Add(6 * time.Second)
	if _, err := cache.get(context.Background(), cfg); err != nil {
		t.Fatalf("expired summary: %v", err)
	}
	if store.listInboundsCalls != 1 || store.listInboundTrafficCalls != 2 || store.validationVersionCalls != 2 || store.validationHashCalls != 0 {
		t.Fatalf("expected summary expiry with unchanged validation version to avoid full validation snapshot, full=%d light=%d version=%d hash=%d", store.listInboundsCalls, store.listInboundTrafficCalls, store.validationVersionCalls, store.validationHashCalls)
	}

	failing := &countingSummaryStore{listInboundsErr: errors.New("boom")}
	failingCfg := &routerConfig{store: failing, singboxRuntime: fixedSingboxRuntime{capability: singbox.Capability{V2RayAPIStats: true, Checked: true}}}
	failingCache := newDashboardSummaryCache(5 * time.Second)
	if _, err := failingCache.get(context.Background(), failingCfg); err == nil {
		t.Fatal("expected error from empty cache")
	}
	if _, err := failingCache.get(context.Background(), failingCfg); err == nil {
		t.Fatal("expected retry to call failing store again")
	}
	if failing.listInboundTrafficCalls != 2 {
		t.Fatalf("expected failed summaries not to be cached, got %d lightweight calls", failing.listInboundTrafficCalls)
	}
}

func TestDashboardSummaryValidationCacheRefreshesWhenLightConfigChanges(t *testing.T) {
	store := &countingSummaryStore{
		outbounds: []db.Outbound{{ID: 1, Tag: "direct", Protocol: "freedom", Enabled: true}},
	}
	cache := newDashboardSummaryCache(2*time.Second, 30*time.Second)
	cfg := &routerConfig{store: store, singboxRuntime: fixedSingboxRuntime{capability: singbox.Capability{V2RayAPIStats: true, Checked: true}}}
	now := time.Unix(100, 0)
	cache.now = func() time.Time { return now }

	first, err := cache.get(context.Background(), cfg)
	if err != nil {
		t.Fatalf("first summary: %v", err)
	}
	firstValidation := first["validation"].(map[string]configValidationResult)
	if firstValidation["singbox"].Inbounds != 0 {
		t.Fatalf("expected initial singbox validation to have no inbounds, got %+v", firstValidation["singbox"])
	}

	store.inbounds = []db.Inbound{{
		ID:       2,
		Remark:   "hy2",
		Protocol: "hysteria2",
		Port:     8443,
		Network:  "udp",
		Security: "tls",
		Enabled:  true,
		Clients:  []db.Client{{ID: 20, InboundID: 2, UUID: "client-uuid", Email: "hy2@example.com", Enabled: true}},
	}}
	store.validationVersion++
	now = now.Add(3 * time.Second)
	second, err := cache.get(context.Background(), cfg)
	if err != nil {
		t.Fatalf("second summary: %v", err)
	}
	secondValidation := second["validation"].(map[string]configValidationResult)
	if secondValidation["singbox"].Inbounds == firstValidation["singbox"].Inbounds {
		t.Fatalf("expected validation cache to refresh for changed lightweight config key, first=%+v second=%+v", firstValidation["singbox"], secondValidation["singbox"])
	}
	if secondValidation["singbox"].Inbounds != 1 {
		t.Fatalf("expected changed snapshot to rebuild singbox validation, got %+v", secondValidation["singbox"])
	}
}

func TestDashboardValidationCacheKeyIgnoresClientRuntimeTraffic(t *testing.T) {
	snapshot := validationSnapshot{
		inbounds: []db.Inbound{{
			ID:       1,
			UUID:     "inbound-uuid",
			Remark:   "edge",
			Protocol: "vless",
			Port:     443,
			Network:  "tcp",
			Security: "none",
			Enabled:  true,
			Clients: []db.Client{{
				ID:           10,
				InboundID:    1,
				UUID:         "client-uuid",
				CredentialID: "client-credential",
				Password:     "client-password",
				StatsKey:     "client-stats",
				Email:        "client@example.com",
				Enabled:      true,
				TrafficLimit: 1024,
				ExpiryAt:     1893456000,
			}},
		}},
		outbounds: []db.Outbound{{ID: 1, Tag: "direct", Protocol: "freedom", Enabled: true}},
		rules:     []db.RoutingRule{{ID: 1, InboundTag: "edge", OutboundID: 1, OutboundTag: "direct", Enabled: true}},
	}
	if snapshot.cacheKey() == "" {
		t.Fatal("validation snapshot cache key should remain stable without runtime traffic fields")
	}
}

func TestDashboardSummaryValidationCacheReusesWhenOnlyRuntimeTrafficChanges(t *testing.T) {
	store := &countingSummaryStore{
		inbounds: []db.Inbound{{
			ID:       1,
			Remark:   "runtime",
			Protocol: "hysteria2",
			Port:     8443,
			Network:  "udp",
			Security: "tls",
			Enabled:  true,
			Clients:  []db.Client{{ID: 10, InboundID: 1, UUID: "client-uuid", Password: "secret", StatsKey: "c_state", Email: "a@example.com", Enabled: true}},
		}},
		outbounds: []db.Outbound{{ID: 1, Tag: "direct", Protocol: "freedom", Enabled: true}},
		states:    []db.TrafficState{{Engine: "singbox", ScopeType: "client", ScopeKey: "c_state", TotalUp: 10, TotalDown: 20, Status: "ok", LastSeenAt: "2026-06-24T00:00:00Z"}},
	}
	cache := newDashboardSummaryCache(2*time.Second, 30*time.Second)
	cfg := &routerConfig{store: store, singboxRuntime: fixedSingboxRuntime{capability: singbox.Capability{V2RayAPIStats: true, Checked: true}}}
	now := time.Unix(100, 0)
	cache.now = func() time.Time { return now }

	first, err := cache.get(context.Background(), cfg)
	if err != nil {
		t.Fatalf("first summary: %v", err)
	}
	_ = first
	firstValidationExpiresAt := cache.validationExpiresAt
	store.states[0].TotalUp = 12345
	store.states[0].TotalDown = 67890
	now = now.Add(3 * time.Second)

	if _, err := cache.get(context.Background(), cfg); err != nil {
		t.Fatalf("second summary: %v", err)
	}
	if !cache.validationExpiresAt.Equal(firstValidationExpiresAt) {
		t.Fatalf("expected validation cache to be reused for runtime-only traffic changes, first expiry=%s second expiry=%s", firstValidationExpiresAt, cache.validationExpiresAt)
	}
	if store.listInboundsCalls != 1 || store.listInboundTrafficCalls != 2 {
		t.Fatalf("expected runtime-only summary refresh to reuse validation without full snapshot, full=%d light=%d", store.listInboundsCalls, store.listInboundTrafficCalls)
	}
}

func TestDashboardSummaryValidationCacheRefreshesWhenFullConfigOnlyFieldsChange(t *testing.T) {
	baseInbound := db.Inbound{
		ID:             1,
		UUID:           "inbound-uuid",
		Remark:         "edge",
		Protocol:       "vless",
		Core:           db.CoreXray,
		Port:           443,
		Network:        "ws",
		Security:       "tls",
		Enabled:        true,
		WsPath:         "/ws",
		TLSCertFile:    "/cert.pem",
		TLSKeyFile:     "/key.pem",
		RealityDest:    "example.com:443",
		RealityShortID: "abcd",
		Clients: []db.Client{{
			ID:           10,
			InboundID:    1,
			UUID:         "client-uuid",
			CredentialID: "client-credential",
			Password:     "client-password",
			StatsKey:     "client-stats",
			Email:        "client@example.com",
			Enabled:      true,
		}},
	}
	cases := []struct {
		name   string
		change func(*db.Inbound)
	}{
		{name: "ws path", change: func(inbound *db.Inbound) { inbound.WsPath = "/changed" }},
		{name: "tls cert", change: func(inbound *db.Inbound) { inbound.TLSCertFile = "/changed-cert.pem" }},
		{name: "tls key", change: func(inbound *db.Inbound) { inbound.TLSKeyFile = "/changed-key.pem" }},
		{name: "reality dest", change: func(inbound *db.Inbound) { inbound.RealityDest = "changed.example.com:443" }},
		{name: "reality short id", change: func(inbound *db.Inbound) { inbound.RealityShortID = "dcba" }},
		{name: "client credential", change: func(inbound *db.Inbound) { inbound.Clients[0].CredentialID = "changed-credential" }},
		{name: "client password", change: func(inbound *db.Inbound) { inbound.Clients[0].Password = "changed-password" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inbound := baseInbound
			inbound.Clients = append([]db.Client(nil), baseInbound.Clients...)
			store := &countingSummaryStore{
				inbounds:          []db.Inbound{inbound},
				outbounds:         []db.Outbound{{ID: 1, Tag: "direct", Protocol: "freedom", Enabled: true}},
				validationVersion: 1,
			}
			cache := newDashboardSummaryCache(2*time.Second, 30*time.Second)
			cfg := &routerConfig{store: store, singboxRuntime: fixedSingboxRuntime{capability: singbox.Capability{V2RayAPIStats: true, Checked: true}}}
			now := time.Unix(100, 0)
			cache.now = func() time.Time { return now }

			if _, err := cache.get(context.Background(), cfg); err != nil {
				t.Fatalf("first summary: %v", err)
			}
			firstValidationExpiresAt := cache.validationExpiresAt
			firstVersionKey := cache.validationKey
			changed := store.inbounds[0]
			changed.Clients = append([]db.Client(nil), store.inbounds[0].Clients...)
			tc.change(&changed)
			store.inbounds[0] = changed
			store.validationVersion++
			if cache.validationKey == fmt.Sprintf("v:%d", store.validationVersion) || firstVersionKey == "" {
				t.Fatalf("%s test did not start from a stable validation version key", tc.name)
			}
			now = now.Add(3 * time.Second)

			if _, err := cache.get(context.Background(), cfg); err != nil {
				t.Fatalf("second summary: %v", err)
			}
			if !cache.validationExpiresAt.After(firstValidationExpiresAt) {
				t.Fatalf("expected %s change to rebuild validation cache, first expiry=%s second expiry=%s", tc.name, firstValidationExpiresAt, cache.validationExpiresAt)
			}
			if cache.validationKey != fmt.Sprintf("v:%d", store.validationVersion) {
				t.Fatalf("expected %s change to store new validation version key, got %q", tc.name, cache.validationKey)
			}
			if store.listInboundsCalls != 2 || store.listInboundTrafficCalls != 2 || store.validationVersionCalls != 2 || store.validationHashCalls != 0 {
				t.Fatalf("expected hidden config version change to read full snapshot inside validation TTL, full=%d light=%d version=%d hash=%d", store.listInboundsCalls, store.listInboundTrafficCalls, store.validationVersionCalls, store.validationHashCalls)
			}
		})
	}
}

func TestDashboardValidationCacheKeyChangesForConfigFields(t *testing.T) {
	base := validationSnapshot{
		inbounds: []db.Inbound{{
			ID:             1,
			UUID:           "inbound-uuid",
			Remark:         "edge",
			Protocol:       "vless",
			Core:           db.CoreXray,
			Port:           443,
			Network:        "tcp",
			Security:       "none",
			Enabled:        true,
			WsPath:         "/ws",
			TLSCertFile:    "/cert.pem",
			TLSKeyFile:     "/key.pem",
			RealityDest:    "example.com:443",
			RealityShortID: "abcd",
			Clients: []db.Client{{
				ID:           10,
				InboundID:    1,
				UUID:         "client-uuid",
				CredentialID: "client-credential",
				Password:     "client-password",
				StatsKey:     "client-stats",
				Email:        "client@example.com",
				Enabled:      true,
			}},
		}},
		outbounds: []db.Outbound{{
			ID:             1,
			Tag:            "direct",
			Protocol:       "freedom",
			Address:        "127.0.0.1",
			Port:           1080,
			Username:       "user",
			Password:       "pass",
			SupportedCores: []string{db.CoreXray, db.CoreSingbox},
			Enabled:        true,
			Sort:           1,
		}},
		rules: []db.RoutingRule{{
			ID:          1,
			InboundID:   1,
			InboundTag:  "edge",
			ClientID:    10,
			ClientEmail: "client@example.com",
			OutboundID:  1,
			OutboundTag: "direct",
			Domain:      "example.com",
			IP:          "geoip:private",
			RuleSet:     "ads",
			Protocol:    "bittorrent",
			Enabled:     true,
			Sort:        1,
		}},
	}
	baseKey := base.cacheKey()
	cases := []struct {
		name   string
		change func(*validationSnapshot)
	}{
		{name: "inbound port", change: func(s *validationSnapshot) { s.inbounds[0].Port = 8443 }},
		{name: "inbound protocol", change: func(s *validationSnapshot) { s.inbounds[0].Protocol = "trojan" }},
		{name: "inbound enabled", change: func(s *validationSnapshot) { s.inbounds[0].Enabled = false }},
		{name: "client enabled", change: func(s *validationSnapshot) { s.inbounds[0].Clients[0].Enabled = false }},
		{name: "client credential", change: func(s *validationSnapshot) { s.inbounds[0].Clients[0].CredentialID = "new-credential" }},
		{name: "client password", change: func(s *validationSnapshot) { s.inbounds[0].Clients[0].Password = "new-password" }},
		{name: "client stats key", change: func(s *validationSnapshot) { s.inbounds[0].Clients[0].StatsKey = "new-stats" }},
		{name: "outbound tag", change: func(s *validationSnapshot) { s.outbounds[0].Tag = "proxy" }},
		{name: "outbound protocol", change: func(s *validationSnapshot) { s.outbounds[0].Protocol = "socks" }},
		{name: "routing inbound id", change: func(s *validationSnapshot) { s.rules[0].InboundID = 2 }},
		{name: "routing inbound", change: func(s *validationSnapshot) { s.rules[0].InboundTag = "other" }},
		{name: "routing outbound", change: func(s *validationSnapshot) { s.rules[0].OutboundTag = "proxy" }},
		{name: "routing domain", change: func(s *validationSnapshot) { s.rules[0].Domain = "example.org" }},
		{name: "routing enabled", change: func(s *validationSnapshot) { s.rules[0].Enabled = false }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			changed := cloneValidationSnapshotForTest(base)
			tc.change(&changed)
			if changed.cacheKey() == baseKey {
				t.Fatalf("expected %s change to invalidate validation cache key", tc.name)
			}
		})
	}
}

func TestStoreValidationConfigHashMatchesDashboardSnapshotKey(t *testing.T) {
	store, err := db.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	ctx := context.Background()
	inbound, err := store.CreateInbound(ctx, db.CreateInboundParams{
		Remark:         "hash",
		Protocol:       "vless",
		Port:           28443,
		Network:        "ws",
		Security:       "tls",
		WsPath:         "/ws",
		TLSCertFile:    "/cert.pem",
		TLSKeyFile:     "/key.pem",
		RealityDest:    "example.com:443",
		RealityShortID: "abcd",
	})
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	if _, err := store.CreateClient(ctx, db.CreateClientParams{InboundID: inbound.ID, Email: "client@example.com", Password: "secret"}); err != nil {
		t.Fatalf("create client: %v", err)
	}
	outbound, err := store.CreateOutbound(ctx, db.CreateOutboundParams{Tag: "proxy", Remark: "proxy", Protocol: "socks", Address: "127.0.0.1", Port: 1080, Username: "user", Password: "pass"})
	if err != nil {
		t.Fatalf("create outbound: %v", err)
	}
	if _, err := store.CreateRoutingRule(ctx, db.CreateRoutingRuleParams{InboundID: inbound.ID, OutboundID: outbound.ID, OutboundTag: outbound.Tag, Domain: "example.com", Enabled: true}); err != nil {
		t.Fatalf("create routing rule: %v", err)
	}
	inbounds, err := store.ListInbounds(ctx)
	if err != nil {
		t.Fatalf("list inbounds: %v", err)
	}
	outbounds, err := store.ListOutbounds(ctx)
	if err != nil {
		t.Fatalf("list outbounds: %v", err)
	}
	rules, err := store.ListRoutingRules(ctx)
	if err != nil {
		t.Fatalf("list rules: %v", err)
	}
	want := (validationSnapshot{inbounds: inbounds, outbounds: outbounds, rules: rules}).cacheKey()
	got, err := store.ValidationConfigHash(ctx)
	if err != nil {
		t.Fatalf("validation config hash: %v", err)
	}
	if got != want {
		t.Fatalf("validation config hash mismatch\ngot  %s\nwant %s", got, want)
	}
}

func cloneValidationSnapshotForTest(snapshot validationSnapshot) validationSnapshot {
	clone := validationSnapshot{
		inbounds:  append([]db.Inbound(nil), snapshot.inbounds...),
		outbounds: append([]db.Outbound(nil), snapshot.outbounds...),
		rules:     append([]db.RoutingRule(nil), snapshot.rules...),
	}
	for i := range clone.inbounds {
		clone.inbounds[i].Clients = append([]db.Client(nil), clone.inbounds[i].Clients...)
	}
	for i := range clone.outbounds {
		clone.outbounds[i].SupportedCores = append([]string(nil), clone.outbounds[i].SupportedCores...)
	}
	return clone
}

func TestCoreStatusCacheHitsAndInvalidates(t *testing.T) {
	cache := newCoreStatusCache(5 * time.Second)
	now := time.Unix(100, 0)
	cache.now = func() time.Time { return now }
	calls := 0
	handler := cache.wrap("xray-status", func(w http.ResponseWriter, r *http.Request) {
		calls++
		writeJSON(w, http.StatusOK, map[string]interface{}{"calls": calls})
	})

	first := httptest.NewRecorder()
	handler(first, httptest.NewRequest(http.MethodGet, "/api/xray/status", nil))
	second := httptest.NewRecorder()
	handler(second, httptest.NewRequest(http.MethodGet, "/api/xray/status", nil))
	if calls != 1 || first.Body.String() != second.Body.String() {
		t.Fatalf("expected cached response to be reused, calls=%d first=%s second=%s", calls, first.Body.String(), second.Body.String())
	}
	cache.invalidate("xray-status")
	third := httptest.NewRecorder()
	handler(third, httptest.NewRequest(http.MethodGet, "/api/xray/status", nil))
	if calls != 2 {
		t.Fatalf("expected invalidated cache to call handler again, calls=%d body=%s", calls, third.Body.String())
	}
}

func TestSummarizeTrafficSelectsExpectedEngineForSharedStatsKey(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	store := &countingSummaryStore{
		states: []db.TrafficState{
			{Engine: "xray", ScopeType: "client", ScopeKey: "c_state", TotalUp: 10, TotalDown: 20, RateUp: 1, RateDown: 2, Status: "ok", LastSeenAt: now},
			{Engine: "singbox", ScopeType: "client", ScopeKey: "c_state", TotalUp: 30, TotalDown: 40, RateUp: 3, RateDown: 4, Status: "ok", LastSeenAt: now},
		},
	}
	inbounds := []db.Inbound{
		{ID: 1, Protocol: "vless", Enabled: true, Clients: []db.Client{{ID: 10, StatsKey: "c_state", Email: "xray@example.com", Enabled: true}}},
		{ID: 2, Protocol: "hysteria2", Enabled: true, Clients: []db.Client{{ID: 20, StatsKey: "c_state", Email: "hy2@example.com", Enabled: true}}},
	}
	trafficByInbound, trafficByClient := summarizeTraffic(context.Background(), store, inbounds)
	xrayClient := trafficByClient[10]
	if xrayClient.Status != "ok" || xrayClient.Up != 10 || xrayClient.Down != 20 || xrayClient.Engine != "xray" {
		t.Fatalf("expected xray inbound to select xray state, got %+v", xrayClient)
	}
	singboxClient := trafficByClient[20]
	if singboxClient.Status != "ok" || singboxClient.Up != 30 || singboxClient.Down != 40 || singboxClient.Engine != "singbox" {
		t.Fatalf("expected sing-box inbound to select singbox state, got %+v", singboxClient)
	}
	if trafficByInbound[1].Engine != "xray" || trafficByInbound[2].Engine != "singbox" {
		t.Fatalf("expected inbound summaries to keep expected engines, got xray=%+v singbox=%+v", trafficByInbound[1], trafficByInbound[2])
	}
}

func TestSummarizeTrafficKeepsExpectedEngineEvenWhenUnavailable(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	store := &countingSummaryStore{
		states: []db.TrafficState{
			{Engine: "singbox", ScopeType: "client", ScopeKey: "c_state", TotalUp: 10, TotalDown: 20, Status: "unavailable", LastSeenAt: now},
			{Engine: "xray", ScopeType: "client", ScopeKey: "c_state", TotalUp: 30, TotalDown: 40, Status: "ok", LastSeenAt: now},
		},
	}
	inbounds := []db.Inbound{{ID: 1, Protocol: "hysteria2", Enabled: true, Clients: []db.Client{{ID: 10, StatsKey: "c_state", Email: "user@example.com", Enabled: true}}}}
	_, trafficByClient := summarizeTraffic(context.Background(), store, inbounds)
	client := trafficByClient[10]
	if client.Status != "unavailable" || client.Up != 10 || client.Down != 20 || client.Engine != "singbox" {
		t.Fatalf("expected expected singbox unavailable state, got %+v", client)
	}
}

func TestSummarizeTrafficDoesNotFallbackWhenExpectedEngineMissing(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	store := &countingSummaryStore{
		states: []db.TrafficState{
			{Engine: "xray", ScopeType: "client", ScopeKey: "c_state", TotalUp: 30, TotalDown: 40, Status: "ok", LastSeenAt: now},
		},
	}
	inbounds := []db.Inbound{{ID: 1, Protocol: "hysteria2", Enabled: true, Clients: []db.Client{{ID: 10, StatsKey: "c_state", Email: "user@example.com", Enabled: true}}}}
	_, trafficByClient := summarizeTraffic(context.Background(), store, inbounds)
	client := trafficByClient[10]
	if client.Status != "waiting" || client.Up != 0 || client.Down != 0 || client.Engine != "singbox" {
		t.Fatalf("expected waiting client state when singbox state is missing, got %+v", client)
	}
}

func TestSummarizeTrafficMarksStaleSamples(t *testing.T) {
	staleAt := time.Now().UTC().Add(-10 * time.Minute).Format(time.RFC3339Nano)
	store := &countingSummaryStore{
		states: []db.TrafficState{
			{Engine: "xray", ScopeType: "client", ScopeKey: "c_stale", TotalUp: 30, TotalDown: 40, DeltaUp: 3, DeltaDown: 4, RateUp: 3, RateDown: 4, WindowSeconds: 1, Status: "ok", LastSeenAt: staleAt},
		},
	}
	inbounds := []db.Inbound{{ID: 1, Protocol: "vless", Enabled: true, Clients: []db.Client{{ID: 10, StatsKey: "c_stale", Email: "user@example.com", Enabled: true}}}}
	trafficByInbound, trafficByClient := summarizeTraffic(context.Background(), store, inbounds)
	client := trafficByClient[10]
	if client.Status != "stale" || client.RateUp != 0 || client.RateDown != 0 || client.DeltaUp != 0 || client.DeltaDown != 0 || client.WindowSeconds != 0 || client.LastSampledAt == "" {
		t.Fatalf("expected stale client state with zero rates, got %+v", client)
	}
	if trafficByInbound[1].Status != "waiting" || trafficByInbound[1].RateUp != 0 || trafficByInbound[1].RateDown != 0 || trafficByInbound[1].DeltaUp != 0 || trafficByInbound[1].DeltaDown != 0 || trafficByInbound[1].WindowSeconds != 0 {
		t.Fatalf("expected inbound without inbound state to remain waiting, got %+v", trafficByInbound[1])
	}
}

func TestSummarizeTrafficCapsPollutedClientTotalsToNativeInbound(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	store := &countingSummaryStore{
		states: []db.TrafficState{
			{Engine: "xray", ScopeType: "inbound", ScopeKey: "inbound-1-vless", TotalUp: 300, TotalDown: 700, RateUp: 30, RateDown: 70, Status: "ok", LastSeenAt: now},
			{Engine: "xray", ScopeType: "client", ScopeKey: "c_polluted", TotalUp: 900, TotalDown: 2400, RateUp: 90, RateDown: 240, Status: "ok", LastSeenAt: now},
		},
	}
	inbounds := []db.Inbound{{ID: 1, Protocol: "vless", Enabled: true, Clients: []db.Client{{ID: 10, StatsKey: "c_polluted", Email: "polluted@example.com", Enabled: true}}}}
	trafficByInbound, trafficByClient := summarizeTraffic(context.Background(), store, inbounds)
	client := trafficByClient[10]
	if client.Up != 300 || client.Down != 700 || client.Total != 1000 || client.RateUp != 30 || client.RateDown != 70 || client.RateTotal != 100 {
		t.Fatalf("polluted single client should be capped to native inbound totals/rates, got %+v", client)
	}
	if client.Status != "partial" || client.Source != "client_reconciled" || !strings.Contains(client.Note, "reconciled") {
		t.Fatalf("reconciled client should be marked partial with note, got %+v", client)
	}
	inbound := trafficByInbound[1]
	if inbound.Up != 300 || inbound.Down != 700 || inbound.Source != "inbound" || inbound.Status != "ok" {
		t.Fatalf("native inbound summary should remain authoritative, got %+v", inbound)
	}
}

func TestSummarizeTrafficAggregatesClientTotalsWhenOnlyClientStateExists(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	store := &countingSummaryStore{
		states: []db.TrafficState{
			{Engine: "xray", ScopeType: "client", ScopeKey: "c_only", TotalUp: 30, TotalDown: 40, RateUp: 3, RateDown: 4, Status: "ok", LastSeenAt: now},
		},
	}
	inbounds := []db.Inbound{{ID: 1, Protocol: "vless", Enabled: true, Clients: []db.Client{{ID: 10, StatsKey: "c_only", Email: "user@example.com", Enabled: true}}}}
	trafficByInbound, trafficByClient := summarizeTraffic(context.Background(), store, inbounds)
	client := trafficByClient[10]
	if client.Status != "ok" || client.Up != 30 || client.Down != 40 {
		t.Fatalf("expected ok client totals to be preserved, got %+v", client)
	}
	inbound := trafficByInbound[1]
	if inbound.Status != "ok" || inbound.Up != 30 || inbound.Down != 40 || inbound.Total != 70 || inbound.RateUp != 3 || inbound.RateDown != 4 || inbound.Source != "client_aggregate" {
		t.Fatalf("expected inbound without inbound state to fall back to client aggregate, got %+v", inbound)
	}
	view := trafficView{inbounds: inbounds, trafficByInbound: trafficByInbound, trafficByClient: trafficByClient}
	metrics := buildTrafficMetricSet(view)
	if metrics.InboundCumulative[1].Status != "ok" || metrics.InboundCumulative[1].Source != "client_aggregate" || metrics.InboundCumulative[1].Total != 70 {
		t.Fatalf("expected inbound cumulative to use client aggregate without inbound state, got %+v", metrics.InboundCumulative[1])
	}
	if metrics.InboundRealtime[1].Status != "ok" || metrics.InboundRealtime[1].Source != "client_aggregate" || metrics.InboundRealtime[1].RateTotal != 7 || metrics.TotalRealtime.Status != "ok" {
		t.Fatalf("expected inbound realtime to use client aggregate, got inbound=%+v total=%+v", metrics.InboundRealtime[1], metrics.TotalRealtime)
	}
	if metrics.TotalCumulative.Source != "client_aggregate" || metrics.TotalCumulative.Total != 70 {
		t.Fatalf("expected total cumulative to expose aggregate source, got %+v", metrics.TotalCumulative)
	}
	if metrics.TotalRealtime.Source != "client_aggregate" || metrics.TotalRealtime.RateTotal != 7 {
		t.Fatalf("expected total realtime source to expose aggregate source, got %+v", metrics.TotalRealtime)
	}
}

func TestTrafficMetricSetContainsSixTrafficObjects(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	view := trafficView{
		inbounds: []db.Inbound{{
			ID:       1,
			Protocol: "vless",
			Clients:  []db.Client{{ID: 10, StatsKey: "c_edge", Email: "edge@example.com", Enabled: true}},
		}},
		trafficByInbound: map[int64]inboundTrafficSummary{
			1: {Up: 100, Down: 200, Total: 300, DeltaUp: 10, DeltaDown: 20, RateUp: 1, RateDown: 2, RateTotal: 3, WindowSeconds: 10, Status: "ok", Source: "inbound", Engine: "xray", LastSampledAt: now},
		},
		trafficByClient: map[int64]clientTrafficSummary{
			10: {Up: 30, Down: 40, Total: 70, DeltaUp: 3, DeltaDown: 4, RateUp: 0.3, RateDown: 0.4, RateTotal: 0.7, WindowSeconds: 10, Status: "ok", Source: "client", Engine: "xray", LastSampledAt: now},
		},
	}
	metrics := buildTrafficMetricSet(view)
	if metrics.TotalCumulative.Total != 300 || metrics.TotalRealtime.RateTotal != 3 {
		t.Fatalf("unexpected total metrics: %+v", metrics)
	}
	if metrics.InboundCumulative[1].Source != "inbound" || metrics.InboundRealtime[1].Source != "inbound" {
		t.Fatalf("unexpected inbound metrics: %+v %+v", metrics.InboundCumulative[1], metrics.InboundRealtime[1])
	}
	if metrics.ClientCumulative[10].Total != 70 || metrics.ClientRealtime[10].RateTotal != 0.7 || metrics.ClientRealtime[10].Source != "client" {
		t.Fatalf("unexpected client metrics: %+v %+v", metrics.ClientCumulative[10], metrics.ClientRealtime[10])
	}
}

func TestTrafficMetricSetMarksMixedTotalCumulativeSource(t *testing.T) {
	view := trafficView{
		inbounds: []db.Inbound{
			{ID: 1, Protocol: "vless"},
			{ID: 2, Protocol: "vless"},
		},
		trafficByInbound: map[int64]inboundTrafficSummary{
			1: {Up: 10, Down: 20, Total: 30, Status: "ok", Source: "inbound", Engine: "xray"},
			2: {Up: 30, Down: 40, Total: 70, Status: "ok", Source: "client", Engine: "xray"},
		},
		trafficByClient: map[int64]clientTrafficSummary{},
	}
	metrics := buildTrafficMetricSet(view)
	if metrics.TotalCumulative.Total != 100 || metrics.TotalCumulative.Source != "mixed" || metrics.TotalCumulative.Message != "" {
		t.Fatalf("expected mixed total cumulative source, got %+v", metrics.TotalCumulative)
	}
	if metrics.TotalRealtime.Source != "mixed" || metrics.TotalRealtime.Status != "ok" {
		t.Fatalf("expected mixed total realtime source with ok status, got %+v", metrics.TotalRealtime)
	}
}

func TestTrafficMetricSetMarksInboundTotalRealtimeSource(t *testing.T) {
	view := trafficView{
		inbounds: []db.Inbound{{ID: 1, Protocol: "vless"}},
		trafficByInbound: map[int64]inboundTrafficSummary{
			1: {Up: 100, Down: 200, DeltaUp: 10, DeltaDown: 20, RateUp: 1, RateDown: 2, Status: "ok", Source: "inbound", LastSampledAt: "2026-06-25T01:00:00Z"},
		},
	}
	metrics := buildTrafficMetricSet(view)
	if metrics.TotalRealtime.Source != "inbound" || metrics.TotalRealtime.Status != "ok" || metrics.TotalRealtime.RateTotal != 3 {
		t.Fatalf("expected inbound total realtime source, got %+v", metrics.TotalRealtime)
	}
}

func TestBuildStatsResponseIncludesClientAggregateTotals(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	store := &countingSummaryStore{
		inbounds: []db.Inbound{{
			ID:       1,
			Protocol: "vless",
			Enabled:  true,
			Clients:  []db.Client{{ID: 10, StatsKey: "c_stats", Email: "client@example.com", Enabled: true}},
		}},
		states: []db.TrafficState{
			{Engine: "xray", ScopeType: "client", ScopeKey: "c_stats", TotalUp: 30, TotalDown: 40, DeltaUp: 3, DeltaDown: 4, RateUp: 0.3, RateDown: 0.4, WindowSeconds: 10, Status: "ok", LastSeenAt: now},
		},
	}
	response, err := buildStatsResponse(context.Background(), store, nil, false)
	if err != nil {
		t.Fatalf("build stats response: %v", err)
	}
	if response["traffic_up"] != int64(30) || response["traffic_down"] != int64(40) || response["traffic_total"] != int64(70) {
		t.Fatalf("legacy stats total should match traffic-v2 effective inbound total, got %+v", response)
	}
}

func TestTrafficV2SnapshotExposesCleanSixMetricShape(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	store := &countingSummaryStore{
		inbounds: []db.Inbound{{
			ID:       1,
			Remark:   "edge",
			Protocol: "vless",
			Port:     443,
			Enabled:  true,
			Clients:  []db.Client{{ID: 10, StatsKey: "c_edge", Email: "edge@example.com", Enabled: true, TrafficLimit: 1024, ExpiryAt: 99}},
		}},
		states: []db.TrafficState{
			{Engine: "xray", ScopeType: "inbound", ScopeKey: "inbound-1-vless", TotalUp: 100, TotalDown: 200, DeltaUp: 10, DeltaDown: 20, RateUp: 1, RateDown: 2, WindowSeconds: 10, Status: "ok", LastSeenAt: now},
			{Engine: "xray", ScopeType: "client", ScopeKey: "c_edge", TotalUp: 30, TotalDown: 40, DeltaUp: 300, DeltaDown: 400, RateUp: 30, RateDown: 40, WindowSeconds: 10, Status: "ok", LastSeenAt: now},
		},
	}
	response := httptest.NewRecorder()
	trafficV2SnapshotHandler(store, newTrafficViewCache(0))(response, httptest.NewRequest(http.MethodGet, "/api/traffic/v2/snapshot", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("expected traffic v2 snapshot 200, got %d body=%s", response.Code, response.Body.String())
	}
	body := response.Body.Bytes()
	var payload TrafficV2Snapshot
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("decode v2 snapshot: %v", err)
	}
	if payload.GeneratedAt == "" || payload.ObservedAt == "" || payload.WindowSeconds != 10 {
		t.Fatalf("expected snapshot metadata, got %+v", payload)
	}
	if payload.Total.Cumulative.Total != 300 || payload.Total.Realtime.RateUp != 1 || payload.Total.Realtime.RateDown != 2 || payload.Total.Realtime.RateTotal != 3 {
		t.Fatalf("total metrics should come from inbound dimensions, got %+v", payload.Total)
	}
	if len(payload.Inbounds) != 1 || payload.Inbounds[0].Cumulative.Total != 300 || payload.Inbounds[0].Realtime.RateTotal != 3 {
		t.Fatalf("expected inbound v2 metrics, got %+v", payload.Inbounds)
	}
	if len(payload.Clients) != 1 || payload.Clients[0].Cumulative.Total != 70 || payload.Clients[0].Realtime.RateTotal != 70 || payload.Clients[0].TrafficLimit != 1024 || payload.Clients[0].ExpiryAt != 99 {
		t.Fatalf("expected client v2 metrics and quota fields, got %+v", payload.Clients)
	}
	if payload.Coverage.Overall != "ok" || payload.Coverage.Engines["xray"] != "ok" {
		t.Fatalf("expected v2 coverage, got %+v", payload.Coverage)
	}
	var raw map[string]interface{}
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatalf("decode raw v2 snapshot: %v", err)
	}
	for _, forbidden := range []string{"total_up", "rate_up", "summary", "client_traffic"} {
		if _, ok := raw[forbidden]; ok {
			t.Fatalf("v2 snapshot should not expose legacy top-level field %q: %s", forbidden, response.Body.String())
		}
	}
}

func TestTrafficV2SnapshotFallbackMarksClientAggregateInboundRealtime(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	store := &countingSummaryStore{
		inbounds: []db.Inbound{{
			ID:       1,
			Protocol: "vless",
			Enabled:  true,
			Clients:  []db.Client{{ID: 10, StatsKey: "c_only", Email: "client@example.com", Enabled: true}},
		}},
		states: []db.TrafficState{
			{Engine: "xray", ScopeType: "client", ScopeKey: "c_only", TotalUp: 30, TotalDown: 40, DeltaUp: 300, DeltaDown: 400, RateUp: 30, RateDown: 40, WindowSeconds: 10, Status: "ok", LastSeenAt: now},
		},
	}
	view, err := buildTrafficView(context.Background(), store)
	if err != nil {
		t.Fatalf("build traffic view: %v", err)
	}
	payload := buildTrafficV2Snapshot(view)
	if payload.Inbounds[0].Cumulative.Source != "client_aggregate" || payload.Inbounds[0].Cumulative.Status != "ok" || payload.Inbounds[0].Cumulative.Total != 70 {
		t.Fatalf("expected inbound cumulative to use explicit client aggregate fallback, got %+v", payload.Inbounds[0].Cumulative)
	}
	if payload.Inbounds[0].Realtime.Status != "ok" || payload.Inbounds[0].Realtime.Source != "client_aggregate" || payload.Inbounds[0].Realtime.RateTotal != 70 {
		t.Fatalf("expected inbound realtime to use explicit client aggregate fallback, got %+v", payload.Inbounds[0].Realtime)
	}
	if payload.Total.Realtime.Status != "ok" || payload.Total.Realtime.RateTotal != 70 {
		t.Fatalf("total realtime should include aggregate fallback, got %+v", payload.Total.Realtime)
	}
}

func TestBuildTrafficV2PatchOnlyIncludesChangedObjects(t *testing.T) {
	previous := TrafficV2Snapshot{
		GeneratedAt:   "2026-06-24T00:00:00Z",
		ObservedAt:    "2026-06-24T00:00:00Z",
		WindowSeconds: 5,
		Total: TrafficV2Total{
			Cumulative: newTrafficCumulativeMetric(100, 200, "ok", "inbound", ""),
			Realtime:   newTrafficRealtimeMetric(10, 20, 1, 2, 5, "2026-06-24T00:00:00Z", "ok", "inbound", ""),
		},
		Inbounds: []TrafficV2Inbound{
			{ID: 1, Remark: "edge-a", Protocol: "vless", Port: 443, Enabled: true, Cumulative: newTrafficCumulativeMetric(10, 20, "ok", "inbound", ""), Realtime: newTrafficRealtimeMetric(3, 4, 0.3, 0.4, 5, "2026-06-24T00:00:00Z", "ok", "inbound", "")},
			{ID: 2, Remark: "edge-b", Protocol: "trojan", Port: 8443, Enabled: true, Cumulative: newTrafficCumulativeMetric(30, 40, "ok", "inbound", ""), Realtime: newTrafficRealtimeMetric(5, 6, 0.5, 0.6, 5, "2026-06-24T00:00:00Z", "waiting", "inbound", "waiting")},
		},
		Clients: []TrafficV2Client{
			{ID: 10, InboundID: 1, Email: "a@example.com", Enabled: true, TrafficLimit: 100, ExpiryAt: 0, Cumulative: newTrafficCumulativeMetric(1, 2, "ok", "client", ""), Realtime: newTrafficRealtimeMetric(1, 1, 0.1, 0.1, 5, "2026-06-24T00:00:00Z", "ok", "client", "")},
			{ID: 20, InboundID: 2, Email: "b@example.com", Enabled: true, TrafficLimit: 200, ExpiryAt: 0, Cumulative: newTrafficCumulativeMetric(3, 4, "ok", "client", ""), Realtime: newTrafficRealtimeMetric(0, 0, 0, 0, 0, "", "waiting", "client", "")},
		},
		Coverage: TrafficV2Coverage{Overall: "ok", Engines: map[string]string{"xray": "ok"}, OK: 1},
	}
	current := previous
	current.GeneratedAt = "2026-06-24T00:00:05Z"
	current.ObservedAt = "2026-06-24T00:00:05Z"
	current.Total.Realtime = newTrafficRealtimeMetric(30, 40, 3, 4, 5, "2026-06-24T00:00:05Z", "ok", "inbound", "")
	current.Inbounds = append([]TrafficV2Inbound(nil), previous.Inbounds...)
	current.Inbounds[0].Realtime = newTrafficRealtimeMetric(30, 40, 3, 4, 5, "2026-06-24T00:00:05Z", "ok", "inbound", "")
	current.Clients = append([]TrafficV2Client(nil), previous.Clients...)
	current.Clients[1].Realtime = newTrafficRealtimeMetric(7, 8, 0.7, 0.8, 5, "2026-06-24T00:00:05Z", "unsupported", "client", "unsupported")
	current.Coverage = TrafficV2Coverage{Overall: "partial", Engines: map[string]string{"xray": "partial"}, Partial: 1}

	patch, changed := buildTrafficV2Patch(previous, current)
	if !changed {
		t.Fatalf("expected changed patch")
	}
	if patch.Total == nil || patch.Total.Realtime.RateTotal != 7 {
		t.Fatalf("expected total realtime patch, got %+v", patch.Total)
	}
	if len(patch.Inbounds) != 1 || patch.Inbounds[0].ID != 1 || patch.Inbounds[0].Realtime.RateTotal != 7 {
		t.Fatalf("expected only changed inbound in patch, got %+v", patch.Inbounds)
	}
	if len(patch.Clients) != 1 || patch.Clients[0].ID != 20 || patch.Clients[0].Realtime.Status != "unsupported" {
		t.Fatalf("expected only changed client in patch, got %+v", patch.Clients)
	}
	if len(patch.RemovedInboundIDs) != 0 || len(patch.RemovedClientIDs) != 0 {
		t.Fatalf("did not expect removals in update-only patch, got inbound=%v client=%v", patch.RemovedInboundIDs, patch.RemovedClientIDs)
	}
	if patch.Coverage == nil || patch.Coverage.Overall != "partial" {
		t.Fatalf("expected coverage patch, got %+v", patch.Coverage)
	}
}

func TestBuildTrafficV2PatchIncludesRemovedObjectsAndSuppressesEmptyPatch(t *testing.T) {
	previous := TrafficV2Snapshot{
		GeneratedAt:   "2026-06-24T00:00:00Z",
		ObservedAt:    "2026-06-24T00:00:00Z",
		WindowSeconds: 5,
		Total: TrafficV2Total{
			Cumulative: newTrafficCumulativeMetric(100, 200, "ok", "inbound", ""),
			Realtime:   newTrafficRealtimeMetric(10, 20, 1, 2, 5, "2026-06-24T00:00:00Z", "ok", "inbound", ""),
		},
		Inbounds: []TrafficV2Inbound{
			{ID: 1, Remark: "edge-a", Protocol: "vless", Port: 443, Enabled: true, Cumulative: newTrafficCumulativeMetric(10, 20, "ok", "inbound", ""), Realtime: newTrafficRealtimeMetric(3, 4, 0.3, 0.4, 5, "2026-06-24T00:00:00Z", "ok", "inbound", "")},
			{ID: 2, Remark: "edge-b", Protocol: "trojan", Port: 8443, Enabled: true, Cumulative: newTrafficCumulativeMetric(30, 40, "ok", "inbound", ""), Realtime: newTrafficRealtimeMetric(5, 6, 0.5, 0.6, 5, "2026-06-24T00:00:00Z", "waiting", "inbound", "waiting")},
		},
		Clients: []TrafficV2Client{
			{ID: 10, InboundID: 1, Email: "a@example.com", Enabled: true, TrafficLimit: 100, ExpiryAt: 0, Cumulative: newTrafficCumulativeMetric(1, 2, "ok", "client", ""), Realtime: newTrafficRealtimeMetric(1, 1, 0.1, 0.1, 5, "2026-06-24T00:00:00Z", "ok", "client", "")},
			{ID: 20, InboundID: 2, Email: "b@example.com", Enabled: true, TrafficLimit: 200, ExpiryAt: 0, Cumulative: newTrafficCumulativeMetric(3, 4, "ok", "client", ""), Realtime: newTrafficRealtimeMetric(0, 0, 0, 0, 0, "", "waiting", "client", "")},
		},
		Coverage: TrafficV2Coverage{Overall: "ok", Engines: map[string]string{"xray": "ok"}, OK: 1},
	}
	current := previous
	current.GeneratedAt = "2026-06-24T00:00:05Z"
	current.ObservedAt = "2026-06-24T00:00:05Z"
	current.Inbounds = []TrafficV2Inbound{previous.Inbounds[0]}
	current.Clients = []TrafficV2Client{previous.Clients[0]}

	patch, changed := buildTrafficV2Patch(previous, current)
	if !changed {
		t.Fatalf("expected patch when objects are removed")
	}
	if len(patch.RemovedInboundIDs) != 1 || patch.RemovedInboundIDs[0] != 2 {
		t.Fatalf("expected removed inbound ids [2], got %+v", patch.RemovedInboundIDs)
	}
	if len(patch.RemovedClientIDs) != 1 || patch.RemovedClientIDs[0] != 20 {
		t.Fatalf("expected removed client ids [20], got %+v", patch.RemovedClientIDs)
	}

	emptyPatch, emptyChanged := buildTrafficV2Patch(current, current)
	if emptyChanged {
		t.Fatalf("expected identical snapshots to suppress patch emission, got %+v", emptyPatch)
	}
	if emptyPatch.Total != nil || len(emptyPatch.Inbounds) != 0 || len(emptyPatch.Clients) != 0 || emptyPatch.Coverage != nil || len(emptyPatch.RemovedInboundIDs) != 0 || len(emptyPatch.RemovedClientIDs) != 0 {
		t.Fatalf("expected empty patch payload for identical snapshots, got %+v", emptyPatch)
	}
}

func TestTrafficV2StreamFirstFrameIsSnapshotEvent(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	store := &countingSummaryStore{
		inbounds: []db.Inbound{{ID: 1, Protocol: "vless", Enabled: true}},
		states:   []db.TrafficState{{Engine: "xray", ScopeType: "inbound", ScopeKey: "inbound-1-vless", TotalUp: 1, TotalDown: 2, Status: "ok", LastSeenAt: now}},
	}
	server := httptest.NewServer(trafficV2StreamHandler(store, newTrafficViewCache(0)))
	defer server.Close()

	resp, err := server.Client().Get(server.URL)
	if err != nil {
		t.Fatalf("open v2 stream: %v", err)
	}
	defer resp.Body.Close()

	frame := readSSEFrame(t, bufio.NewReader(resp.Body))
	if !strings.Contains(frame, "event: snapshot") {
		t.Fatalf("expected first v2 SSE frame to be snapshot event, got %s", frame)
	}
	if !strings.Contains(frame, `"total"`) || !strings.Contains(frame, `"inbounds"`) || !strings.Contains(frame, `"clients"`) {
		t.Fatalf("snapshot frame should contain v2 shape, got %s", frame)
	}
}

func TestTrafficV2StreamExtendsServerWriteDeadline(t *testing.T) {
	previousInterval := trafficV2StreamInterval
	previousResyncEvery := trafficV2StreamResyncEvery
	trafficV2StreamInterval = 10 * time.Millisecond
	trafficV2StreamResyncEvery = 100
	defer func() {
		trafficV2StreamInterval = previousInterval
		trafficV2StreamResyncEvery = previousResyncEvery
	}()

	server := httptest.NewUnstartedServer(trafficV2StreamHandler(&countingSummaryStore{}, newTrafficViewCache(0)))
	server.Config.WriteTimeout = 50 * time.Millisecond
	server.Start()
	defer server.Close()

	client := server.Client()
	client.Timeout = 2 * time.Second
	resp, err := client.Get(server.URL)
	if err != nil {
		t.Fatalf("open v2 stream: %v", err)
	}
	defer resp.Body.Close()
	reader := bufio.NewReader(resp.Body)

	firstFrame := readSSEFrame(t, reader)
	if !strings.Contains(firstFrame, "event: snapshot") {
		t.Fatalf("expected initial snapshot frame, got %q", firstFrame)
	}
	for heartbeatCount := 0; heartbeatCount < 10; heartbeatCount++ {
		frame := readSSEFrame(t, reader)
		if !strings.Contains(frame, ": keepalive") {
			t.Fatalf("expected keepalive frame %d, got %q", heartbeatCount+1, frame)
		}
	}
}

func TestTrafficV2StreamSendsPatchAfterSnapshot(t *testing.T) {
	now := "2026-06-24T00:00:00Z"
	store := &countingSummaryStore{
		inbounds: []db.Inbound{{
			ID:       1,
			Remark:   "edge",
			Protocol: "vless",
			Port:     443,
			Enabled:  true,
			Clients:  []db.Client{{ID: 10, StatsKey: "c1", Email: "user@example.com", Enabled: true}},
		}},
		states: []db.TrafficState{
			{Engine: "xray", ScopeType: "inbound", ScopeKey: "inbound-1-vless", TotalUp: 10, TotalDown: 20, DeltaUp: 1, DeltaDown: 2, RateUp: 0.1, RateDown: 0.2, WindowSeconds: 5, Status: "ok", LastSeenAt: now},
			{Engine: "xray", ScopeType: "client", ScopeKey: "c1", TotalUp: 3, TotalDown: 4, DeltaUp: 1, DeltaDown: 1, RateUp: 0.1, RateDown: 0.1, WindowSeconds: 5, Status: "ok", LastSeenAt: now},
		},
	}
	previousInterval := trafficV2StreamInterval
	previousResyncEvery := trafficV2StreamResyncEvery
	trafficV2StreamInterval = 10 * time.Millisecond
	trafficV2StreamResyncEvery = 99
	defer func() {
		trafficV2StreamInterval = previousInterval
		trafficV2StreamResyncEvery = previousResyncEvery
	}()
	server := httptest.NewServer(trafficV2StreamHandler(store, newTrafficViewCache(0)))
	defer server.Close()

	resp, err := server.Client().Get(server.URL)
	if err != nil {
		t.Fatalf("open v2 stream: %v", err)
	}
	defer resp.Body.Close()
	reader := bufio.NewReader(resp.Body)

	snapshotFrame := readSSEFrame(t, reader)
	if !strings.Contains(snapshotFrame, "event: snapshot") || !strings.Contains(snapshotFrame, `"total"`) {
		t.Fatalf("expected stream snapshot payload, got %s", snapshotFrame)
	}
	store.setTrafficStates([]db.TrafficState{
		{Engine: "xray", ScopeType: "inbound", ScopeKey: "inbound-1-vless", TotalUp: 10, TotalDown: 20, DeltaUp: 9, DeltaDown: 10, RateUp: 0.9, RateDown: 1.0, WindowSeconds: 5, Status: "ok", LastSeenAt: "2026-06-24T00:00:05Z"},
		{Engine: "xray", ScopeType: "client", ScopeKey: "c1", TotalUp: 3, TotalDown: 4, DeltaUp: 5, DeltaDown: 6, RateUp: 0.5, RateDown: 0.6, WindowSeconds: 5, Status: "stale", LastSeenAt: "2026-06-24T00:00:05Z"},
	})

	patchFrame := readSSEFrame(t, reader)
	if !strings.Contains(patchFrame, "event: patch") || !strings.Contains(patchFrame, `"clients":[{"id":10`) || !strings.Contains(patchFrame, `"inbounds":[{"id":1`) {
		t.Fatalf("expected patch with changed inbound/client, got %s", patchFrame)
	}
}

func TestTrafficV2StreamStopsWhenInitialSnapshotFails(t *testing.T) {
	store := &countingSummaryStore{listInboundsErr: errors.New("boom")}
	req := httptest.NewRequest(http.MethodGet, "/api/traffic/v2/stream", nil)
	response := httptest.NewRecorder()
	trafficV2StreamHandler(store, newTrafficViewCache(0))(response, req)
	body := response.Body.String()
	if !strings.Contains(body, "event: stream-error") {
		t.Fatalf("expected initial stream error event, got %s", body)
	}
	if strings.Contains(body, "event: patch") || strings.Contains(body, "event: snapshot") {
		t.Fatalf("initial snapshot failure should not continue with snapshot/patch events, got %s", body)
	}
}

func TestTrafficV2StreamSkipsPatchWhenNothingChanges(t *testing.T) {
	now := "2026-06-24T00:00:00Z"
	store := &countingSummaryStore{
		inbounds: []db.Inbound{{
			ID:       1,
			Remark:   "edge",
			Protocol: "vless",
			Port:     443,
			Enabled:  true,
			Clients:  []db.Client{{ID: 10, StatsKey: "c1", Email: "user@example.com", Enabled: true}},
		}},
		states: []db.TrafficState{
			{Engine: "xray", ScopeType: "inbound", ScopeKey: "inbound-1-vless", TotalUp: 10, TotalDown: 20, DeltaUp: 1, DeltaDown: 2, RateUp: 0.1, RateDown: 0.2, WindowSeconds: 5, Status: "ok", LastSeenAt: now},
			{Engine: "xray", ScopeType: "client", ScopeKey: "c1", TotalUp: 3, TotalDown: 4, DeltaUp: 1, DeltaDown: 1, RateUp: 0.1, RateDown: 0.1, WindowSeconds: 5, Status: "ok", LastSeenAt: now},
		},
	}
	previousInterval := trafficV2StreamInterval
	previousResyncEvery := trafficV2StreamResyncEvery
	trafficV2StreamInterval = 10 * time.Millisecond
	trafficV2StreamResyncEvery = 99
	defer func() {
		trafficV2StreamInterval = previousInterval
		trafficV2StreamResyncEvery = previousResyncEvery
	}()
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodGet, "/api/traffic/v2/stream", nil).WithContext(ctx)
	response := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		trafficV2StreamHandler(store, newTrafficViewCache(0))(response, req)
		close(done)
	}()
	time.Sleep(40 * time.Millisecond)
	cancel()
	<-done
	body := response.Body.String()
	if !strings.Contains(body, "event: snapshot") {
		t.Fatalf("expected initial snapshot event, got %s", body)
	}
	if strings.Contains(body, "event: patch") {
		t.Fatalf("expected unchanged stream tick to suppress patch event, got %s", body)
	}
}

func TestTrafficV2AnalyticsUsesInboundSamplesShape(t *testing.T) {
	t0 := time.Now().UTC().Add(-50 * time.Minute).Truncate(time.Second)
	inboundKey := db.GeneratedInboundTag(db.Inbound{ID: 1, Protocol: "vless"})
	store := &countingSummaryStore{
		inbounds: []db.Inbound{{ID: 1, Remark: "edge", Protocol: "vless", Port: 443, Enabled: true}},
		samples: []db.TrafficSample{
			{SampledAt: t0.Format(time.RFC3339), Engine: "xray", ScopeType: "inbound", ScopeKey: inboundKey, TotalUp: 100, TotalDown: 200, DeltaUp: 10, DeltaDown: 20, RateUp: 1, RateDown: 2, Status: "ok"},
			{SampledAt: t0.Add(time.Minute).Format(time.RFC3339), Engine: "xray", ScopeType: "inbound", ScopeKey: inboundKey, TotalUp: 130, TotalDown: 260, DeltaUp: 30, DeltaDown: 60, RateUp: 3, RateDown: 4, Status: "ok"},
			{SampledAt: t0.Add(time.Minute).Format(time.RFC3339), Engine: "singbox", ScopeType: "inbound", ScopeKey: inboundKey, TotalUp: 999, TotalDown: 999, DeltaUp: 999, DeltaDown: 999, RateUp: 99, RateDown: 99, Status: "ok"},
			{SampledAt: t0.Add(time.Minute).Format(time.RFC3339), Engine: "xray", ScopeType: "client", ScopeKey: "client-key", TotalUp: 777, TotalDown: 888, DeltaUp: 777, DeltaDown: 888, RateUp: 77, RateDown: 88, Status: "ok"},
		},
	}
	response := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/traffic/v2/analytics?range=1h&scope_type=inbound", nil)
	trafficV2AnalyticsHandler(store, nil)(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("expected traffic v2 analytics 200, got %d body=%s", response.Code, response.Body.String())
	}
	var payload TrafficV2AnalyticsResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode v2 analytics: %v", err)
	}
	if len(payload.Series) != 2 {
		t.Fatalf("expected two analytics points, got %+v", payload.Series)
	}
	last := payload.Series[1]
	if last.Time == "" || last.Up != 30 || last.Down != 60 || last.Total != 90 || last.RateTotal != 7 {
		t.Fatalf("unexpected analytics point: %+v", last)
	}
	if payload.Summary.Total != 120 || payload.Summary.PeakTotal != 90 || payload.BucketSeconds != 60 || payload.Semantics != "historical_samples" || store.listTrafficSamplesCalls != 2 {
		t.Fatalf("unexpected analytics summary: %+v calls=%d", payload.Summary, store.listTrafficSamplesCalls)
	}
}

func TestTrafficAnalyticsCacheLeaderCancellationDoesNotCancelSharedLoad(t *testing.T) {
	cache := newTrafficAnalyticsCache(time.Minute)
	key := trafficAnalyticsCacheKey{rangeKey: "24h", metric: "usage", scope: "inbound", top: 5}
	loadStarted := make(chan struct{})
	loadContextDone := make(chan struct{})
	releaseLoad := make(chan struct{})
	var loadCalls int
	var loadMu sync.Mutex
	load := func(ctx context.Context) (TrafficV2AnalyticsResponse, error) {
		loadMu.Lock()
		loadCalls++
		loadMu.Unlock()
		select {
		case <-loadStarted:
		default:
			close(loadStarted)
		}
		select {
		case <-releaseLoad:
			return TrafficV2AnalyticsResponse{Range: "24h"}, nil
		case <-ctx.Done():
			close(loadContextDone)
			return TrafficV2AnalyticsResponse{}, ctx.Err()
		}
	}

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	leaderResult := make(chan error, 1)
	go func() {
		_, err := cache.get(leaderCtx, key, load)
		leaderResult <- err
	}()
	<-loadStarted

	followerResult := make(chan error, 1)
	go func() {
		response, err := cache.get(context.Background(), key, load)
		if err == nil && response.Range != "24h" {
			err = fmt.Errorf("unexpected response: %+v", response)
		}
		followerResult <- err
	}()

	cancelLeader()
	if err := <-leaderResult; !errors.Is(err, context.Canceled) {
		t.Fatalf("leader request should observe its own cancellation, got %v", err)
	}
	select {
	case <-loadContextDone:
		t.Fatal("leader cancellation should not cancel the shared cache load")
	default:
	}
	close(releaseLoad)
	if err := <-followerResult; err != nil {
		t.Fatalf("follower request should receive shared result after leader cancellation: %v", err)
	}
	loadMu.Lock()
	defer loadMu.Unlock()
	if loadCalls != 1 {
		t.Fatalf("concurrent requests should share one load, got %d", loadCalls)
	}
}

type trafficStreamErrorWriter struct {
	header   http.Header
	flushErr error
	body     strings.Builder
}

func (w *trafficStreamErrorWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *trafficStreamErrorWriter) WriteHeader(int) {}

func (w *trafficStreamErrorWriter) Write(p []byte) (int, error) {
	return w.body.Write(p)
}

func (w *trafficStreamErrorWriter) FlushError() error {
	return w.flushErr
}

func (w *trafficStreamErrorWriter) SetWriteDeadline(time.Time) error {
	return nil
}

func TestWriteTrafficV2StreamFrameReturnsFalseOnFlushError(t *testing.T) {
	writer := &trafficStreamErrorWriter{flushErr: errors.New("flush failed")}
	if writeTrafficV2StreamFrame(writer, "data: frame\n\n") {
		t.Fatal("expected flush error to terminate the stream write")
	}
	if got := writer.body.String(); got != "data: frame\n\n" {
		t.Fatalf("frame body = %q", got)
	}
}

func TestTrafficV2AnalyticsCachesRepeatedRequests(t *testing.T) {
	t0 := time.Now().UTC().Add(-5 * time.Minute).Truncate(time.Second)
	inbound := db.Inbound{ID: 1, Remark: "edge", Protocol: "vless", Port: 443, Enabled: true}
	store := &countingSummaryStore{
		inbounds: []db.Inbound{inbound},
		samples: []db.TrafficSample{
			{SampledAt: t0.Format(time.RFC3339), Engine: "xray", ScopeType: "inbound", ScopeKey: db.GeneratedInboundTag(inbound), DeltaUp: 10, DeltaDown: 20, Status: "ok"},
		},
	}
	handler := trafficV2AnalyticsHandler(store, newTrafficAnalyticsCache(time.Minute))
	for requestIndex := 0; requestIndex < 2; requestIndex++ {
		response := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/traffic/v2/analytics?range=24h&scope_type=inbound", nil)
		handler(response, req)
		if response.Code != http.StatusOK {
			t.Fatalf("request %d returned status %d: %s", requestIndex, response.Code, response.Body.String())
		}
	}
	if store.listInboundTrafficCalls != 1 || store.listTrafficSamplesCalls != 2 {
		t.Fatalf("repeated analytics request should reuse the response cache: inbound reads=%d sample reads=%d", store.listInboundTrafficCalls, store.listTrafficSamplesCalls)
	}
}

func TestTrafficV2AnalyticsRanksUseBothScopes(t *testing.T) {
	t0 := time.Now().UTC().Add(-50 * time.Minute).Truncate(time.Second)
	inbound := db.Inbound{
		ID:       1,
		Remark:   "edge",
		Protocol: "vless",
		Port:     443,
		Enabled:  true,
		Clients:  []db.Client{{ID: 10, StatsKey: "client-key", Email: "client@example.com", Enabled: true}},
	}
	store := &countingSummaryStore{
		inbounds: []db.Inbound{inbound},
		samples: []db.TrafficSample{
			{SampledAt: t0.Format(time.RFC3339), Engine: "xray", ScopeType: "client", ScopeKey: "client-key", DeltaUp: 10, DeltaDown: 20, Status: "ok"},
			{SampledAt: t0.Format(time.RFC3339), Engine: "xray", ScopeType: "inbound", ScopeKey: db.GeneratedInboundTag(inbound), DeltaUp: 30, DeltaDown: 40, Status: "ok"},
		},
	}
	response := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/traffic/v2/analytics?range=30d&scope_type=client", nil)
	trafficV2AnalyticsHandler(store, nil)(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("expected traffic v2 analytics 200, got %d body=%s", response.Code, response.Body.String())
	}
	var payload TrafficV2AnalyticsResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode v2 analytics: %v", err)
	}
	if len(payload.TopClients) != 1 || payload.TopClients[0].Total != 30 {
		t.Fatalf("expected client ranking from client samples, got %+v", payload.TopClients)
	}
	if len(payload.TopInbounds) != 1 || payload.TopInbounds[0].Total != 70 {
		t.Fatalf("expected inbound ranking from inbound samples, got %+v", payload.TopInbounds)
	}
	if len(store.trafficAnalyticsBuckets) != 2 || store.trafficAnalyticsBuckets[0] != 21600 || store.trafficAnalyticsBuckets[1] != 21600 {
		t.Fatalf("analytics should request database bucket aggregation, got %+v", store.trafficAnalyticsBuckets)
	}
	if len(store.trafficSampleWindowUntil) != 2 || store.trafficSampleWindowUntil[0].IsZero() || store.trafficSampleWindowUntil[1].IsZero() {
		t.Fatalf("analytics should query a bounded time window, got %+v", store.trafficSampleWindowUntil)
	}
}

func TestTrafficV2AnalyticsUsesEmailFallbackForClientsWithoutStatsKey(t *testing.T) {
	t0 := time.Now().UTC().Add(-50 * time.Minute).Truncate(time.Second)
	inbound := db.Inbound{
		ID:       1,
		Remark:   "edge",
		Protocol: "vless",
		Port:     443,
		Enabled:  true,
		Clients:  []db.Client{{ID: 10, Email: "legacy@example.com", Enabled: true}},
	}
	store := &countingSummaryStore{
		inbounds: []db.Inbound{inbound},
		samples: []db.TrafficSample{
			{SampledAt: t0.Format(time.RFC3339), Engine: "xray", ScopeType: "client", ScopeKey: "legacy@example.com", TotalUp: 10, TotalDown: 20, DeltaUp: 10, DeltaDown: 20, RateUp: 1, RateDown: 2, Status: "ok"},
		},
	}
	response := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/traffic/v2/analytics?range=1h&scope_type=client", nil)
	trafficV2AnalyticsHandler(store, nil)(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("expected traffic v2 analytics 200, got %d body=%s", response.Code, response.Body.String())
	}
	var payload TrafficV2AnalyticsResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode v2 analytics: %v", err)
	}
	if payload.Summary.Total != 30 || len(payload.Series) != 1 {
		t.Fatalf("expected email-keyed client sample to be included in series, got summary=%+v series=%+v", payload.Summary, payload.Series)
	}
	if len(payload.TopClients) != 1 || payload.TopClients[0].ID != 10 || payload.TopClients[0].Total != 30 {
		t.Fatalf("expected email-keyed client sample to rank, got %+v", payload.TopClients)
	}
}

func TestTrafficV2AnalyticsKeepsSharedClientKeyAcrossExpectedEngines(t *testing.T) {
	samples := []db.TrafficSample{
		{SampledAt: "2026-06-25T01:00:00Z", Engine: "xray", ScopeType: "client", ScopeKey: "shared-key", DeltaUp: 10, DeltaDown: 20, Status: "ok"},
		{SampledAt: "2026-06-25T01:00:00Z", Engine: "singbox", ScopeType: "client", ScopeKey: "shared-key", DeltaUp: 30, DeltaDown: 40, Status: "ok"},
	}
	inbounds := []db.Inbound{
		{ID: 1, Protocol: "vless", Clients: []db.Client{{ID: 10, StatsKey: "shared-key", Email: "xray@example.com", Enabled: true}}},
		{ID: 2, Protocol: "hysteria2", Clients: []db.Client{{ID: 20, StatsKey: "shared-key", Email: "singbox@example.com", Enabled: true}}},
	}
	filtered := filterTrafficAnalyticsSamples(samples, "client", inbounds)
	if len(filtered) != 2 {
		t.Fatalf("expected shared client key to keep both expected engines, got %+v", filtered)
	}
	series := bucketTrafficAnalyticsSeries(filtered, 60, "usage")
	if len(series) != 1 || series[0].Total != 100 {
		t.Fatalf("expected both engine samples to contribute to client analytics, got %+v", series)
	}
	ranks := rankTrafficAnalyticsSamples(filtered, "client", inbounds, 2, "usage")
	if len(ranks) != 2 {
		t.Fatalf("expected shared client key to keep separate engine ranks, got %+v", ranks)
	}
	byID := map[int64]int64{}
	for _, rank := range ranks {
		byID[rank.ID] = rank.Total
	}
	if byID[10] != 30 || byID[20] != 70 {
		t.Fatalf("expected shared key ranks to preserve engine-specific clients, got %+v", ranks)
	}
}

func TestTrafficV2AnalyticsFallbackKeepsSharedClientKeyPerEngine(t *testing.T) {
	t0 := time.Now().UTC().Add(-50 * time.Minute).Truncate(time.Second)
	xrayInbound := db.Inbound{
		ID:       1,
		Remark:   "xray-edge",
		Protocol: "vless",
		Port:     443,
		Enabled:  true,
		Clients:  []db.Client{{ID: 10, StatsKey: "shared-key", Email: "xray@example.com", Enabled: true}},
	}
	singboxInbound := db.Inbound{
		ID:       2,
		Remark:   "singbox-edge",
		Protocol: "hysteria2",
		Port:     8443,
		Enabled:  true,
		Clients:  []db.Client{{ID: 20, StatsKey: "shared-key", Email: "singbox@example.com", Enabled: true}},
	}
	store := &countingSummaryStore{
		inbounds: []db.Inbound{xrayInbound, singboxInbound},
		samples: []db.TrafficSample{
			{SampledAt: t0.Format(time.RFC3339), Engine: "xray", ScopeType: "client", ScopeKey: "shared-key", DeltaUp: 10, DeltaDown: 20, RateUp: 1, RateDown: 2, Status: "ok"},
			{SampledAt: t0.Format(time.RFC3339), Engine: "singbox", ScopeType: "client", ScopeKey: "shared-key", DeltaUp: 30, DeltaDown: 40, RateUp: 3, RateDown: 4, Status: "ok"},
		},
	}
	response := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/traffic/v2/analytics?range=1h&scope_type=inbound&top=2", nil)
	trafficV2AnalyticsHandler(store, nil)(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("expected traffic v2 analytics 200, got %d body=%s", response.Code, response.Body.String())
	}
	var payload TrafficV2AnalyticsResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode v2 analytics: %v", err)
	}
	if payload.Summary.Total != 100 || len(payload.TopInbounds) != 2 {
		t.Fatalf("expected both shared-key engines to be aggregated separately, summary=%+v top=%+v", payload.Summary, payload.TopInbounds)
	}
	byScope := map[string]int64{}
	for _, rank := range payload.TopInbounds {
		byScope[rank.ScopeKey] = rank.Total
	}
	if byScope[db.GeneratedInboundTag(xrayInbound)] != 30 || byScope[inboundStatsKey(singboxInbound)] != 70 {
		t.Fatalf("expected shared key fallback to preserve engine-specific inbound mapping, got %+v", payload.TopInbounds)
	}
}

func TestTrafficV2AnalyticsStoreStubFiltersSampleWindow(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	store := &countingSummaryStore{
		samples: []db.TrafficSample{
			{SampledAt: now.Add(-2 * time.Hour).Format(time.RFC3339), ScopeType: "client", ScopeKey: "too-old", DeltaUp: 100, Status: "ok"},
			{SampledAt: now.Add(-30 * time.Minute).Format(time.RFC3339), ScopeType: "client", ScopeKey: "inside", DeltaUp: 10, Status: "ok"},
			{SampledAt: now.Add(2 * time.Hour).Format(time.RFC3339), ScopeType: "client", ScopeKey: "too-new", DeltaUp: 100, Status: "ok"},
			{SampledAt: now.Add(-30 * time.Minute).Format(time.RFC3339), ScopeType: "inbound", ScopeKey: "wrong-scope", DeltaUp: 100, Status: "ok"},
		},
	}
	samples, err := store.ListTrafficAnalyticsSamples(context.Background(), db.TrafficAnalyticsSampleParams{
		ScopeType:     "client",
		Since:         now.Add(-time.Hour),
		Until:         now,
		BucketSeconds: 60,
	})
	if err != nil {
		t.Fatalf("list analytics samples: %v", err)
	}
	if len(samples) != 1 || samples[0].ScopeKey != "inside" {
		t.Fatalf("expected stub to mirror bounded analytics window, got %+v", samples)
	}
}

func TestTrafficV2AnalyticsFallsBackToClientSamplesForMissingInboundSamples(t *testing.T) {
	t0 := time.Now().UTC().Add(-50 * time.Minute).Truncate(time.Second)
	t1 := t0.Add(time.Minute)
	inbound := db.Inbound{
		ID:       1,
		Remark:   "edge",
		Protocol: "vless",
		Port:     443,
		Enabled:  true,
		Clients: []db.Client{
			{ID: 10, StatsKey: "client-a", Email: "a@example.com", Enabled: true},
			{ID: 11, StatsKey: "client-b", Email: "b@example.com", Enabled: true},
			{ID: 13, StatsKey: "client-waiting", Email: "waiting@example.com", Enabled: true},
			{ID: 12, StatsKey: "client-disabled", Email: "disabled@example.com", Enabled: false},
		},
	}
	store := &countingSummaryStore{
		inbounds: []db.Inbound{inbound},
		samples: []db.TrafficSample{
			{SampledAt: t0.Format(time.RFC3339), Engine: "xray", ScopeType: "inbound", ScopeKey: db.GeneratedInboundTag(inbound), TotalUp: 5, TotalDown: 6, DeltaUp: 5, DeltaDown: 6, RateUp: 0.5, RateDown: 0.6, WindowSeconds: 5, Status: "ok"},
			{SampledAt: t0.Format(time.RFC3339), Engine: "xray", ScopeType: "client", ScopeKey: "client-a", TotalUp: 100, TotalDown: 200, DeltaUp: 10, DeltaDown: 20, RateUp: 1, RateDown: 2, WindowSeconds: 5, Status: "ok"},
			{SampledAt: t1.Format(time.RFC3339), Engine: "xray", ScopeType: "client", ScopeKey: "client-a", TotalUp: 100, TotalDown: 200, DeltaUp: 10, DeltaDown: 20, RateUp: 1, RateDown: 2, WindowSeconds: 5, Status: "ok"},
			{SampledAt: t1.Format(time.RFC3339), Engine: "xray", ScopeType: "client", ScopeKey: "client-b", TotalUp: 300, TotalDown: 400, DeltaUp: 30, DeltaDown: 40, RateUp: 3, RateDown: 4, WindowSeconds: 5, Status: "ok"},
			{SampledAt: t1.Format(time.RFC3339), Engine: "xray", ScopeType: "client", ScopeKey: "client-waiting", TotalUp: 0, TotalDown: 0, DeltaUp: 0, DeltaDown: 0, RateUp: 0, RateDown: 0, WindowSeconds: 0, Status: "waiting"},
			{SampledAt: t1.Format(time.RFC3339), Engine: "xray", ScopeType: "client", ScopeKey: "client-disabled", TotalUp: 900, TotalDown: 900, DeltaUp: 90, DeltaDown: 90, RateUp: 9, RateDown: 9, WindowSeconds: 5, Status: "ok"},
		},
	}
	response := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/traffic/v2/analytics?range=1h&scope_type=inbound", nil)
	trafficV2AnalyticsHandler(store, nil)(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("expected traffic v2 analytics 200, got %d body=%s", response.Code, response.Body.String())
	}
	var payload TrafficV2AnalyticsResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode v2 analytics: %v", err)
	}
	if len(payload.Series) != 2 {
		t.Fatalf("expected inbound series from aggregated client samples, got %+v", payload.Series)
	}
	if payload.Series[0].Up != 5 || payload.Series[0].Down != 6 || payload.Series[0].Total != 11 {
		t.Fatalf("expected native inbound point to stay native, got %+v", payload.Series[0])
	}
	if payload.Series[1].Up != 40 || payload.Series[1].Down != 60 || payload.Series[1].Total != 100 || payload.Series[1].RateTotal != 10 {
		t.Fatalf("expected missing native point to fall back to client aggregate, got %+v", payload.Series[1])
	}
	if len(payload.TopInbounds) != 1 || payload.TopInbounds[0].ScopeKey != db.GeneratedInboundTag(inbound) || payload.TopInbounds[0].Total != 111 {
		t.Fatalf("expected inbound rank from aggregated client samples, got %+v", payload.TopInbounds)
	}
}

func TestTrafficV2AnalyticsSeriesSkipsNonAggregateStatuses(t *testing.T) {
	samples := []db.TrafficSample{
		{SampledAt: "2026-06-25T01:00:00Z", Engine: "xray", ScopeType: "client", ScopeKey: "ok", TotalUp: 10, TotalDown: 20, DeltaUp: 10, DeltaDown: 20, RateUp: 1, RateDown: 2, Status: "OK"},
		{SampledAt: "2026-06-25T01:00:00Z", Engine: "xray", ScopeType: "client", ScopeKey: "partial", TotalUp: 1, TotalDown: 2, DeltaUp: 1, DeltaDown: 2, RateUp: 0.1, RateDown: 0.2, Status: "Partial"},
		{SampledAt: "2026-06-25T01:00:00Z", Engine: "xray", ScopeType: "client", ScopeKey: "waiting", TotalUp: 1000, TotalDown: 2000, DeltaUp: 1000, DeltaDown: 2000, RateUp: 100, RateDown: 200, Status: "waiting"},
		{SampledAt: "2026-06-25T01:00:00Z", Engine: "xray", ScopeType: "client", ScopeKey: "unavailable", TotalUp: 3000, TotalDown: 4000, DeltaUp: 3000, DeltaDown: 4000, RateUp: 300, RateDown: 400, Status: "unavailable"},
		{SampledAt: "2026-06-25T01:00:00Z", Engine: "xray", ScopeType: "client", ScopeKey: "stale", TotalUp: 5000, TotalDown: 6000, DeltaUp: 5000, DeltaDown: 6000, RateUp: 500, RateDown: 600, Status: "stale"},
	}
	usage := bucketTrafficAnalyticsSeries(samples, 60, "usage")
	if len(usage) != 1 || usage[0].Total != 33 || usage[0].RateTotal < 1.64 || usage[0].RateTotal > 1.66 {
		t.Fatalf("usage series should ignore non-aggregate statuses, got %+v", usage)
	}
	cumulative := bucketTrafficAnalyticsSeries(samples, 60, "cumulative")
	if len(cumulative) != 1 || cumulative[0].Total != 33 || cumulative[0].RateTotal < 1.64 || cumulative[0].RateTotal > 1.66 {
		t.Fatalf("cumulative series should ignore non-aggregate statuses, got %+v", cumulative)
	}
}

func TestTrafficV2AnalyticsEmptyReasonWhenOnlyNonAggregateSamplesRemain(t *testing.T) {
	t0 := time.Now().UTC().Add(-50 * time.Minute).Truncate(time.Second)
	inbound := db.Inbound{
		ID:       1,
		Remark:   "edge",
		Protocol: "vless",
		Port:     443,
		Enabled:  true,
		Clients:  []db.Client{{ID: 10, StatsKey: "waiting-key", Email: "waiting@example.com", Enabled: true}},
	}
	store := &countingSummaryStore{
		inbounds: []db.Inbound{inbound},
		samples: []db.TrafficSample{
			{SampledAt: t0.Format(time.RFC3339), Engine: "xray", ScopeType: "client", ScopeKey: "waiting-key", DeltaUp: 1000, DeltaDown: 2000, RateUp: 100, RateDown: 200, Status: "waiting"},
		},
	}
	response := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/traffic/v2/analytics?range=1h&scope_type=client", nil)
	trafficV2AnalyticsHandler(store, nil)(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("expected traffic v2 analytics 200, got %d body=%s", response.Code, response.Body.String())
	}
	var payload TrafficV2AnalyticsResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode v2 analytics: %v", err)
	}
	if payload.Summary.HasData || payload.Summary.EmptyReason != "waiting" || len(payload.Series) != 0 {
		t.Fatalf("expected empty reason when only non-aggregate samples remain, got summary=%+v series=%+v", payload.Summary, payload.Series)
	}
}

func TestTrafficV2AnalyticsRanksFollowMetricSemantics(t *testing.T) {
	samples := []db.TrafficSample{
		{SampledAt: "2026-06-25T01:00:00Z", Engine: "xray", ScopeType: "client", ScopeKey: "slow-heavy", TotalUp: 1000, TotalDown: 0, DeltaUp: 1000, DeltaDown: 0, RateUp: 1, RateDown: 0, Status: "ok"},
		{SampledAt: "2026-06-25T01:00:00Z", Engine: "xray", ScopeType: "client", ScopeKey: "fast-light", TotalUp: 10, TotalDown: 0, DeltaUp: 10, DeltaDown: 0, RateUp: 50, RateDown: 0, Status: "ok"},
		{SampledAt: "2026-06-25T02:00:00Z", Engine: "xray", ScopeType: "client", ScopeKey: "slow-heavy", TotalUp: 1100, TotalDown: 0, DeltaUp: 100, DeltaDown: 0, RateUp: 2, RateDown: 0, Status: "ok"},
		{SampledAt: "2026-06-25T02:00:00Z", Engine: "xray", ScopeType: "client", ScopeKey: "fast-light", TotalUp: 20, TotalDown: 0, DeltaUp: 10, DeltaDown: 0, RateUp: 60, RateDown: 0, Status: "ok"},
	}
	inbounds := []db.Inbound{{
		ID:       1,
		Protocol: "vless",
		Clients: []db.Client{
			{ID: 10, StatsKey: "slow-heavy", Email: "slow@example.com", Enabled: true},
			{ID: 11, StatsKey: "fast-light", Email: "fast@example.com", Enabled: true},
		},
	}}
	usageRanks := rankTrafficAnalyticsSamples(samples, "client", inbounds, 2, "usage")
	if len(usageRanks) != 2 || usageRanks[0].ScopeKey != "slow-heavy" || usageRanks[0].Total != 1100 {
		t.Fatalf("usage ranks should sort by interval deltas, got %+v", usageRanks)
	}
	rateRanks := rankTrafficAnalyticsSamples(samples, "client", inbounds, 2, "rate")
	if len(rateRanks) != 2 || rateRanks[0].ScopeKey != "fast-light" || rateRanks[0].RateTotal != 55 {
		t.Fatalf("rate ranks should sort by average rate, got %+v", rateRanks)
	}
	cumulativeRanks := rankTrafficAnalyticsSamples(samples, "client", inbounds, 2, "cumulative")
	if len(cumulativeRanks) != 2 || cumulativeRanks[0].ScopeKey != "slow-heavy" || cumulativeRanks[0].Total != 1100 || cumulativeRanks[1].Total != 20 {
		t.Fatalf("cumulative ranks should use latest totals, got %+v", cumulativeRanks)
	}
}

func TestSummarizeTrafficUsesFreshClientAggregateWhenInboundStateIsStale(t *testing.T) {
	staleAt := time.Now().UTC().Add(-10 * time.Minute).Format(time.RFC3339Nano)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	store := &countingSummaryStore{
		states: []db.TrafficState{
			{Engine: "xray", ScopeType: "inbound", ScopeKey: "inbound-1-vless", TotalUp: 100, TotalDown: 200, DeltaUp: 10, DeltaDown: 20, RateUp: 1, RateDown: 2, WindowSeconds: 5, Status: "ok", LastSeenAt: staleAt},
			{Engine: "xray", ScopeType: "client", ScopeKey: "c_fresh", TotalUp: 30, TotalDown: 40, DeltaUp: 3, DeltaDown: 4, RateUp: 0.3, RateDown: 0.4, WindowSeconds: 5, Status: "ok", LastSeenAt: now},
		},
	}
	inbounds := []db.Inbound{{ID: 1, Protocol: "vless", Enabled: true, Clients: []db.Client{
		{ID: 10, StatsKey: "c_fresh", Email: "fresh@example.com", Enabled: true},
		{ID: 11, StatsKey: "c_waiting", Email: "waiting@example.com", Enabled: true},
	}}}
	trafficByInbound, _ := summarizeTraffic(context.Background(), store, inbounds)
	inbound := trafficByInbound[1]
	if inbound.Status != "partial" || inbound.Source != "client_aggregate" || inbound.Up != 30 || inbound.Down != 40 || inbound.RateTotal != 0.7 {
		t.Fatalf("expected stale inbound state to fall back to fresh client aggregate, got %+v", inbound)
	}
}

func TestTrafficV2AnalyticsCumulativeSummaryUsesLatestBucket(t *testing.T) {
	series := []TrafficV2AnalyticsPoint{
		{Time: "2026-06-25T01:00:00Z", Up: 100, Down: 200, Total: 300, RateUp: 1, RateDown: 2, RateTotal: 3},
		{Time: "2026-06-25T02:00:00Z", Up: 150, Down: 260, Total: 410, RateUp: 4, RateDown: 5, RateTotal: 9},
	}
	summary := summarizeTrafficAnalyticsSeries(series, "cumulative")
	if summary.Up != 150 || summary.Down != 260 || summary.Total != 410 || summary.RateTotal != 9 {
		t.Fatalf("cumulative summary should use latest bucket totals, got %+v", summary)
	}
	if summary.PeakTotal != 410 || summary.PeakAt != "2026-06-25T02:00:00Z" {
		t.Fatalf("cumulative peak should still be derived from the series, got %+v", summary)
	}
}

func TestTrafficV2AnalyticsRateSeriesKeepsFloatRateFields(t *testing.T) {
	samples := []db.TrafficSample{
		{SampledAt: "2026-06-25T01:00:00Z", ScopeType: "inbound", ScopeKey: "inbound-1-vless", Engine: "xray", RateUp: 0.4, RateDown: 0.5, DeltaUp: 10, DeltaDown: 20},
	}
	series := bucketTrafficAnalyticsSeries(samples, 60, "rate")
	if len(series) != 1 {
		t.Fatalf("expected one rate point, got %+v", series)
	}
	point := series[0]
	if point.Up != 0 || point.Down != 0 || point.Total != 0 {
		t.Fatalf("rate mode should not coerce float rates into integer byte fields, got %+v", point)
	}
	if point.RateUp != 0.4 || point.RateDown != 0.5 || point.RateTotal != 0.9 {
		t.Fatalf("rate mode should preserve float rate fields, got %+v", point)
	}
}

func TestTrafficV2AnalyticsHeatmapAggregatesByHour(t *testing.T) {
	series := []TrafficV2AnalyticsPoint{
		{Time: "2026-06-25T01:00:00Z", Total: 10},
		{Time: "2026-06-25T01:30:00Z", Total: 15},
		{Time: "2026-06-25T02:00:00Z", Total: 20},
	}
	heatmap := heatmapTrafficAnalytics(series)
	if len(heatmap) != 2 {
		t.Fatalf("expected unique hourly heatmap buckets, got %+v", heatmap)
	}
	if heatmap[0].Day != "2026-06-25" || heatmap[0].Hour != 1 || heatmap[0].Total != 25 {
		t.Fatalf("unexpected first heatmap bucket: %+v", heatmap[0])
	}
	if heatmap[1].Hour != 2 || heatmap[1].Total != 20 {
		t.Fatalf("unexpected second heatmap bucket: %+v", heatmap[1])
	}
}

func TestSummarizeTrafficUsesClientEmailWhenStatsKeyIsEmpty(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	store := &countingSummaryStore{
		states: []db.TrafficState{
			{Engine: "xray", ScopeType: "client", ScopeKey: "legacy@example.com", TotalUp: 12, TotalDown: 34, Status: "waiting", LastSeenAt: now},
		},
	}
	inbounds := []db.Inbound{{ID: 1, Protocol: "vless", Enabled: true, Clients: []db.Client{{ID: 10, Email: "legacy@example.com", Enabled: true}}}}
	trafficByInbound, trafficByClient := summarizeTraffic(context.Background(), store, inbounds)
	client := trafficByClient[10]
	if client.Status != "waiting" || client.Up != 12 || client.Down != 34 {
		t.Fatalf("expected email-keyed client state to be selected, got %+v", client)
	}
	inbound := trafficByInbound[1]
	if inbound.Status != "waiting" || inbound.Up != 0 || inbound.Down != 0 || inbound.Total != 0 {
		t.Fatalf("expected inbound without inbound state to remain waiting/zero, got %+v", inbound)
	}
}

func TestTrafficSummaryKeepsClientTotalsWhenOnlyClientStateExists(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	store := &countingSummaryStore{
		inbounds: []db.Inbound{{
			ID:       1,
			Protocol: "vless",
			Enabled:  true,
			Clients:  []db.Client{{ID: 10, StatsKey: "c_only", Email: "user@example.com", Enabled: true}},
		}},
		states: []db.TrafficState{
			{Engine: "xray", ScopeType: "client", ScopeKey: "c_only", TotalUp: 30, TotalDown: 40, Status: "waiting", LastSeenAt: now},
		},
	}
	snapshot := buildTrafficV2Snapshot(trafficView{
		inbounds: store.inbounds,
		trafficByInbound: map[int64]inboundTrafficSummary{
			1: {Status: "waiting", Source: "migate"},
		},
		trafficByClient: map[int64]clientTrafficSummary{
			10: {Up: 30, Down: 40, Total: 70, Status: "waiting", Source: "client"},
		},
	})
	if snapshot.Total.Cumulative.Total != 0 || snapshot.Total.Cumulative.Up != 0 || snapshot.Total.Cumulative.Down != 0 {
		t.Fatalf("expected v2 snapshot to aggregate inbound totals only, got %+v", snapshot.Total.Cumulative)
	}
}

func TestSummarizeTrafficKeepsXrayWaitingMarkerFreshWithCumulativeTotals(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	store := &countingSummaryStore{
		states: []db.TrafficState{
			{Engine: "xray", ScopeType: "inbound", ScopeKey: "inbound-1-vless", TotalUp: 30, TotalDown: 40, RateUp: 0, RateDown: 0, Status: "waiting", LastSeenAt: now},
			{Engine: "xray", ScopeType: "client", ScopeKey: "c_waiting", TotalUp: 30, TotalDown: 40, RateUp: 0, RateDown: 0, Status: "waiting", LastSeenAt: now},
		},
	}
	inbounds := []db.Inbound{{ID: 1, Protocol: "vless", Enabled: true, Clients: []db.Client{{ID: 10, StatsKey: "c_waiting", Email: "user@example.com", Enabled: true}}}}
	trafficByInbound, trafficByClient := summarizeTraffic(context.Background(), store, inbounds)
	client := trafficByClient[10]
	if client.Status != "waiting" || client.Up != 30 || client.Down != 40 || client.RateUp != 0 || client.RateDown != 0 {
		t.Fatalf("expected fresh waiting client with cumulative totals, got %+v", client)
	}
	inbound := trafficByInbound[1]
	if inbound.Status != "waiting" || inbound.Up != 30 || inbound.Down != 40 || inbound.RateUp != 0 || inbound.RateDown != 0 {
		t.Fatalf("expected fresh waiting inbound state instead of stale, got %+v", inbound)
	}
	coverage := buildTrafficCoverage(trafficByInbound)
	engines := coverage["engines"].(map[string]string)
	if coverage["overall"] != "waiting" || engines["xray"] != "waiting" || coverage["stale"] != 0 {
		t.Fatalf("waiting xray marker should not produce stale coverage, got %+v", coverage)
	}
}

func TestSummarizeTrafficAggregatesClientUnavailableWhenNoInboundStateExists(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	store := &countingSummaryStore{
		states: []db.TrafficState{
			{Engine: "xray", ScopeType: "client", ScopeKey: "c_unavailable", TotalUp: 30, TotalDown: 40, RateUp: 0, RateDown: 0, Status: "unavailable", Message: "stats offline", LastSeenAt: now},
		},
	}
	inbounds := []db.Inbound{{ID: 1, Protocol: "vless", Enabled: true, Clients: []db.Client{{ID: 10, StatsKey: "c_unavailable", Email: "user@example.com", Enabled: true}}}}
	trafficByInbound, trafficByClient := summarizeTraffic(context.Background(), store, inbounds)
	client := trafficByClient[10]
	if client.Status != "unavailable" || client.Up != 30 || client.Down != 40 || client.Message != "stats offline" {
		t.Fatalf("expected unavailable client state with totals, got %+v", client)
	}
	inbound := trafficByInbound[1]
	if inbound.Status != "waiting" || inbound.Up != 0 || inbound.Down != 0 || inbound.Total != 0 || inbound.RateUp != 0 || inbound.RateDown != 0 {
		t.Fatalf("expected inbound without inbound state to remain waiting/zero, got %+v", inbound)
	}
	coverage := buildTrafficCoverage(trafficByInbound)
	engines := coverage["engines"].(map[string]string)
	if coverage["overall"] != "waiting" || engines["xray"] != "waiting" {
		t.Fatalf("dashboard coverage should reflect missing inbound state, got %+v", coverage)
	}
}

func TestSummarizeTrafficKeepsNativeInboundOKWhenSomeClientsAreWaiting(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	store := &countingSummaryStore{
		states: []db.TrafficState{
			{Engine: "xray", ScopeType: "inbound", ScopeKey: "inbound-1-vless", TotalUp: 100, TotalDown: 200, RateUp: 10, RateDown: 20, Status: "ok", LastSeenAt: now},
			{Engine: "xray", ScopeType: "client", ScopeKey: "c_ok", TotalUp: 60, TotalDown: 80, RateUp: 6, RateDown: 8, Status: "ok", LastSeenAt: now},
			{Engine: "xray", ScopeType: "client", ScopeKey: "c_waiting", TotalUp: 40, TotalDown: 120, RateUp: 0, RateDown: 0, Status: "waiting", LastSeenAt: now},
		},
	}
	inbounds := []db.Inbound{{
		ID:       1,
		Protocol: "vless",
		Enabled:  true,
		Clients: []db.Client{
			{ID: 10, StatsKey: "c_ok", Email: "ok@example.com", Enabled: true},
			{ID: 11, StatsKey: "c_waiting", Email: "waiting@example.com", Enabled: true},
		},
	}}
	trafficByInbound, trafficByClient := summarizeTraffic(context.Background(), store, inbounds)
	if trafficByClient[10].Status != "ok" || trafficByClient[11].Status != "waiting" {
		t.Fatalf("expected client statuses ok/waiting, got ok=%+v waiting=%+v", trafficByClient[10], trafficByClient[11])
	}
	inbound := trafficByInbound[1]
	if inbound.Status != "ok" || inbound.Up != 100 || inbound.Down != 200 || inbound.RateUp != 10 || inbound.RateDown != 20 {
		t.Fatalf("native inbound stats should stay ok even when a client is waiting, got %+v", inbound)
	}
	coverage := buildTrafficCoverage(trafficByInbound)
	engines := coverage["engines"].(map[string]string)
	if coverage["overall"] != "ok" || engines["xray"] != "ok" {
		t.Fatalf("dashboard inbound coverage should follow native inbound status, got %+v", coverage)
	}
}

func TestBuildTrafficCoverageNormalizesSingBoxEngineKey(t *testing.T) {
	coverage := buildTrafficCoverage(map[int64]inboundTrafficSummary{
		1: {Engine: "sing-box", Status: "ok"},
	})
	engines, ok := coverage["engines"].(map[string]string)
	if !ok {
		t.Fatalf("expected engines map, got %#v", coverage["engines"])
	}
	if engines["singbox"] != "ok" {
		t.Fatalf("expected normalized singbox status, got %+v", engines)
	}
	if _, exists := engines["sing-box"]; exists {
		t.Fatalf("did not expect dashed sing-box key: %+v", engines)
	}
}

func TestBuildTrafficCoverageAggregatesEngineStatusDeterministically(t *testing.T) {
	for i := 0; i < 20; i++ {
		coverage := buildTrafficCoverage(map[int64]inboundTrafficSummary{
			1: {Engine: "xray", Status: "ok"},
			2: {Engine: "xray", Status: "waiting"},
			3: {Engine: "singbox", Status: "unsupported"},
		})
		engines, ok := coverage["engines"].(map[string]string)
		if !ok {
			t.Fatalf("expected engines map, got %#v", coverage["engines"])
		}
		if coverage["overall"] != "partial" || engines["xray"] != "partial" || engines["singbox"] != "unsupported" {
			t.Fatalf("unexpected coverage: %+v", coverage)
		}
	}
}

func TestBuildTrafficCoverageStatusSemantics(t *testing.T) {
	coverage := buildTrafficCoverage(map[int64]inboundTrafficSummary{})
	engines := coverage["engines"].(map[string]string)
	if coverage["overall"] != "not_configured" || engines["xray"] != "not_configured" || engines["singbox"] != "not_configured" {
		t.Fatalf("empty traffic coverage should be not_configured, got %+v", coverage)
	}

	coverage = buildTrafficCoverage(map[int64]inboundTrafficSummary{
		1: {Engine: "singbox", Status: "not_configured"},
	})
	engines = coverage["engines"].(map[string]string)
	if coverage["overall"] != "not_configured" || engines["singbox"] != "not_configured" || coverage["not_configured"] != 1 {
		t.Fatalf("not_configured should remain distinct from waiting, got %+v", coverage)
	}

	coverage = buildTrafficCoverage(map[int64]inboundTrafficSummary{
		1: {Engine: "xray", Status: "ok"},
		2: {Engine: "singbox", Status: "not_configured"},
	})
	engines = coverage["engines"].(map[string]string)
	if coverage["overall"] != "ok" || engines["xray"] != "ok" || engines["singbox"] != "not_configured" {
		t.Fatalf("ok plus not_configured should not be partial or failed, got %+v", coverage)
	}

	coverage = buildTrafficCoverage(map[int64]inboundTrafficSummary{
		1: {Engine: "xray", Status: "ok"},
		2: {Engine: "singbox", Status: "unsupported"},
	})
	engines = coverage["engines"].(map[string]string)
	if coverage["overall"] != "partial" || engines["xray"] != "ok" || engines["singbox"] != "unsupported" {
		t.Fatalf("ok plus unsupported should be partial with singbox unsupported, got %+v", coverage)
	}

	coverage = buildTrafficCoverage(map[int64]inboundTrafficSummary{
		1: {Engine: "xray", Status: "waiting"},
		2: {Engine: "singbox", Status: "not_configured"},
	})
	engines = coverage["engines"].(map[string]string)
	if coverage["overall"] != "waiting" || engines["xray"] != "waiting" || engines["singbox"] != "not_configured" {
		t.Fatalf("waiting plus not_configured should remain waiting without core failure, got %+v", coverage)
	}

	coverage = buildTrafficCoverage(map[int64]inboundTrafficSummary{
		1: {Engine: "singbox", Status: "unsupported"},
		2: {Engine: "singbox", Status: "unsupported"},
	})
	if coverage["overall"] != "unsupported" {
		t.Fatalf("all unsupported should be unsupported, got %+v", coverage)
	}

	coverage = buildTrafficCoverage(map[int64]inboundTrafficSummary{
		1: {Engine: "xray", Status: "waiting"},
		2: {Engine: "singbox", Status: "unsupported"},
	})
	engines = coverage["engines"].(map[string]string)
	if coverage["overall"] != "unsupported" || engines["xray"] != "waiting" || engines["singbox"] != "unsupported" {
		t.Fatalf("unsupported plus waiting should keep unsupported visible, got %+v", coverage)
	}

	coverage = buildTrafficCoverage(map[int64]inboundTrafficSummary{
		1: {Engine: "xray", Status: "unavailable"},
		2: {Engine: "singbox", Status: "not_configured"},
	})
	if coverage["overall"] != "unavailable" {
		t.Fatalf("unavailable without ok should be unavailable, got %+v", coverage)
	}
}

func TestBuildTrafficCoverageCountsPartialStatus(t *testing.T) {
	coverage := buildTrafficCoverage(map[int64]inboundTrafficSummary{
		1: {Engine: "xray", Status: "partial"},
		2: {Engine: "singbox", Status: "partial"},
	})
	if coverage["overall"] != "partial" || coverage["partial"] != 2 {
		t.Fatalf("expected all-partial coverage, got %+v", coverage)
	}
}

func TestTrafficAnalyticsDropsUnknownKeysAndSortsByTime(t *testing.T) {
	inbounds := []db.Inbound{{
		ID: 1, Protocol: "vless",
		Clients: []db.Client{{ID: 10, StatsKey: "c_xray"}},
	}}
	samples := []db.TrafficSample{
		{SampledAt: "2026-06-16T00:02:00Z", Engine: "xray", ScopeType: "client", ScopeKey: "c_xray", DeltaUp: 20, DeltaDown: 30},
		{SampledAt: "2026-06-16T00:01:00Z", Engine: "xray", ScopeType: "client", ScopeKey: "old_deleted", TotalUp: 999, TotalDown: 999},
		{SampledAt: "2026-06-16T00:01:00Z", Engine: "singbox", ScopeType: "client", ScopeKey: "c_xray", TotalUp: 888, TotalDown: 888},
		{SampledAt: "2026-06-16T00:01:00Z", Engine: "xray", ScopeType: "client", ScopeKey: "c_xray", DeltaUp: 10, DeltaDown: 15},
	}
	filtered := filterTrafficAnalyticsSamples(samples, "client", inbounds)
	points := bucketTrafficAnalyticsSeries(filtered, 60, "usage")
	if len(points) != 2 {
		t.Fatalf("expected two sorted known-key points, got %+v", points)
	}
	if points[0].Time != "2026-06-16T00:01:00Z" || points[0].Up != 10 || points[0].Down != 15 {
		t.Fatalf("unexpected first point: %+v", points[0])
	}
	if points[1].Time != "2026-06-16T00:02:00Z" || points[1].Up != 20 || points[1].Down != 30 {
		t.Fatalf("unexpected second point: %+v", points[1])
	}
}

func TestTrafficAnalyticsDropsUnexpectedEngineWhenExpectedEngineMissing(t *testing.T) {
	inbounds := []db.Inbound{{
		ID: 1, Protocol: "hysteria2",
		Clients: []db.Client{{ID: 10, StatsKey: "c_hy2"}},
	}}
	samples := []db.TrafficSample{
		{SampledAt: "2026-06-16T00:01:00Z", Engine: "xray", ScopeType: "client", ScopeKey: "c_hy2", TotalUp: 10, TotalDown: 15},
		{SampledAt: "2026-06-16T00:02:00Z", Engine: "xray", ScopeType: "client", ScopeKey: "c_hy2", TotalUp: 20, TotalDown: 30},
	}
	filtered := filterTrafficAnalyticsSamples(samples, "client", inbounds)
	if len(filtered) != 0 {
		t.Fatalf("expected no samples when expected engine sample is missing, got %+v", filtered)
	}
}

func TestCalculateCPUPercent(t *testing.T) {
	got := calculateCPUPercent(cpuSample{Idle: 40, Total: 100}, cpuSample{Idle: 50, Total: 140})
	if got != 75 {
		t.Fatalf("expected 75%% cpu, got %v", got)
	}
	for _, tc := range []struct {
		name     string
		previous cpuSample
		current  cpuSample
	}{
		{name: "no total delta", previous: cpuSample{Idle: 1, Total: 10}, current: cpuSample{Idle: 1, Total: 10}},
		{name: "counter reset", previous: cpuSample{Idle: 1, Total: 10}, current: cpuSample{Idle: 1, Total: 9}},
		{name: "idle exceeds total", previous: cpuSample{Idle: 1, Total: 10}, current: cpuSample{Idle: 12, Total: 15}},
	} {
		if got := calculateCPUPercent(tc.previous, tc.current); got != 0 {
			t.Fatalf("%s: expected 0, got %v", tc.name, got)
		}
	}
}

func TestCPUPercentSamplerUsesPreviousSampleWithoutSleeping(t *testing.T) {
	samples := []cpuSample{
		{Idle: 40, Total: 100},
		{Idle: 50, Total: 140},
	}
	idx := 0
	sampler := &cpuPercentSampler{read: func() (cpuSample, error) {
		if idx >= len(samples) {
			t.Fatal("unexpected extra cpu sample read")
		}
		sample := samples[idx]
		idx++
		return sample, nil
	}}
	if got := sampler.Sample(); got != 0 {
		t.Fatalf("first sample should seed baseline and return 0, got %v", got)
	}
	if got := sampler.Sample(); got != 75 {
		t.Fatalf("second sample should use previous sample, got %v", got)
	}

	failing := &cpuPercentSampler{read: func() (cpuSample, error) {
		return cpuSample{}, errors.New("read failed")
	}}
	if got := failing.Sample(); got != 0 {
		t.Fatalf("read failure should return 0, got %v", got)
	}
}

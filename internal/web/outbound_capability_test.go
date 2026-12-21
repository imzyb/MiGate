package web_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/imzyb/MiGate/internal/db"
	"github.com/imzyb/MiGate/internal/web"
)

func TestOutboundCapabilityAndLinkPreviewAPI(t *testing.T) {
	store, err := db.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	router := web.NewRouter(web.WithAutoCoreApply(false), web.WithStore(store))

	capabilities := httptest.NewRecorder()
	router.ServeHTTP(capabilities, httptest.NewRequest(http.MethodGet, "/api/outbound-capabilities", nil))
	if capabilities.Code != http.StatusOK || !strings.Contains(capabilities.Body.String(), "vless") {
		t.Fatalf("unexpected capability response %d: %s", capabilities.Code, capabilities.Body.String())
	}

	payload, err := json.Marshal(map[string]string{"text": "vless://11111111-1111-4111-8111-111111111111@example.com:443?security=reality&type=ws&host=cdn.example.com&path=%2Fws#edge"})
	if err != nil {
		t.Fatalf("encode preview request: %v", err)
	}
	preview := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/outbounds/import/preview", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(preview, req)
	if preview.Code != http.StatusOK || !strings.Contains(preview.Body.String(), "vless") || !strings.Contains(preview.Body.String(), "example.com") {
		t.Fatalf("unexpected preview response %d: %s", preview.Code, preview.Body.String())
	}
	var result struct {
		Nodes   []json.RawMessage
		Skipped []json.RawMessage
	}
	if err := json.Unmarshal(preview.Body.Bytes(), &result); err != nil || len(result.Nodes) != 1 || result.Skipped == nil || len(result.Skipped) != 0 {
		t.Fatalf("expected one node and an empty skipped array, got %s (%v)", preview.Body.String(), err)
	}
}

func TestOutboundImportPreviewSkipsLinksThatCannotBeSaved(t *testing.T) {
	store := openWebTestStore(t)
	router := web.NewRouter(web.WithAutoCoreApply(false), web.WithStore(store))
	links := []string{
		"trojan://secret@one.example:443?tls=1&type=grpc&serviceName=service%2Bname#node%2Bone",
		"vless://invalid@two.example:443",
		"vless://11111111-1111-4111-8111-111111111111@three.example:443?type=xhttp",
	}
	previewBody, _ := json.Marshal(map[string]string{"text": strings.Join(links, "\n")})
	preview := httptest.NewRecorder()
	router.ServeHTTP(preview, httptest.NewRequest(http.MethodPost, "/api/outbounds/import/preview", bytes.NewReader(previewBody)))
	var result struct {
		Nodes   []db.Outbound
		Skipped []struct{ Reason string }
	}
	if err := json.Unmarshal(preview.Body.Bytes(), &result); err != nil || preview.Code != http.StatusOK || len(result.Nodes) != 1 || len(result.Skipped) != 2 {
		t.Fatalf("unexpected mixed preview %d: %s (%v)", preview.Code, preview.Body.String(), err)
	}
	node := result.Nodes[0]
	settings := db.ParseOutboundSettings(node.SettingsJSON)
	if node.Remark != "node+one" || settings.Security != "tls" || settings.ServiceName != "service+name" {
		t.Fatalf("unexpected parsed settings: %+v, remark %q", settings, node.Remark)
	}
	if !strings.Contains(result.Skipped[0].Reason, "uuid") || !strings.Contains(result.Skipped[1].Reason, "network") {
		t.Fatalf("unexpected validation reasons: %+v", result.Skipped)
	}

	importBody, _ := json.Marshal(map[string][]string{"links": links})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/api/outbounds/import", bytes.NewReader(importBody)))
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), `"link_index":2`) {
		t.Fatalf("expected rejection of the second link, got %d: %s", response.Code, response.Body.String())
	}
	if outbounds := mustListOutbounds(t, store); len(outbounds) != 3 {
		t.Fatalf("expected only system outbounds after rejected import, got %d", len(outbounds))
	}
}

func TestOutboundLinkImportAPIStoresSettingsAndUniqueTag(t *testing.T) {
	store, err := db.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	router := web.NewRouter(web.WithAutoCoreApply(false), web.WithStore(store))
	link := "vless://11111111-1111-4111-8111-111111111111@example.com:443?security=reality&type=ws&host=cdn.example.com&path=%2Fws&pbk=PUB&sid=01#edge"
	for i := 0; i < 2; i++ {
		payload, err := json.Marshal(map[string]string{"link": link})
		if err != nil {
			t.Fatalf("encode import request: %v", err)
		}
		response := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/outbounds/import", bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(response, req)
		if response.Code != http.StatusCreated {
			t.Fatalf("expected imported outbound, got %d: %s", response.Code, response.Body.String())
		}
	}
	outbounds, err := store.ListOutbounds(context.Background())
	if err != nil {
		t.Fatalf("list imported outbounds: %v", err)
	}
	if len(outbounds) != 5 || outbounds[3].Tag != "edge" || outbounds[4].Tag != "edge-2" || !strings.Contains(outbounds[3].SettingsJSON, `"pbk":"PUB"`) {
		t.Fatalf("unexpected imported outbounds: %+v", outbounds)
	}
}

func TestOutboundLinkImportAPIBatchesLinksAtomically(t *testing.T) {
	store, err := db.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	router := web.NewRouter(web.WithAutoCoreApply(false), web.WithStore(store))
	links := []string{
		"vless://11111111-1111-4111-8111-111111111111@one.example:443?security=tls&sni=one.example#one",
		"trojan://secret@two.example:443?security=tls&sni=two.example#two",
	}
	payload, err := json.Marshal(map[string][]string{"links": links})
	if err != nil {
		t.Fatalf("encode batch import request: %v", err)
	}
	response := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/outbounds/import", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(response, req)
	if response.Code != http.StatusCreated || !strings.Contains(response.Body.String(), `"imported":2`) {
		t.Fatalf("unexpected batch import response %d: %s", response.Code, response.Body.String())
	}
	outbounds, err := store.ListOutbounds(context.Background())
	if err != nil {
		t.Fatalf("list batch imports: %v", err)
	}
	if len(outbounds) != 5 || outbounds[3].RawLink != links[0] || outbounds[4].RawLink != links[1] {
		t.Fatalf("batch imports did not preserve links: %+v", outbounds)
	}
}

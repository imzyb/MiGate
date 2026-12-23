package db_test

import (
	"context"
	"testing"

	"github.com/imzyb/MiGate/internal/db"
)

func TestOutboundCapabilitiesExposeAdvancedLinkSupport(t *testing.T) {
	vless, ok := db.GetOutboundCapability("vless")
	if !ok {
		t.Fatal("expected vless capability")
	}
	if len(vless.SupportedCores) != 2 || len(vless.Networks) != 3 || len(vless.Securities) != 3 {
		t.Fatalf("unexpected vless capability: %+v", vless)
	}
	if len(vless.ImportSchemes) != 1 || vless.ImportSchemes[0] != "vless" {
		t.Fatalf("expected vless import scheme, got %+v", vless.ImportSchemes)
	}

	ss, ok := db.GetOutboundCapability("shadowsocks")
	if !ok || len(ss.ImportSchemes) != 1 || ss.ImportSchemes[0] != "ss" {
		t.Fatalf("expected normalized shadowsocks capability, got %+v", ss)
	}
}

func TestOutboundCapabilitiesAreDeterministic(t *testing.T) {
	first := db.OutboundCapabilities()
	second := db.OutboundCapabilities()
	if len(first) != len(second) || len(first) == 0 {
		t.Fatalf("unexpected capability lengths: %d %d", len(first), len(second))
	}
	for i := range first {
		if first[i].Protocol != second[i].Protocol {
			t.Fatalf("capability order changed at %d: %q != %q", i, first[i].Protocol, second[i].Protocol)
		}
	}
}

func TestValidateOutboundWriteRejectsUnsupportedTransport(t *testing.T) {
	outbound := db.Outbound{
		Protocol:     "vless",
		Address:      "edge.example.com",
		Port:         443,
		Username:     "11111111-1111-4111-8111-111111111111",
		SettingsJSON: `{"network":"xhttp"}`,
	}
	if err := db.ValidateOutboundWrite(outbound); err == nil {
		t.Fatal("expected unsupported transport to fail validation")
	}
}

func TestCreateOutboundValidatesAdvancedSettings(t *testing.T) {
	store, err := db.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	_, err = store.CreateOutbound(context.Background(), db.CreateOutboundParams{
		Tag:          "invalid-transport",
		Protocol:     "vless",
		Address:      "edge.example.com",
		Port:         443,
		Username:     "11111111-1111-4111-8111-111111111111",
		SettingsJSON: `{"network":"xhttp"}`,
	})
	if err == nil {
		t.Fatal("expected single outbound create to reject unsupported transport")
	}
}

func TestUpdateOutboundValidatesAdvancedSettings(t *testing.T) {
	store, err := db.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	created, err := store.CreateOutbound(context.Background(), db.CreateOutboundParams{
		Tag:          "valid-transport",
		Protocol:     "vless",
		Address:      "edge.example.com",
		Port:         443,
		Username:     "11111111-1111-4111-8111-111111111111",
		SettingsJSON: `{"network":"tcp","security":"tls"}`,
	})
	if err != nil {
		t.Fatalf("create outbound: %v", err)
	}

	_, err = store.UpdateOutbound(context.Background(), created.ID, db.UpdateOutboundParams{
		Tag:          created.Tag,
		Remark:       created.Remark,
		Protocol:     created.Protocol,
		Address:      created.Address,
		Port:         created.Port,
		Username:     created.Username,
		Password:     created.Password,
		Enabled:      true,
		SettingsJSON: `{"network":"xhttp"}`,
	})
	if err == nil {
		t.Fatal("expected outbound update to reject unsupported transport")
	}
}

func TestCreateOutboundsIsAtomicAndPreservesManualSourceLinks(t *testing.T) {
	store, err := db.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	_, err = store.CreateOutbounds(context.Background(), []db.CreateOutboundParams{
		{Tag: "first", Protocol: "trojan", Address: "one.example", Port: 443, Password: "secret", RawLink: "trojan://secret@one.example:443#one"},
		{Tag: "invalid", Protocol: "vless", Address: "two.example", Port: 443, Username: "not-a-uuid", RawLink: "vless://invalid@two.example:443"},
	})
	if err == nil {
		t.Fatal("expected invalid member to abort the batch")
	}
	items, err := store.ListOutbounds(context.Background())
	if err != nil {
		t.Fatalf("list outbounds after aborted batch: %v", err)
	}
	if len(items) != 3 {
		t.Fatalf("failed batch persisted a partial outbound: %+v", items)
	}

	created, err := store.CreateOutbounds(context.Background(), []db.CreateOutboundParams{
		{Tag: "one", Protocol: "trojan", Address: "one.example", Port: 443, Password: "secret", RawLink: "trojan://secret@one.example:443#one"},
		{Tag: "two", Protocol: "trojan", Address: "two.example", Port: 443, Password: "secret2", RawLink: "trojan://secret2@two.example:443#two"},
	})
	if err != nil {
		t.Fatalf("create outbound batch: %v", err)
	}
	if len(created) != 2 || created[0].RawLink == "" || created[1].RawLink == "" {
		t.Fatalf("batch response lost raw links: %+v", created)
	}
}

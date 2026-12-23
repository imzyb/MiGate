package db

// OutboundCapability describes the fields MiGate can persist and compile for
// one shared outbound protocol. The Web UI consumes this model instead of
// maintaining a second protocol matrix.
type OutboundCapability struct {
	Protocol           string   `json:"protocol"`
	SupportedCores     []string `json:"supported_cores"`
	SupportLevel       string   `json:"support_level"`
	CredentialFields   []string `json:"credential_fields"`
	Networks           []string `json:"networks,omitempty"`
	Securities         []string `json:"securities,omitempty"`
	AdvancedFields     []string `json:"advanced_fields,omitempty"`
	ImportSchemes      []string `json:"import_schemes,omitempty"`
	UnsupportedReasons []string `json:"unsupported_reasons,omitempty"`
}

var outboundCapabilityOrder = []string{
	"socks", "http", "https", "vless", "trojan", "shadowsocks", "hysteria2", "tuic", "shadowtls",
	"freedom", "blackhole", "dns",
}

// GetOutboundCapability returns the backend-owned capability for a protocol.
func GetOutboundCapability(protocol string) (OutboundCapability, bool) {
	protocol = NormalizeOutboundProtocol(protocol)
	cores := OutboundProtocolSupportedCores(protocol)
	if len(cores) == 0 {
		return OutboundCapability{}, false
	}
	capability := OutboundCapability{
		Protocol:         protocol,
		SupportedCores:   cores,
		SupportLevel:     OutboundProtocolSupportLevel(protocol),
		CredentialFields: outboundCredentialFields(protocol),
	}
	switch protocol {
	case "vless":
		capability.Networks = []string{"tcp", "ws", "grpc"}
		capability.Securities = []string{"none", "tls", "reality"}
		capability.AdvancedFields = []string{"network", "security", "sni", "host", "path", "service_name", "flow", "fingerprint", "public_key", "short_id", "alpn", "allow_insecure"}
		capability.ImportSchemes = []string{"vless"}
	case "trojan":
		capability.Networks = []string{"tcp", "ws", "grpc"}
		capability.Securities = []string{"none", "tls", "reality"}
		capability.AdvancedFields = []string{"network", "security", "sni", "host", "path", "service_name", "fingerprint", "public_key", "short_id", "alpn", "allow_insecure"}
		capability.ImportSchemes = []string{"trojan"}
	case "shadowsocks":
		capability.ImportSchemes = []string{"ss"}
	case "hysteria2", "tuic", "shadowtls":
		capability.UnsupportedReasons = []string{"outbound advanced fields are not modeled yet"}
	}
	return capability, true
}

// OutboundCapabilities returns a deterministic list for the API and tests.
func OutboundCapabilities() []OutboundCapability {
	capabilities := make([]OutboundCapability, 0, len(outboundCapabilityOrder))
	for _, protocol := range outboundCapabilityOrder {
		if capability, ok := GetOutboundCapability(protocol); ok {
			capabilities = append(capabilities, capability)
		}
	}
	return capabilities
}

func outboundCredentialFields(protocol string) []string {
	switch NormalizeOutboundProtocol(protocol) {
	case "vless", "tuic":
		return []string{"username"}
	case "trojan", "hysteria2", "shadowtls":
		return []string{"password"}
	case "socks", "http", "https":
		return []string{"username", "password"}
	case "shadowsocks":
		return []string{"method", "password"}
	default:
		return []string{}
	}
}

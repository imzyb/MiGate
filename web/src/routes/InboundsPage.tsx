import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ChevronDown, ChevronUp, Columns2, Copy, Edit2, ListCollapse, ListTree, MoreHorizontal, Plus, Power, QrCode, RectangleHorizontal, RotateCcw, Trash2 } from 'lucide-react';
import { lazy, Suspense, useEffect, useMemo, useRef, useState } from 'react';
import { getAPIErrorMessage } from '../api/client';
import { api } from '../api/endpoints';
import type { CertStatus, Client, Inbound, InboundCapability as ApiInboundCapability, TrafficV2Client, TrafficV2Inbound, TrafficV2Metric, TrafficV2Realtime, TrafficV2Snapshot } from '../api/types';
import { EmptyState, LoadingBlock, Modal, SpinnerButton, StatusBadge, toggleButtonClass, useConfirm, useToast } from '../components/ui';
import { copyToClipboard } from '../lib/clipboard';
import { inboundCore } from '../lib/cores';
import { formatBytes, randomUUID } from '../lib/format';
import { useI18n } from '../lib/i18n';
import { showCoreApplyWarning } from '../lib/coreApply';
import { refreshTopologyDependencies } from '../lib/queryInvalidation';
import { usePageVisible } from '../lib/visibility';
import { PageTitle, trafficHint, useTrafficStream } from './OverviewPage';
import type { ClientValues, InboundValues } from './InboundsPageForms';
import QRCode from 'qrcode';

const InboundModal = lazy(() => import('./InboundsPageForms').then((module) => ({ default: module.InboundModal })));
const ClientModal = lazy(() => import('./InboundsPageForms').then((module) => ({ default: module.ClientModal })));

export const advancedFields = [
  'ws_path',
  'ws_host',
  'grpc_service_name',
  'reality_dest',
  'reality_server_names',
  'reality_short_id',
  'reality_private_key',
  'reality_public_key',
  'ss_method',
  'tls_cert_file',
  'tls_key_file',
  'tls_sni',
  'tls_fingerprint',
  'tls_alpn',
  'xhttp_path',
  'xhttp_mode',
  'hy2_up_mbps',
  'hy2_down_mbps',
  'hy2_obfs',
  'hy2_obfs_password',
  'hy2_mport',
  'tuic_congestion_control',
  'tuic_zero_rtt',
  'shadowtls_version',
  'shadowtls_password',
] as const;

export type InboundAdvancedField = (typeof advancedFields)[number];

export const numericAdvancedFields = new Set<(typeof advancedFields)[number]>([
  'hy2_up_mbps',
  'hy2_down_mbps',
  'shadowtls_version',
]);

export const inboundProtocols = ['vless', 'vmess', 'trojan', 'shadowsocks', 'socks', 'http', 'hysteria2', 'tuic', 'shadowtls'] as const;
export const inboundSecurities = ['none', 'tls', 'reality'] as const;

type InboundProtocol = (typeof inboundProtocols)[number];
type InboundSecurity = (typeof inboundSecurities)[number];
type InboundNetwork = string;

type InboundCapability = {
  core: 'xray' | 'sing-box';
  templateId: InboundTemplateId;
  templateLabel: string;
  templateSummary: string;
  networks: InboundNetwork[];
  defaultNetwork: InboundNetwork;
  defaultSecurity: InboundSecurity;
  securityByNetwork: Partial<Record<InboundNetwork, InboundSecurity[]>> & { default: InboundSecurity[] };
  visibleFields: string[];
  autoGenerateFields: string[];
  expertFields: string[];
  protocolAdvancedFields: InboundAdvancedField[];
  securityAdvancedFields: Partial<Record<InboundSecurity, InboundAdvancedField[]>>;
  credentialType: 'none' | 'uuid' | 'password' | 'credential_id_password' | 'username_password';
  subscription: 'none' | 'full';
  shareLink: boolean;
  localProxyInbound?: boolean;
};

export type InboundTemplateId =
  | 'recommended'
  | 'compatible'
  | 'password'
  | 'light'
  | 'local-socks'
  | 'local-http'
  | 'udp-fast'
  | 'low-latency'
  | 'handshake-mask';

const xrayNetworks = ['tcp', 'ws', 'grpc', 'h2', 'xhttp'];
const realityFields: InboundAdvancedField[] = ['reality_dest', 'reality_server_names', 'reality_short_id', 'reality_private_key', 'reality_public_key', 'tls_fingerprint'];
const xrayTlsFields: InboundAdvancedField[] = ['tls_cert_file', 'tls_key_file', 'tls_sni', 'tls_fingerprint', 'tls_alpn'];
const singboxTlsFields: InboundAdvancedField[] = ['tls_cert_file', 'tls_key_file', 'tls_sni'];
const inboundTemplateIds: InboundTemplateId[] = ['recommended', 'compatible', 'password', 'light', 'local-socks', 'local-http', 'udp-fast', 'low-latency', 'handshake-mask'];

export const inboundCapabilities: Record<InboundProtocol, InboundCapability> = {
  vless: {
    core: 'xray',
    templateId: 'recommended',
    templateLabel: '推荐节点',
    templateSummary: 'VLESS + TCP + REALITY',
    networks: xrayNetworks,
    defaultNetwork: 'tcp',
    defaultSecurity: 'reality',
    securityByNetwork: {
      default: ['none', 'tls'],
      tcp: ['none', 'tls', 'reality'],
      grpc: ['none', 'tls', 'reality'],
      xhttp: ['none', 'tls', 'reality'],
    },
    protocolAdvancedFields: [],
    securityAdvancedFields: { tls: xrayTlsFields, reality: realityFields },
    visibleFields: ['remark', 'port', 'public_host', 'reality_dest', 'reality_server_names', 'tls_certificate'],
    autoGenerateFields: ['uuid', 'client_uuid', 'reality_private_key', 'reality_public_key', 'reality_short_id'],
    expertFields: ['uuid', 'ws_path', 'ws_host', 'grpc_service_name', 'reality_short_id', 'reality_private_key', 'reality_public_key', 'tls_fingerprint', 'tls_alpn', 'xhttp_path', 'xhttp_mode'],
    credentialType: 'uuid',
    subscription: 'full',
    shareLink: true,
  },
  vmess: {
    core: 'xray',
    templateId: 'compatible',
    templateLabel: '兼容节点',
    templateSummary: 'VMess + WS + TLS',
    networks: xrayNetworks,
    defaultNetwork: 'ws',
    defaultSecurity: 'tls',
    securityByNetwork: { default: ['none', 'tls'] },
    protocolAdvancedFields: [],
    securityAdvancedFields: { tls: xrayTlsFields },
    visibleFields: ['remark', 'port', 'public_host', 'tls_sni', 'tls_certificate'],
    autoGenerateFields: ['uuid', 'client_uuid'],
    expertFields: ['uuid', 'ws_path', 'ws_host', 'grpc_service_name', 'tls_fingerprint', 'tls_alpn', 'xhttp_path', 'xhttp_mode'],
    credentialType: 'uuid',
    subscription: 'full',
    shareLink: true,
  },
  trojan: {
    core: 'xray',
    templateId: 'password',
    templateLabel: '密码节点',
    templateSummary: 'Trojan + TLS',
    networks: xrayNetworks,
    defaultNetwork: 'tcp',
    defaultSecurity: 'tls',
    securityByNetwork: {
      default: ['none', 'tls'],
      tcp: ['none', 'tls', 'reality'],
      grpc: ['none', 'tls', 'reality'],
      xhttp: ['none', 'tls', 'reality'],
    },
    protocolAdvancedFields: [],
    securityAdvancedFields: { tls: xrayTlsFields, reality: realityFields },
    visibleFields: ['remark', 'port', 'public_host', 'tls_sni', 'tls_certificate'],
    autoGenerateFields: ['uuid', 'client_password', 'reality_private_key', 'reality_public_key', 'reality_short_id'],
    expertFields: ['uuid', 'ws_path', 'ws_host', 'grpc_service_name', 'reality_dest', 'reality_server_names', 'reality_short_id', 'reality_private_key', 'reality_public_key', 'tls_fingerprint', 'tls_alpn', 'xhttp_path', 'xhttp_mode'],
    credentialType: 'password',
    subscription: 'full',
    shareLink: true,
  },
  shadowsocks: {
    core: 'xray',
    templateId: 'light',
    templateLabel: '轻量节点',
    templateSummary: 'Shadowsocks 2022',
    networks: ['tcp'],
    defaultNetwork: 'tcp',
    defaultSecurity: 'none',
    securityByNetwork: { default: ['none'] },
    protocolAdvancedFields: ['ss_method'],
    securityAdvancedFields: {},
    visibleFields: ['remark', 'port', 'public_host'],
    autoGenerateFields: ['uuid', 'shadowsocks_password'],
    expertFields: ['uuid', 'ss_method'],
    credentialType: 'none',
    subscription: 'full',
    shareLink: true,
  },
  socks: {
    core: 'xray',
    templateId: 'local-socks',
    templateLabel: '本地代理',
    templateSummary: 'SOCKS',
    networks: ['tcp'],
    defaultNetwork: 'tcp',
    defaultSecurity: 'none',
    securityByNetwork: { default: ['none'] },
    protocolAdvancedFields: [],
    securityAdvancedFields: {},
    visibleFields: ['remark', 'port'],
    autoGenerateFields: ['uuid', 'username', 'password'],
    expertFields: ['uuid'],
    credentialType: 'username_password',
    subscription: 'full',
    shareLink: true,
    localProxyInbound: true,
  },
  http: {
    core: 'xray',
    templateId: 'local-http',
    templateLabel: '本地代理',
    templateSummary: 'HTTP',
    networks: ['tcp'],
    defaultNetwork: 'tcp',
    defaultSecurity: 'none',
    securityByNetwork: { default: ['none'] },
    protocolAdvancedFields: [],
    securityAdvancedFields: {},
    visibleFields: ['remark', 'port'],
    autoGenerateFields: ['uuid', 'username', 'password'],
    expertFields: ['uuid'],
    credentialType: 'username_password',
    subscription: 'full',
    shareLink: true,
    localProxyInbound: true,
  },
  hysteria2: {
    core: 'sing-box',
    templateId: 'udp-fast',
    templateLabel: '高速 UDP',
    templateSummary: 'Hysteria2',
    networks: ['udp'],
    defaultNetwork: 'udp',
    defaultSecurity: 'tls',
    securityByNetwork: { default: ['tls'] },
    protocolAdvancedFields: ['hy2_up_mbps', 'hy2_down_mbps', 'hy2_obfs', 'hy2_obfs_password'],
    securityAdvancedFields: { tls: singboxTlsFields },
    visibleFields: ['remark', 'port', 'public_host', 'tls_sni', 'tls_certificate'],
    autoGenerateFields: ['uuid', 'client_password', 'hy2_obfs_password'],
    expertFields: ['uuid', 'hy2_up_mbps', 'hy2_down_mbps', 'hy2_obfs', 'hy2_obfs_password'],
    credentialType: 'password',
    subscription: 'full',
    shareLink: true,
  },
  tuic: {
    core: 'sing-box',
    templateId: 'low-latency',
    templateLabel: '高速低延迟',
    templateSummary: 'TUIC',
    networks: ['udp'],
    defaultNetwork: 'udp',
    defaultSecurity: 'tls',
    securityByNetwork: { default: ['tls'] },
    protocolAdvancedFields: ['tuic_congestion_control', 'tuic_zero_rtt'],
    securityAdvancedFields: { tls: singboxTlsFields },
    visibleFields: ['remark', 'port', 'public_host', 'tls_sni', 'tls_certificate'],
    autoGenerateFields: ['uuid', 'tuic_uuid', 'tuic_password'],
    expertFields: ['uuid', 'tuic_congestion_control', 'tuic_zero_rtt'],
    credentialType: 'credential_id_password',
    subscription: 'full',
    shareLink: true,
  },
  shadowtls: {
    core: 'sing-box',
    templateId: 'handshake-mask',
    templateLabel: '伪装握手',
    templateSummary: 'ShadowTLS',
    networks: ['tcp'],
    defaultNetwork: 'tcp',
    defaultSecurity: 'none',
    securityByNetwork: { default: ['none'] },
    protocolAdvancedFields: ['shadowtls_version', 'tls_sni'],
    securityAdvancedFields: {},
    visibleFields: ['remark', 'port', 'tls_sni'],
    autoGenerateFields: ['uuid', 'client_password'],
    expertFields: ['uuid', 'shadowtls_version'],
    credentialType: 'password',
    subscription: 'none',
    shareLink: false,
  },
};

let activeInboundCapabilities: Record<InboundProtocol, InboundCapability> = inboundCapabilities;
let activeInboundProtocols: InboundProtocol[] = [...inboundProtocols];

export function applyInboundCapabilitiesFromAPI(capabilities: ApiInboundCapability[] | undefined | null) {
  const next: Partial<Record<InboundProtocol, InboundCapability>> = {};
  const nextProtocols: InboundProtocol[] = [];
  for (const item of capabilities || []) {
    const protocol = String(item?.protocol || '').trim().toLowerCase() as InboundProtocol;
    if (!inboundProtocols.includes(protocol)) continue;
    nextProtocols.push(protocol);
    next[protocol] = normalizeCapabilityFromAPI(item, inboundCapabilities[protocol]);
  }
  activeInboundCapabilities = nextProtocols.length > 0 ? { ...inboundCapabilities, ...next } : inboundCapabilities;
  activeInboundProtocols = nextProtocols.length > 0 ? nextProtocols : [...inboundProtocols];
}

export function resetInboundCapabilitiesForTest() {
  activeInboundCapabilities = inboundCapabilities;
  activeInboundProtocols = [...inboundProtocols];
}

function normalizeCapabilityFromAPI(item: ApiInboundCapability, fallback: InboundCapability): InboundCapability {
  const rawSecurityByNetwork = item.security_by_network && typeof item.security_by_network === 'object' ? item.security_by_network : {};
  const rawDefaultSecurities = Array.isArray(rawSecurityByNetwork.default) ? rawSecurityByNetwork.default : fallback.securityByNetwork.default;
  const securityByNetwork: InboundCapability['securityByNetwork'] = { ...fallback.securityByNetwork, default: normalizeSecurities(rawDefaultSecurities) };
  for (const [network, securities] of Object.entries(rawSecurityByNetwork)) {
    if (!Array.isArray(securities)) continue;
    securityByNetwork[network] = normalizeSecurities(securities);
  }
  const rawAdvancedFields = Array.isArray(item.advanced_fields) ? item.advanced_fields : [];
  const advanced = new Set(rawAdvancedFields.filter(isInboundAdvancedField));
  const securityAdvancedFields: InboundCapability['securityAdvancedFields'] = {};
  if (advanced.has('tls_cert_file')) {
    securityAdvancedFields.tls = ['tls_cert_file', 'tls_key_file', 'tls_sni', 'tls_fingerprint', 'tls_alpn'].filter((field): field is InboundAdvancedField => advanced.has(field as InboundAdvancedField));
  }
  if (advanced.has('reality_dest')) {
    securityAdvancedFields.reality = ['reality_dest', 'reality_server_names', 'reality_short_id', 'reality_private_key', 'reality_public_key', 'tls_fingerprint'].filter((field): field is InboundAdvancedField => advanced.has(field as InboundAdvancedField));
  }
  const securityFields = new Set(Object.values(fallback.securityAdvancedFields).flat());
  const protocolAdvancedFields = Array.from(advanced).filter((field) => fallback.protocolAdvancedFields.includes(field) || !securityFields.has(field));
  return {
    core: item.core === 'sing-box' ? 'sing-box' : 'xray',
    templateId: normalizeTemplateId(item.template_id, fallback.templateId),
    templateLabel: item.template_label || fallback.templateLabel,
    templateSummary: item.template_summary || fallback.templateSummary,
    networks: Array.isArray(item.networks) && item.networks.length ? item.networks : fallback.networks,
    defaultNetwork: item.default_network || fallback.defaultNetwork,
    defaultSecurity: normalizeSecurity(item.default_security, fallback.defaultSecurity),
    securityByNetwork,
    visibleFields: normalizeStringList(item.visible_fields, fallback.visibleFields),
    autoGenerateFields: normalizeStringList(item.auto_generate_fields, fallback.autoGenerateFields),
    expertFields: normalizeStringList(item.expert_fields, fallback.expertFields),
    protocolAdvancedFields,
    securityAdvancedFields,
    credentialType: normalizeCredentialType(item.credential_type, fallback.credentialType),
    subscription: item.subscription === 'none' ? 'none' : 'full',
    shareLink: typeof item.share_link === 'boolean' ? item.share_link : fallback.shareLink,
    localProxyInbound: item.local_proxy_inbound,
  };
}

function normalizeStringList(value: unknown, fallback: string[]): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : fallback;
}

function normalizeTemplateId(value: unknown, fallback: InboundTemplateId): InboundTemplateId {
  return inboundTemplateIds.includes(value as InboundTemplateId) ? value as InboundTemplateId : fallback;
}

function normalizeSecurities(values: string[]): InboundSecurity[] {
  const securities = values.map((value) => normalizeSecurity(value, 'none'));
  return securities.length ? securities : ['none'];
}

function normalizeSecurity(value: string, fallback: InboundSecurity): InboundSecurity {
  return inboundSecurities.includes(value as InboundSecurity) ? value as InboundSecurity : fallback;
}

function normalizeCredentialType(value: string, fallback: InboundCapability['credentialType']): InboundCapability['credentialType'] {
  return ['none', 'uuid', 'password', 'credential_id_password', 'username_password'].includes(value) ? value as InboundCapability['credentialType'] : fallback;
}

function isInboundAdvancedField(value: string): value is InboundAdvancedField {
  return advancedFields.includes(value as InboundAdvancedField);
}

type SortKey = 'id' | 'port' | 'protocol' | 'clients';
type InboundListColumns = 1 | 2;
type StatusFilter = 'all' | 'enabled' | 'disabled' | 'attention';
type ClientExpansionMode = 'single' | 'bulk';

export default function InboundsPage() {
  const queryClient = useQueryClient();
  const confirm = useConfirm();
  const { showToast } = useToast();
  const { text } = useI18n();
  const visible = usePageVisible();
  const trafficStreamConnected = useTrafficStream(visible);
  const [editingInbound, setEditingInbound] = useState<Inbound | null>(null);
  const [clientInbound, setClientInbound] = useState<Inbound | null>(null);
  const [editingClient, setEditingClient] = useState<{ inbound: Inbound; client: Client } | null>(null);
  const [qrLink, setQRLink] = useState<{ title: string; value: string; dataURL: string } | null>(null);
  const [search, setSearch] = useState('');
  const [protocolFilter, setProtocolFilter] = useState('all');
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all');
  const [inboundColumns, setInboundColumns] = useState<InboundListColumns>(2);
  const [sort, setSort] = useState<SortKey>('id');
  const [expandedClients, setExpandedClients] = useState<Set<number>>(() => new Set());
  const [clientExpansionMode, setClientExpansionMode] = useState<ClientExpansionMode>('single');
  const expandedCardRef = useRef<HTMLDivElement | null>(null);
  const [, setCapabilityVersion] = useState(0);
  const capabilities = useQuery({ queryKey: ['inbound-capabilities'], queryFn: api.inboundCapabilities, staleTime: 300_000, retry: false });
  const inbounds = useQuery({ queryKey: ['inbounds'], queryFn: api.inbounds, staleTime: 30_000 });
  const trafficSnapshot = useQuery({
    queryKey: ['traffic-v2-snapshot'],
    queryFn: api.trafficV2Snapshot,
    enabled: visible && Boolean(inbounds.data),
    refetchInterval: visible && !trafficStreamConnected ? 10_000 : false,
    staleTime: 5_000,
  });
  const trafficIndex = useMemo(() => trafficV2Index(trafficSnapshot.data), [trafficSnapshot.data]);
  useEffect(() => {
    if (capabilities.data) {
      applyInboundCapabilitiesFromAPI(capabilities.data);
      setCapabilityVersion((version) => version + 1);
    } else if (capabilities.isError) {
      resetInboundCapabilitiesForTest();
      setCapabilityVersion((version) => version + 1);
    }
  }, [capabilities.data, capabilities.isError]);
  const refresh = () => refreshTopologyDependencies(queryClient);
  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = (inbounds.data || []).filter((item) => {
      if (protocolFilter !== 'all' && item.protocol !== protocolFilter) return false;
      if (statusFilter === 'enabled' && !item.enabled) return false;
      if (statusFilter === 'disabled' && item.enabled) return false;
      if (statusFilter === 'attention' && !inboundNeedsAttention(item, trafficIndex.inbounds.get(item.id))) return false;
      if (!q) return true;
      return inboundMatchesQuery(item, q);
    });
    return [...list].sort((a, b) => {
      if (sort === 'port') return a.port - b.port;
      if (sort === 'protocol') return a.protocol.localeCompare(b.protocol);
      if (sort === 'clients') return (b.clients || []).length - (a.clients || []).length;
      return a.id - b.id;
    });
  }, [inbounds.data, protocolFilter, search, sort, statusFilter, trafficIndex]);
  const visibleProtocols = useMemo(() => Array.from(new Set((inbounds.data || []).map((item) => item.protocol).filter(Boolean))).sort(), [inbounds.data]);
  const searchClientMatches = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return new Set<number>();
    return new Set((inbounds.data || []).filter((item) => inboundClientMatchesQuery(item, q)).map((item) => item.id));
  }, [inbounds.data, search]);
  const displayedExpandedClients = useMemo(() => new Set([...expandedClients, ...searchClientMatches]), [expandedClients, searchClientMatches]);
  const allFilteredExpanded = filtered.length > 0 && filtered.every((item) => displayedExpandedClients.has(item.id));
  const hasVisibleSearchClientMatch = filtered.some((item) => searchClientMatches.has(item.id));
  const clientBulkToggleDisabled = allFilteredExpanded && hasVisibleSearchClientMatch;

  useEffect(() => {
    const handleDocumentClick = (event: MouseEvent) => {
      const target = event.target as HTMLElement | null;
      if (closeOpenMoreActions(target)) return;
      if (clientExpansionMode !== 'single' || expandedClients.size !== 1) return;
      if (target?.closest('[data-client-expansion-control]')) return;
      if (expandedCardRef.current?.contains(target)) return;
      setExpandedClients(new Set());
    };
    const handleDocumentKeyDown = (event: KeyboardEvent) => {
      if (event.key !== 'Escape') return;
      if (closeOpenMoreActions(null, { force: true })) return;
      if (clientExpansionMode !== 'single' || expandedClients.size !== 1) return;
      setExpandedClients(new Set());
    };
    document.addEventListener('click', handleDocumentClick);
    document.addEventListener('keydown', handleDocumentKeyDown);
    return () => {
      document.removeEventListener('click', handleDocumentClick);
      document.removeEventListener('keydown', handleDocumentKeyDown);
    };
  }, [clientExpansionMode, expandedClients]);

  const toggleClientPanel = (inboundId: number) => {
    setExpandedClients((current) => {
      const next = new Set<number>();
      if (!current.has(inboundId)) next.add(inboundId);
      return next;
    });
    setClientExpansionMode('single');
  };
  const setAllClientPanels = (expanded: boolean) => {
    setExpandedClients((current) => {
      const next = new Set(current);
      for (const inbound of filtered) {
        if (expanded) next.add(inbound.id);
        else next.delete(inbound.id);
      }
      return next;
    });
    setClientExpansionMode('bulk');
  };
  const openNewClientModal = (inbound: Inbound) => {
    setExpandedClients((current) => new Set(current).add(inbound.id));
    setClientExpansionMode('bulk');
    setClientInbound(inbound);
  };

  const toggleInbound = useMutation({
    mutationFn: (item: Inbound) => api.toggleInbound(item.id, !item.enabled),
    onSuccess: (response) => {
      if (!showCoreApplyWarning(response, '已保存，但核心配置未生效', showToast, text)) {
        showToast(text('节点状态已更新'), 'success');
      }
      refresh();
    },
    onError: (error) => showToast(errorMessage(error, text('节点状态更新失败')), 'error'),
  });
  const deleteInbound = useMutation({
    mutationFn: api.deleteInbound,
    onSuccess: (response) => {
      if (!showCoreApplyWarning(response, '已删除，但核心配置未生效', showToast, text)) {
        showToast(text('节点已删除'), 'success');
      }
      refresh();
    },
    onError: (error) => showToast(errorMessage(error, text('删除节点失败')), 'error'),
  });
  const deleteClient = useMutation({
    mutationFn: ({ inboundId, id }: { inboundId: number; id: number }) => api.deleteClient(inboundId, id),
    onSuccess: (response) => {
      if (!showCoreApplyWarning(response, '已删除，但核心配置未生效', showToast, text)) {
        showToast(text('客户端已删除'), 'success');
      }
      refresh();
    },
    onError: (error) => showToast(errorMessage(error, text('删除客户端失败')), 'error'),
  });
  const toggleClient = useMutation({
    mutationFn: ({ inboundId, client }: { inboundId: number; client: Client }) => api.toggleClient(inboundId, client.id, !client.enabled),
    onSuccess: (response) => {
      if (!showCoreApplyWarning(response, '已保存，但核心配置未生效', showToast, text)) {
        showToast(text('客户端状态已更新'), 'success');
      }
      refresh();
    },
    onError: (error) => showToast(errorMessage(error, text('客户端状态更新失败')), 'error'),
  });
  const resetTraffic = useMutation({
    mutationFn: ({ inboundId, id }: { inboundId: number; id: number }) => api.resetClientTraffic(inboundId, id),
    onSuccess: () => {
      showToast(text('累计用量已重置'), 'success');
      refresh();
    },
    onError: (error) => showToast(errorMessage(error, text('重置累计用量失败')), 'error'),
  });

  if (inbounds.isLoading) return <LoadingBlock />;

  return (
    <div className="page-stack">
      <PageTitle
        title={text('节点与客户端')}
        description={text('创建节点、管理客户端凭据、复制节点链接和查看流量状态。')}
        action={
          <button className="btn primary" onClick={() => setEditingInbound(createDefaultInbound())}>
            <Plus className="h-4 w-4" /> {text('新增节点')}
          </button>
        }
      />
      <div className="toolbar">
        <input className="inbound-search-input" placeholder={text('搜索节点、客户端、协议、端口...')} value={search} onChange={(e) => setSearch(e.target.value)} />
        <select className="toolbar-select" value={protocolFilter} onChange={(e) => setProtocolFilter(e.target.value)}>
          <option value="all">{text('全部协议')}</option>
          {visibleProtocols.map((protocol) => <option key={protocol} value={protocol}>{protocol}</option>)}
        </select>
        <select className="toolbar-select" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value as StatusFilter)}>
          <option value="all">{text('全部状态')}</option>
          <option value="enabled">{text('启用')}</option>
          <option value="disabled">{text('已停用')}</option>
          <option value="attention">{text('需关注')}</option>
        </select>
        <select className="toolbar-select" value={sort} onChange={(e) => setSort(e.target.value as SortKey)}>
          <option value="id">{text('按创建顺序')}</option>
          <option value="port">{text('按端口')}</option>
          <option value="protocol">{text('按协议')}</option>
          <option value="clients">{text('按客户端数')}</option>
        </select>
        <div className="toolbar-spacer" />
        <div className="segmented-control" aria-label={text('节点列表布局')}>
          <button type="button" className={inboundColumns === 1 ? 'active' : ''} onClick={() => setInboundColumns(1)} aria-pressed={inboundColumns === 1} title={text('一行一张')}>
            <RectangleHorizontal className="h-4 w-4" />
          </button>
          <button type="button" className={inboundColumns === 2 ? 'active' : ''} onClick={() => setInboundColumns(2)} aria-pressed={inboundColumns === 2} title={text('一行两张')}>
            <Columns2 className="h-4 w-4" />
          </button>
        </div>
        <button
          className="btn secondary toolbar-action"
          data-client-expansion-control
          disabled={clientBulkToggleDisabled}
          onClick={() => setAllClientPanels(!allFilteredExpanded)}
          title={clientBulkToggleDisabled ? text('搜索命中的客户端已自动展开') : undefined}
        >
          {allFilteredExpanded ? <ListCollapse className="h-4 w-4" /> : <ListTree className="h-4 w-4" />}
          {text(allFilteredExpanded ? '收起全部客户端' : '展开全部客户端')}
        </button>
      </div>
      {filtered.length === 0 ? (
        <EmptyState title={text('暂无节点')} description={text('创建第一个节点后，可继续为它添加客户端并复制节点链接。')} />
      ) : (
        <div className={`inbound-card-grid ${inboundColumns === 2 ? 'inbound-card-grid-2' : ''}`}>
          {filtered.map((inbound) => {
            const clients = inbound.clients || [];
            const clientsExpanded = displayedExpandedClients.has(inbound.id);
            const clientsAutoExpanded = searchClientMatches.has(inbound.id);
            const inboundTraffic = trafficIndex.inbounds.get(inbound.id);
            const notice = inboundAttentionNotice(inbound, inboundTraffic, text);
            return (
            <div
              key={inbound.id}
              className="resource-card inbound-card"
              ref={clientsExpanded && clientExpansionMode === 'single' && expandedClients.has(inbound.id) ? expandedCardRef : undefined}
            >
              <div className="resource-header">
                <div className="inbound-title-block">
                  <div className="inbound-title-row">
                    <h2 className="inbound-title">{inbound.remark || `${inbound.protocol}:${inbound.port}`}</h2>
                    <ProtocolBadge protocol={inbound.protocol} />
                    <InboundStatusBadge inbound={inbound} traffic={inboundTraffic} />
                  </div>
                  <InboundMeta inbound={inbound} />
                  {notice ? <div className="inbound-attention" title={notice}>{notice}</div> : null}
                </div>
                <div className="action-row">
                  <SpinnerButton className={toggleButtonClass(inbound.enabled)} loading={toggleInbound.isPending} onClick={() => toggleInbound.mutate(inbound)} title={text('启停')}>
                    <Power className="h-4 w-4" />
                  </SpinnerButton>
                  <button className="icon-button" onClick={() => setEditingInbound(inbound)} title={text('编辑')}>
                    <Edit2 className="h-4 w-4" />
                  </button>
                  <MoreActions
                    resetLabel={null}
                    onDelete={async () => (await confirm({ title: text('删除节点？'), description: text('该节点下的客户端也会被删除。'), tone: 'danger' })) && deleteInbound.mutate(inbound.id)}
                  />
                </div>
              </div>
              <InboundTrafficMetrics traffic={trafficIndex.inbounds.get(inbound.id)} />
              <div className="client-section">
                <div className="client-section-bar">
                  <div className="client-section-heading">
                    <span>{text('客户端')}</span>
                    <span className="client-count-badge" aria-label={`${clients.length} ${text('个客户端')}`}>{clients.length}</span>
                  </div>
                  <button className="btn secondary compact" data-client-expansion-control onClick={() => openNewClientModal(inbound)}>
                    <Plus className="h-4 w-4" /> {text('新增客户端')}
                  </button>
                  <button
                    className="btn secondary compact"
                    data-client-expansion-control
                    onClick={() => toggleClientPanel(inbound.id)}
                    disabled={clientsAutoExpanded}
                    title={clientsAutoExpanded ? text('搜索命中的客户端已自动展开') : undefined}
                  >
                    {clientsExpanded ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
                    {text(clientsAutoExpanded ? '搜索命中' : clientsExpanded ? '收起' : '展开')}
                  </button>
                </div>
                {clientsExpanded ? (
                <div className="client-list">
                  {clients.map((client) => (
                    <ClientRow
                      key={client.id}
                      client={client}
                      traffic={trafficIndex.clients.get(client.id)}
                      onCopyShare={() => copyNodeLink(client, showToast, text)}
                      onShowQR={() => showClientQRCode(client, showToast, setQRLink, text)}
                      shareSupported={supportsInboundShareLink(inbound.protocol)}
                      onToggle={() => toggleClient.mutate({ inboundId: inbound.id, client })}
                      onEdit={() => setEditingClient({ inbound, client })}
                      onReset={async () => (await confirm({ title: text('重置累计用量？'), description: text('会清零 MiGate 维护的业务累计用量，并以当前核心计数作为新的基线。') })) && resetTraffic.mutate({ inboundId: inbound.id, id: client.id })}
                      onDelete={async () => (await confirm({ title: text('删除客户端？'), tone: 'danger' })) && deleteClient.mutate({ inboundId: inbound.id, id: client.id })}
                    />
                  ))}
                  {clients.length === 0 ? <div className="client-empty-row">{text('暂无客户端')}</div> : null}
                </div>
                ) : null}
              </div>
            </div>
          );})}
        </div>
      )}
      <Suspense fallback={null}>
        {editingInbound ? <InboundModal inbound={editingInbound} onClose={() => setEditingInbound(null)} onSaved={refresh} /> : null}
        {clientInbound ? <ClientModal inbound={clientInbound} onClose={() => setClientInbound(null)} onSaved={() => {
          setExpandedClients((current) => new Set(current).add(clientInbound.id));
          setClientExpansionMode('bulk');
          refresh();
        }} /> : null}
        {editingClient ? <ClientModal inbound={editingClient.inbound} client={editingClient.client} onClose={() => setEditingClient(null)} onSaved={refresh} /> : null}
      </Suspense>
      {qrLink ? (
        <Modal
          open={!!qrLink}
          title={qrLink.title ? `${qrLink.title} ${text('节点二维码')}` : text('节点二维码')}
          onClose={() => setQRLink(null)}
          panelClassName="qr-modal-panel"
          footer={<button className="btn primary" onClick={() => setQRLink(null)}>{text('完成')}</button>}
        >
          <div className="qr-panel">
            <img src={qrLink.dataURL} alt={text('节点二维码')} />
            <div className="qr-link-text">{qrLink.value}</div>
            <button className="btn secondary" onClick={() => copyText(qrLink.value, text('节点链接已复制'), showToast, text)}>
              <Copy className="h-4 w-4" /> {text('复制节点链接')}
            </button>
          </div>
        </Modal>
      ) : null}
    </div>
  );
}

function ClientRow({
  client,
  traffic,
  onCopyShare,
  onShowQR,
  onToggle,
  onEdit,
  onReset,
  onDelete,
  shareSupported,
}: {
  client: Client;
  traffic?: TrafficV2Client;
  onCopyShare: () => void;
  onShowQR: () => void;
  onToggle: () => void;
  onEdit: () => void;
  onReset: () => void;
  onDelete: () => void;
  shareSupported: boolean;
}) {
  const { text } = useI18n();
  const cumulative = clientCumulative(traffic);
  const used = Number(cumulative.total || 0);
  const limit = Number(client.traffic_limit || 0);
  const usage = clientUsageSummary(client.traffic_limit, cumulative, text);
  const liveRealtime = clientRealtime(traffic);
  const realtimeLabel = rateLabel(liveRealtime.rate_up, liveRealtime.rate_down, text, liveRealtime.status);
  const realtimeHint = trafficHint(liveRealtime.observed_at, liveRealtime.window_seconds, liveRealtime.source, liveRealtime.status, liveRealtime.message, text);
  const usageTitle = realtimeHint ? `${text('客户端实时流量')}: ${realtimeLabel}\n${realtimeHint}` : `${text('客户端实时流量')}: ${realtimeLabel}`;
  return (
    <div className="client-row">
      <div className="client-identity">
        <div className="client-name-row">
          <span className="client-name" title={client.email}>{client.email}</span>
          <StatusBadge enabled={client.enabled} />
        </div>
      </div>
      <div className="client-usage">
        <div className="client-usage-text">
          <span>{usage.label}</span>
          {usage.percentLabel ? <span>{usage.percentLabel}</span> : null}
        </div>
        {limit > 0 ? <UsageBar percent={usage.percent} tone={usage.tone} title={usageTitle} /> : used > 0 ? <div className="usage-line" title={usageTitle} /> : null}
      </div>
      <div className="action-row client-actions">
        {shareSupported ? <button className="icon-button" onClick={onCopyShare} title={text('复制节点链接')}><Copy className="h-4 w-4" /></button> : null}
        {shareSupported ? <button className="icon-button" onClick={onShowQR} title={text('显示二维码')}><QrCode className="h-4 w-4" /></button> : null}
        <button className={toggleButtonClass(client.enabled)} onClick={onToggle} title={text('启停')}><Power className="h-4 w-4" /></button>
        <MoreActions resetLabel={text('重置累计用量')} onEdit={onEdit} onReset={onReset} onDelete={onDelete} />
      </div>
    </div>
  );
}

function InboundTrafficMetrics({ traffic }: { traffic?: TrafficV2Inbound }) {
  const { text } = useI18n();
  const cumulative = inboundCumulative(traffic);
  const realtime = inboundRealtime(traffic);
  return (
    <div className="inbound-metric-grid">
      <MetricTile
        label={text('入站累计流量')}
        value={formatBytes(cumulative.total)}
        sub={`${formatBytes(cumulative.up)} ↑ / ${formatBytes(cumulative.down)} ↓`}
        title={trafficHint(realtime.observed_at, realtime.window_seconds, cumulative.source, cumulative.status, cumulative.message, text)}
      />
      <MetricTile
        label={text('入站实时流量')}
        value={rateLabel(realtime.rate_up, realtime.rate_down, text, realtime.status)}
        sub={trafficStatusInline(realtime.status, text)}
        title={trafficHint(realtime.observed_at, realtime.window_seconds, realtime.source, realtime.status, realtime.message, text)}
      />
    </div>
  );
}

function MetricTile({ label, value, sub, title }: { label: string; value: string; sub?: string; title?: string }) {
  return (
    <div className="inbound-metric" title={title}>
      <span>{label}</span>
      <strong>{value}</strong>
      {sub ? <small>{sub}</small> : null}
    </div>
  );
}

function InboundMeta({ inbound }: { inbound: Inbound }) {
  const { text } = useI18n();
  const security = String(inbound.security || 'none');
  return (
    <div className="inbound-meta-line" aria-label={text('节点元信息')}>
      <span className="inbound-meta-chip">{text('端口')} {inbound.port}</span>
      <span className="inbound-meta-chip inbound-meta-transport">{inbound.network || 'tcp'}</span>
      <span className="inbound-meta-chip inbound-meta-security">{security === 'none' ? text('无安全层') : security}</span>
    </div>
  );
}

function UsageBar({ percent, tone, title }: { percent: number; tone: UsageTone; title?: string }) {
  return (
    <div className="usage-bar" data-tone={tone} title={title}>
      <span style={{ width: `${Math.min(100, Math.max(0, percent))}%` }} />
    </div>
  );
}

function MoreActions({ resetLabel, onEdit, onReset, onDelete }: { resetLabel: string | null; onEdit?: () => void; onReset?: () => void; onDelete: () => void }) {
  const { text } = useI18n();
  return (
    <details className="more-actions" data-more-actions>
      <summary className="icon-button" title={text('更多操作')} aria-label={text('更多操作')}>
        <MoreHorizontal className="h-4 w-4" />
      </summary>
      <div className="more-actions-menu">
        {onEdit ? <button type="button" onClick={onEdit}><Edit2 className="h-4 w-4" /> {text('编辑')}</button> : null}
        {onReset ? <button type="button" onClick={onReset}><RotateCcw className="h-4 w-4" /> {resetLabel}</button> : null}
        <button type="button" className="danger-text" onClick={onDelete}><Trash2 className="h-4 w-4" /> {text('删除')}</button>
      </div>
    </details>
  );
}

function InboundStatusBadge({ inbound, traffic }: { inbound: Inbound; traffic?: TrafficV2Inbound }) {
  const { text } = useI18n();
  const attention = inboundNeedsAttention(inbound, traffic);
  if (attention) return <span className="status-badge status-error">{text('异常')}</span>;
  return <StatusBadge enabled={inbound.enabled}>{text(inbound.enabled ? '运行中' : '已停用')}</StatusBadge>;
}

export const protocolBadgeClasses: Record<string, string> = {
  vless: 'protocol-vless',
  vmess: 'protocol-vmess',
  trojan: 'protocol-trojan',
  shadowsocks: 'protocol-shadowsocks',
  hysteria2: 'protocol-hysteria2',
  socks: 'protocol-socks',
  http: 'protocol-http',
  tuic: 'protocol-tuic',
  shadowtls: 'protocol-shadowtls',
};

function ProtocolBadge({ protocol }: { protocol: string }) {
  const key = String(protocol || '').toLowerCase();
  return <span className={`protocol-badge ${protocolBadgeClasses[key] || 'protocol-default'}`}>{protocol || 'unknown'}</span>;
}

type UsageTone = 'normal' | 'warning' | 'danger' | 'over';

export function inboundMatchesQuery(inbound: Inbound, query: string) {
  return [inbound.remark, inbound.protocol, inboundCore(inbound), String(inbound.port), inbound.network, inbound.security, ...(inbound.clients || []).map((client) => client.email)]
    .join(' ')
    .toLowerCase()
    .includes(query);
}

export function inboundClientMatchesQuery(inbound: Inbound, query: string) {
  return (inbound.clients || []).some((client) => String(client.email || '').toLowerCase().includes(query));
}

function inboundNeedsAttention(inbound: Inbound, traffic?: TrafficV2Inbound) {
  return Boolean(inbound.enabled && abnormalTrafficStatus(inboundTrafficStatus(traffic)));
}

function inboundAttentionNotice(inbound: Inbound, traffic: TrafficV2Inbound | undefined, text: (value: string) => string) {
  if (!inbound.enabled) return '';
  const status = inboundTrafficStatus(traffic);
  if (status === 'partial') return attentionTrafficStatusLabel(status, text);
  if (!inboundNeedsAttention(inbound, traffic)) return '';
  return attentionTrafficStatusLabel(status, text);
}

function abnormalTrafficStatus(status: string | undefined) {
  return ['stale', 'unavailable', 'unsupported', 'not_configured'].includes(String(status || ''));
}

function inboundTrafficStatus(traffic: TrafficV2Inbound | undefined) {
  return traffic?.realtime.status || traffic?.cumulative.status;
}

function attentionTrafficStatusLabel(status: string | undefined, text: (value: string) => string) {
  if (status === 'partial') return text('统计覆盖不完整');
  if (status === 'stale') return text('统计已过期');
  if (status === 'unavailable') return text('统计不可用');
  if (status === 'unsupported') return text('实时统计不可用');
  if (status === 'not_configured') return text('核心节点未配置');
  return '';
}

export function rateLabel(rateUp: unknown, rateDown: unknown, text: (value: string) => string, status?: string) {
  if (status && ['waiting', 'stale', 'unavailable', 'unsupported', 'not_configured', 'partial'].includes(status)) {
    if (status === 'waiting') return text('等待采样');
    if (status === 'stale') return text('统计已过期');
    if (status === 'unavailable') return text('统计不可用');
    if (status === 'unsupported') return text('实时统计不可用');
    if (status === 'not_configured') return text('核心节点未配置');
  }
  const up = Number(rateUp || 0);
  const down = Number(rateDown || 0);
  if (!up && !down) return text('0 B/s');
  return `${formatBytes(up)}/s ↑ / ${formatBytes(down)}/s ↓`;
}

function trafficStatusInline(status: string | undefined, text: (value: string) => string) {
  if (!status || status === 'ok') return text('统计正常');
  return attentionTrafficStatusLabel(status, text) || text('等待采样');
}

export function clientUsageSummary(limitValue: number | undefined, cumulative: TrafficV2Metric, text: (value: string) => string): { label: string; percent: number; percentLabel: string; tone: UsageTone } {
  const used = Number(cumulative.total || 0);
  const limit = Number(limitValue || 0);
  if (used <= 0) return { label: text('暂无流量'), percent: 0, percentLabel: '', tone: 'normal' };
  if (limit <= 0) return { label: `${text('已用')} ${formatBytes(used)}`, percent: 0, percentLabel: '', tone: 'normal' };
  const rawPercent = (used / limit) * 100;
  const rounded = Math.round(rawPercent);
  const over = rawPercent > 100;
  return {
    label: `${text('已用')} ${formatBytes(used)} / ${formatBytes(limit)}${over ? ` · ${text('已超额')}` : ''}`,
    percent: over ? 100 : rawPercent,
    percentLabel: over ? text('已超额') : `${rounded}%`,
    tone: over ? 'over' : rounded >= 90 ? 'danger' : rounded >= 70 ? 'warning' : 'normal',
  };
}

function closeOpenMoreActions(target: HTMLElement | null, options?: { force?: boolean }) {
  if (typeof document === 'undefined') return false;
  const openMenus = Array.from(document.querySelectorAll<HTMLDetailsElement>('details[data-more-actions][open]'));
  if (openMenus.length === 0) return false;
  const targetMenu = target?.closest('details[data-more-actions]');
  const menusToClose = options?.force ? openMenus : openMenus.filter((menu) => menu !== targetMenu);
  if (menusToClose.length === 0) return false;
  menusToClose.forEach((menu) => {
    menu.open = false;
  });
  return true;
}

export function createDefaultInbound(): Inbound {
  const seed: Inbound = {
    id: 0,
    remark: '',
    protocol: 'vless',
    port: 0,
    network: 'tcp',
    security: 'reality',
    enabled: true,
    uuid: generatedProtocolCredential('vless'),
    clients: [],
    reality_dest: 'www.cloudflare.com:443',
    reality_server_names: 'www.cloudflare.com',
    ss_method: '2022-blake3-aes-128-gcm',
    xhttp_mode: 'stream-one',
    hy2_up_mbps: 100,
    hy2_down_mbps: 100,
    tuic_congestion_control: 'bbr',
    shadowtls_version: 3,
  };
  return { ...seed, ...applyInboundTemplate(seed, 'recommended'), id: 0, clients: [] };
}

export function inboundFormValues(inbound: Inbound): InboundValues {
  const base = {
    remark: inbound.remark || '',
    protocol: inbound.protocol as InboundValues['protocol'],
    port: inbound.port || 0,
    network: inbound.network || 'tcp',
    security: inbound.security || 'none',
    uuid: String(inbound.uuid || ''),
    enabled: inbound.enabled ?? true,
  } as InboundValues;
  for (const key of advancedFields) {
    const value = inbound[key];
    (base as Record<string, unknown>)[key] = value ?? defaultAdvancedValue(key);
  }
  return normalizeInboundCombination(base);
}

export function buildFullInboundPayload(inbound: Inbound | null, values: InboundValues, initialClient?: ReturnType<typeof buildClientPayload> | null): Record<string, unknown> {
  const payload: Record<string, unknown> = inbound ? { ...inbound } : {};
  delete payload.id;
  delete payload.clients;
  const normalized = normalizeInboundCombination(values);
  Object.assign(payload, normalized);
  payload.port = Number(normalized.port || 0);
  for (const key of advancedFields) {
    payload[key] = isInboundAdvancedFieldEnabled(normalized, key) ? normalizeAdvancedValue(key, payload[key]) : defaultAdvancedValue(key);
  }
  if (!inbound?.id && initialClient) {
    payload.initial_client = initialClient;
  } else {
    delete payload.initial_client;
  }
  return payload;
}

const inboundTemplates: Array<{ id: InboundTemplateId; label: string; description: string; values: Partial<InboundValues> }> = [
  {
    id: 'recommended',
    label: '推荐节点：VLESS + TCP + REALITY',
    description: '默认推荐，自动生成 REALITY 密钥和 Short ID。',
    values: {
      protocol: 'vless',
      port: 0,
      network: 'tcp',
      security: 'reality',
      reality_dest: 'www.cloudflare.com:443',
      reality_server_names: 'www.cloudflare.com',
      tls_fingerprint: 'chrome',
    },
  },
  {
    id: 'compatible',
    label: '兼容节点：VMess + WS + TLS',
    description: '适合旧客户端或 WebSocket 中转场景。',
    values: {
      protocol: 'vmess',
      port: 0,
      network: 'ws',
      security: 'tls',
      ws_path: '/migate',
      ws_host: 'example.com',
      tls_sni: 'example.com',
      tls_alpn: 'http/1.1',
    },
  },
  {
    id: 'password',
    label: '密码节点：Trojan + TLS',
    description: '用密码连接，配置简单，依赖 TLS 证书。',
    values: {
      protocol: 'trojan',
      port: 0,
      network: 'tcp',
      security: 'tls',
      tls_sni: 'example.com',
      tls_alpn: 'http/1.1',
    },
  },
  {
    id: 'light',
    label: '轻量节点：Shadowsocks 2022',
    description: '轻量加密，使用节点级密钥。',
    values: {
      protocol: 'shadowsocks',
      port: 0,
      network: 'tcp',
      security: 'none',
      ss_method: '2022-blake3-aes-128-gcm',
    },
  },
  {
    id: 'local-socks',
    label: '本地代理：SOCKS',
    description: '本机或内网使用，不生成分享链接。',
    values: {
      protocol: 'socks',
      port: 0,
      network: 'tcp',
      security: 'none',
    },
  },
  {
    id: 'local-http',
    label: '本地代理：HTTP',
    description: '本机或内网使用，不生成分享链接。',
    values: {
      protocol: 'http',
      port: 0,
      network: 'tcp',
      security: 'none',
    },
  },
  {
    id: 'udp-fast',
    label: '高速 UDP：Hysteria2',
    description: '面向 UDP 和弱网吞吐，使用 sing-box。',
    values: {
      protocol: 'hysteria2',
      port: 0,
      network: 'udp',
      security: 'tls',
      tls_sni: 'example.com',
      hy2_up_mbps: 100,
      hy2_down_mbps: 100,
      hy2_obfs: 'salamander',
    },
  },
  {
    id: 'low-latency',
    label: '高速低延迟：TUIC',
    description: '低延迟 UDP 节点，自动生成 UUID 和密码。',
    values: {
      protocol: 'tuic',
      port: 0,
      network: 'udp',
      security: 'tls',
      tls_sni: 'example.com',
      tuic_congestion_control: 'bbr',
      tuic_zero_rtt: false,
    },
  },
  {
    id: 'handshake-mask',
    label: '伪装握手：ShadowTLS',
    description: '伪装握手协议，暂不显示分享链接。',
    values: {
      protocol: 'shadowtls',
      port: 0,
      network: 'tcp',
      security: 'none',
      tls_sni: 'www.cloudflare.com',
      shadowtls_version: 3,
    },
  },
];

export function inboundTemplateOptions() {
  return inboundTemplates.map(({ id, label, description }) => ({ id, label, description }));
}

export function applyInboundTemplate(current: InboundValues | Inbound, id: InboundTemplateId): InboundValues {
  const template = inboundTemplates.find((item) => item.id === id) || inboundTemplates[0];
  const nextProtocol = template.values.protocol || current.protocol || 'vless';
  const nextUUID = normalizedProtocolCredential(current.uuid, nextProtocol);
  const next = normalizeInboundCombination(inboundFormValues({ id: 'id' in current ? current.id : 0, ...clearTemplateAdvancedFields(current, id), ...template.values, uuid: nextUUID, enabled: current.enabled ?? true } as Inbound));
  if (template.id === 'recommended') next.reality_short_id = randomHex(4);
  if (template.id === 'udp-fast') {
    next.hy2_obfs_password = randomSecret(18);
  }
  return next;
}

function clearTemplateAdvancedFields(current: InboundValues | Inbound, id: InboundTemplateId): InboundValues {
  const next = inboundFormValues(current as Inbound);
  const keep = new Set<InboundAdvancedField>(templateAdvancedFields[id]);
  for (const key of advancedFields) {
    if (!keep.has(key)) {
      (next as Record<string, unknown>)[key] = defaultAdvancedValue(key);
    }
  }
  return next;
}

const templateAdvancedFields: Record<InboundTemplateId, InboundAdvancedField[]> = {
  recommended: ['reality_dest', 'reality_server_names', 'reality_short_id', 'reality_private_key', 'reality_public_key', 'tls_fingerprint'],
  compatible: ['ws_path', 'ws_host', 'tls_cert_file', 'tls_key_file', 'tls_sni', 'tls_fingerprint', 'tls_alpn'],
  password: ['tls_cert_file', 'tls_key_file', 'tls_sni', 'tls_fingerprint', 'tls_alpn'],
  light: ['ss_method'],
  'local-socks': [],
  'local-http': [],
  'udp-fast': ['tls_cert_file', 'tls_key_file', 'tls_sni', 'hy2_up_mbps', 'hy2_down_mbps', 'hy2_obfs', 'hy2_obfs_password'],
  'low-latency': ['tls_cert_file', 'tls_key_file', 'tls_sni', 'tuic_congestion_control', 'tuic_zero_rtt'],
  'handshake-mask': ['tls_sni', 'shadowtls_version'],
};

export function sanitizeInboundFormValues(values: InboundValues, changes: Partial<Pick<InboundValues, 'protocol' | 'network' | 'security'>> = {}): InboundValues {
  const changedProtocol = changes.protocol ? asInboundProtocol(changes.protocol) : undefined;
  const protocolDefaults = changedProtocol ? activeInboundCapabilities[changedProtocol] : undefined;
  const next = normalizeInboundCombination({
    ...values,
    ...changes,
    uuid: changedProtocol ? normalizedProtocolCredential(values.uuid, changedProtocol) : values.uuid,
    network: changes.network ?? protocolDefaults?.defaultNetwork ?? values.network,
    security: changes.security ?? protocolDefaults?.defaultSecurity ?? values.security,
  });
  const enabled = enabledInboundAdvancedFields(next);
  for (const key of advancedFields) {
    if (!enabled.has(key)) {
      (next as Record<string, unknown>)[key] = defaultAdvancedValue(key);
    } else if (isBlankAdvancedValue(key, next[key])) {
      (next as Record<string, unknown>)[key] = seededAdvancedValue(key);
    }
  }
  return next;
}

export function normalizeInboundCombination(values: InboundValues): InboundValues {
  const protocol = asInboundProtocol(values.protocol);
  const capability = activeInboundCapabilities[protocol];
  const network = capability.networks.includes(values.network) ? values.network : capability.defaultNetwork;
  const securities = allowedInboundSecurities(protocol, network);
  const security = securities.includes(values.security as InboundSecurity) ? values.security as InboundSecurity : preferredInboundSecurity(capability, securities, values.security);
  return { ...values, protocol, network, security };
}

export function allowedInboundNetworks(protocol: string): string[] {
  return activeInboundCapabilities[asInboundProtocol(protocol)].networks;
}

export function allowedInboundSecurities(protocol: string, network: string): InboundSecurity[] {
  const capability = activeInboundCapabilities[asInboundProtocol(protocol)];
  return capability.securityByNetwork[network] || capability.securityByNetwork.default;
}

export function supportsInboundShareLink(protocol: string): boolean {
  return activeInboundCapabilities[asInboundProtocol(protocol)].shareLink;
}

export function inboundCredentialType(protocol: string) {
  return activeInboundCapabilities[asInboundProtocol(protocol)].credentialType;
}

export function isInboundAdvancedFieldEnabled(values: Pick<InboundValues, 'protocol' | 'network' | 'security'>, key: InboundAdvancedField): boolean {
  const normalized = normalizeInboundCombination(values as InboundValues);
  return enabledInboundAdvancedFields(normalized).has(key);
}

export function enabledInboundAdvancedFields(values: Pick<InboundValues, 'protocol' | 'network' | 'security'>): Set<InboundAdvancedField> {
  const protocol = asInboundProtocol(values.protocol);
  const capability = activeInboundCapabilities[protocol];
  const fields = new Set<InboundAdvancedField>(capability.protocolAdvancedFields);
  const security = values.security as InboundSecurity;
  for (const key of capability.securityAdvancedFields[security] || []) fields.add(key);
  if (values.network === 'ws' || values.network === 'h2') {
    fields.add('ws_path');
    fields.add('ws_host');
  }
  if (values.network === 'grpc') fields.add('grpc_service_name');
  if (values.network === 'xhttp') {
    fields.add('xhttp_path');
    fields.add('xhttp_mode');
  }
  return fields;
}

function asInboundProtocol(protocol: string): InboundProtocol {
  const normalized = String(protocol || '').toLowerCase() as InboundProtocol;
  if (activeInboundProtocols.includes(normalized)) return normalized;
  return inboundProtocols.includes(normalized) ? normalized : 'vless';
}

export function inboundProtocolOptions(): InboundProtocol[] {
  return [...activeInboundProtocols];
}

function preferredInboundSecurity(capability: InboundCapability, securities: InboundSecurity[], current?: string): InboundSecurity {
  if (securities.includes(capability.defaultSecurity)) return capability.defaultSecurity;
  if (current === 'reality' && securities.includes('tls')) return 'tls';
  return securities[0] || 'none';
}

function isBlankAdvancedValue(key: InboundAdvancedField, value: unknown): boolean {
  const current = normalizeAdvancedValue(key, value);
  return current === defaultAdvancedValue(key);
}

function seededAdvancedValue(key: InboundAdvancedField): string | number | boolean {
  if (key === 'reality_dest') return 'www.cloudflare.com:443';
  if (key === 'reality_server_names') return 'www.cloudflare.com';
  if (key === 'ss_method') return '2022-blake3-aes-128-gcm';
  if (key === 'xhttp_mode') return 'stream-one';
  if (key === 'hy2_up_mbps' || key === 'hy2_down_mbps') return 100;
  if (key === 'tuic_congestion_control') return 'bbr';
  if (key === 'shadowtls_version') return 3;
  return defaultAdvancedValue(key);
}

function defaultAdvancedValue(key: (typeof advancedFields)[number]): string | number | boolean {
  if (numericAdvancedFields.has(key)) return 0;
  if (key === 'tuic_zero_rtt') return false;
  return '';
}

function normalizeAdvancedValue(key: (typeof advancedFields)[number], value: unknown): string | number | boolean {
  if (numericAdvancedFields.has(key)) {
    const n = Number(value ?? 0);
    return Number.isFinite(n) ? n : 0;
  }
  if (key === 'tuic_zero_rtt') return Boolean(value);
  return value == null ? '' : String(value);
}

export function hasAttachableSettingCert(cert?: CertStatus | null) {
  return Boolean(cert?.issued && cert.cert_path.trim() && cert.key_path.trim());
}

export function shouldSyncInboundWSHost(network: string, wsHost: string | undefined, previousTLSSNI: string | undefined): boolean {
  if (network !== 'ws' && network !== 'h2') return false;
  const currentHost = String(wsHost || '').trim();
  if (!currentHost || currentHost === 'example.com') return true;
  const oldSNI = String(previousTLSSNI || '').trim();
  return Boolean(oldSNI && currentHost === oldSNI);
}

export function trafficV2Index(snapshot: TrafficV2Snapshot | undefined) {
  return {
    inbounds: new Map((snapshot?.inbounds || []).map((inbound) => [inbound.id, inbound])),
    clients: new Map((snapshot?.clients || []).map((client) => [client.id, client])),
  };
}

export function inboundCumulative(inbound: Pick<TrafficV2Inbound, 'cumulative'> | undefined): TrafficV2Metric {
  return inbound?.cumulative || emptyV2Metric('waiting', 'inbound');
}

export function clientCumulative(client: Pick<TrafficV2Client, 'cumulative'> | undefined): TrafficV2Metric {
  return client?.cumulative || emptyV2Metric('waiting', 'client');
}

export function inboundRealtime(inbound: Pick<TrafficV2Inbound, 'realtime'> | undefined): TrafficV2Realtime {
  return inbound?.realtime || emptyV2Realtime('waiting', 'inbound');
}

export function clientRealtime(client: Pick<TrafficV2Client, 'realtime'> | undefined): TrafficV2Realtime {
  return client?.realtime || emptyV2Realtime('waiting', 'client');
}

function emptyV2Metric(status: string, source: string): TrafficV2Metric {
  return { up: 0, down: 0, total: 0, status, source, message: '' };
}

function emptyV2Realtime(status: string, source: string): TrafficV2Realtime {
  return { delta_up: 0, delta_down: 0, delta_total: 0, rate_up: 0, rate_down: 0, rate_total: 0, observed_at: '', window_seconds: 0, status, source, message: '' };
}

export function clientFormValues(inbound: Inbound, client?: Client): ClientValues {
  const generated = client ? emptyClientCredentialValues() : generatedClientCredentialValues(inbound.protocol);
  const credentialType = inboundCredentialType(inbound.protocol);
  let uuid = client?.uuid || generated.uuid;
  let credentialID = client?.credential_id || generated.credential_id;
  let password = client?.password || generated.password;
  if (credentialType === 'uuid') {
    credentialID = client?.credential_id || client?.uuid || generated.credential_id;
    uuid = credentialID;
  } else if (credentialType === 'password') {
    password = client?.password || client?.uuid || generated.password;
    uuid = password;
    credentialID = client?.credential_id || '';
  } else if (credentialType === 'credential_id_password' || credentialType === 'username_password') {
    credentialID = client?.credential_id || client?.uuid || generated.credential_id;
    uuid = credentialID;
    password = client?.password || generated.password;
  } else if (credentialType === 'none') {
    credentialID = '';
    password = '';
  }
  return {
    email: client?.email || nextClientName(inbound),
    uuid,
    credential_id: credentialID,
    password,
    enabled: client?.enabled ?? true,
    traffic_limit_gb: bytesToGB(client?.traffic_limit || 0),
    ...expiryToForm(client?.expiry_at || 0),
  };
}

export function clientCopyFormValues(inbound: Inbound, client: Client): ClientValues {
  const existing = clientFormValues(inbound, client);
  const generated = clientFormValues(inbound);
  return {
    ...generated,
    email: (client.email || '') + ' 副本',
    enabled: client.enabled ?? true,
    traffic_limit_gb: existing.traffic_limit_gb,
    expiry_mode: existing.expiry_mode,
    expiry_date: existing.expiry_date,
  };
}

export function defaultClientName(inboundRemark?: string) {
  const remark = String(inboundRemark || '').trim();
  return remark ? `${remark} 首个客户端` : '首个客户端';
}

export function nextClientName(inbound: Pick<Inbound, 'remark' | 'clients'>) {
  const clients = inbound.clients || [];
  if (clients.length === 0) return defaultClientName(inbound.remark);

  const usedIndexes = new Set<number>();
  const firstClientNames = new Set(['首个客户端']);
  const remark = String(inbound.remark || '').trim();
  if (remark) firstClientNames.add(`${remark} 首个客户端`);

  clients.forEach((client) => {
    const name = String(client.email || '').trim();
    if (firstClientNames.has(name)) usedIndexes.add(1);
    const match = /^客户端\s+(\d+)$/.exec(name);
    if (match) usedIndexes.add(Number(match[1]));
  });

  let index = 2;
  while (usedIndexes.has(index)) index += 1;
  return `客户端 ${index}`;
}

export function buildClientPayload(values: ClientValues, protocol = 'vless'): { email: string; uuid: string; credential_id: string; password: string; enabled: boolean; traffic_limit: number; expiry_at: number } {
  const type = inboundCredentialType(protocol);
  const password = values.password || '';
  let credentialID = values.credential_id || values.uuid || '';
  let uuid = credentialID || password || '';
  if (type === 'password') {
    credentialID = values.credential_id || '';
    uuid = password || values.uuid || '';
  } else if (type === 'none') {
    credentialID = '';
    uuid = values.uuid || '';
  } else if (type === 'credential_id_password' || type === 'username_password') {
    credentialID = values.credential_id || values.uuid || '';
    uuid = credentialID;
  }
  return {
    email: values.email,
    uuid,
    credential_id: credentialID,
    password,
    enabled: values.enabled,
    traffic_limit: gbToBytes(values.traffic_limit_gb || 0),
    expiry_at: formExpiryToUnix(values),
  };
}

export function gbToBytes(value: number): number {
  const gb = Number(value || 0);
  if (!Number.isFinite(gb) || gb <= 0) return 0;
  return Math.round(gb * 1024 ** 3);
}

export function bytesToGB(value: number): number {
  const bytes = Number(value || 0);
  if (!Number.isFinite(bytes) || bytes <= 0) return 0;
  return Number((bytes / 1024 ** 3).toFixed(2));
}

function expiryToForm(expiryAt: number): Pick<ClientValues, 'expiry_mode' | 'expiry_date'> {
  if (!expiryAt) return { expiry_mode: 'unlimited', expiry_date: '' };
  return { expiry_mode: 'custom', expiry_date: formatLocalDate(new Date(expiryAt * 1000)) };
}

function formExpiryToUnix(values: Pick<ClientValues, 'expiry_mode' | 'expiry_date'>): number {
  if (values.expiry_mode === 'unlimited') return 0;
  if (values.expiry_mode === '30d') return relativeExpiryUnix(30);
  if (values.expiry_mode === '90d') return relativeExpiryUnix(90);
  if (!values.expiry_date) return 0;
  const timestamp = Date.parse(`${values.expiry_date}T23:59:59`);
  return Number.isFinite(timestamp) ? Math.floor(timestamp / 1000) : 0;
}

function relativeExpiryUnix(days: number): number {
  return Math.floor(Date.now() / 1000) + days * 86400;
}

function formatLocalDate(date: Date): string {
  const year = date.getFullYear();
  const month = String(date.getMonth() + 1).padStart(2, '0');
  const day = String(date.getDate()).padStart(2, '0');
  return `${year}-${month}-${day}`;
}

function trafficStatusLabel(status: string | undefined, text: (value: string) => string) {
  if (status === 'ok') return text('统计正常');
  if (status === 'cumulative_only') return text('仅显示累计');
  if (status === 'partial') return text('统计覆盖不完整');
  if (status === 'stale') return text('统计状态过期');
  if (status === 'unavailable') return text('统计接口不可用');
  if (status === 'unsupported') return text('当前 sing-box 二进制不支持实时统计');
  if (status === 'not_configured') return text('未配置对应核心节点');
  return text('等待采样');
}

export function generatedProtocolCredential(protocol?: string) {
  const credentialStyle = protocolCredentialStyle(protocol);
  if (credentialStyle === 'secret') return randomSecret(24);
  if (credentialStyle === 'hex32') return randomUUID().replace(/-/g, '');
  return randomUUID();
}

function normalizedProtocolCredential(value: unknown, protocol?: string) {
  const current = String(value || '').trim();
  return protocolCredentialMatches(current, protocol) ? current : generatedProtocolCredential(protocol);
}

function protocolCredentialMatches(value: string, protocol?: string) {
  if (!value) return false;
  const credentialStyle = protocolCredentialStyle(protocol);
  if (credentialStyle === 'uuid') return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value);
  if (credentialStyle === 'hex32') return /^[0-9a-f]{32}$/i.test(value);
  return /^[0-9a-f]{24}$/i.test(value);
}

function protocolCredentialStyle(protocol?: string) {
  const normalized = String(protocol || '').toLowerCase();
  if (normalized === 'hysteria2' || normalized === 'tuic' || normalized === 'shadowtls') return 'hex32';
  if (normalized === 'shadowsocks' || normalized === 'socks' || normalized === 'http') return 'secret';
  return 'uuid';
}

export function generatedClientCredentialValues(protocol?: string) {
  const type = inboundCredentialType(protocol || 'vless');
  if (type === 'credential_id_password') return { uuid: randomUUID(), credential_id: randomUUID(), password: randomSecret(24) };
  if (type === 'username_password') {
    const username = `user-${randomSecret(8)}`;
    return { uuid: username, credential_id: username, password: randomSecret(24) };
  }
  if (type === 'password') {
    const password = randomSecret(24);
    return { uuid: password, credential_id: '', password };
  }
  if (type === 'none') return { uuid: randomSecret(24), credential_id: '', password: '' };
  const uuid = randomUUID();
  return { uuid, credential_id: uuid, password: '' };
}

function emptyClientCredentialValues() {
  return { uuid: '', credential_id: '', password: '' };
}

function randomHex(bytes: number) {
  const values = new Uint8Array(bytes);
  crypto.getRandomValues(values);
  return Array.from(values, (value) => value.toString(16).padStart(2, '0')).join('');
}

function randomSecret(length: number) {
  return randomUUID().replace(/-/g, '').slice(0, length);
}

async function copyText(value: string, title: string, showToast: (title: string, tone?: 'success' | 'error' | 'info') => void, text?: (value: string) => string) {
  try {
    await copyToClipboard(value);
    showToast(title, 'success');
  } catch {
    showToast(text ? text('复制失败') : '复制失败', 'error');
  }
}

async function copyNodeLink(client: Client, showToast: (title: string, tone?: 'success' | 'error' | 'info') => void, text: (value: string) => string) {
  try {
    await copyText(await fetchNodeLink(client), text('节点链接已复制'), showToast, text);
  } catch {
    showToast(text('复制节点链接失败'), 'error');
  }
}

function shareToken(client: Client) {
  return client.subscription_token || client.uuid;
}

async function fetchNodeLink(client: Client) {
  return api.subscriptionLink(shareToken(client));
}

async function showClientQRCode(
  client: Client,
  showToast: (title: string, tone?: 'success' | 'error' | 'info') => void,
  setQRLink: (value: { title: string; value: string; dataURL: string }) => void,
  text: (value: string) => string,
) {
  try {
    const value = await fetchNodeLink(client);
    const dataURL = await QRCode.toDataURL(value, { margin: 1, width: 240 });
    setQRLink({ title: client.email || '', value, dataURL });
  } catch {
    showToast(text('生成二维码失败'), 'error');
  }
}

function errorMessage(error: unknown, fallback: string) {
  return getAPIErrorMessage(error, fallback);
}

import type { Inbound, Outbound, RoutingRule } from '../api/types';
import { inboundCore, outboundSupportsCore, type CoreName } from '../lib/cores';
import { generatedInboundTag } from '../lib/routing';

export type RouteSimulationInput = {
  inboundId: number;
  clientId?: number;
  domain?: string;
  ip?: string;
  protocol?: string;
};

export type RouteSimulationResult = {
  core: string;
  matchedRule?: RoutingRule;
  outbound?: Outbound;
  unmatchedRules: Array<{ rule: RoutingRule; reason: string }>;
  uncertain: boolean;
};

export function simulateRoute(input: RouteSimulationInput, inbounds: Inbound[], outbounds: Outbound[], rules: RoutingRule[]): RouteSimulationResult {
  const inbound = inbounds.find((item) => item.id === input.inboundId);
  const core = inbound ? inboundCore(inbound) : '';
  const unmatchedRules: RouteSimulationResult['unmatchedRules'] = [];
  let uncertain = false;

  for (const rule of rules) {
    if (rule.enabled === false) continue;
    if (rule.rule_set?.trim()) {
      uncertain = true;
      unmatchedRules.push({ rule, reason: '规则集需要核心运行时数据，无法在画布模拟' });
      continue;
    }
    const reason = routeMismatchReason(input, inbound, rule);
    if (reason) {
      unmatchedRules.push({ rule, reason });
      continue;
    }
    const outbound = outbounds.find((item) => item.id === rule.outbound_id || (!rule.outbound_id && item.tag === rule.outbound_tag));
    return { core, matchedRule: rule, outbound, unmatchedRules, uncertain };
  }
  const defaultOutbound = core ? outbounds.find((item) => item.enabled !== false && outboundSupportsCore(item, core as CoreName)) : undefined;
  return { core, outbound: defaultOutbound, unmatchedRules, uncertain };
}

function routeMismatchReason(input: RouteSimulationInput, inbound: Inbound | undefined, rule: RoutingRule) {
  const inboundTag = inbound ? generatedInboundTag(inbound) : '';
  const scopedInbound = Number(rule.inbound_id || 0) > 0
    ? Number(rule.inbound_id) === input.inboundId
    : !rule.inbound_tag?.trim() || rule.inbound_tag.trim() === inboundTag || rule.inbound_tag.trim() === inbound?.remark?.trim();
  if (!scopedInbound) return '来源入站不匹配';
  if (Number(rule.client_id || 0) > 0 && Number(rule.client_id) !== Number(input.clientId || 0)) return '客户端不匹配';
  if (!matchesAny(rule.domain, (token) => matchesDomain(token, input.domain || ''))) return '域名不匹配';
  if (!matchesAny(rule.ip, (token) => matchesIP(token, input.ip || ''))) return 'IP 不匹配';
  if (!matchesAny(rule.protocol, (token) => token.toLowerCase() === (input.protocol || '').trim().toLowerCase())) return '协议不匹配';
  return '';
}

function matchesAny(value: string | undefined, match: (token: string) => boolean) {
  const tokens = String(value || '').split(/[\s,]+/).map((token) => token.trim()).filter(Boolean);
  return tokens.length === 0 || tokens.some(match);
}

function matchesDomain(token: string, domain: string) {
  const expected = domain.trim().toLowerCase();
  const normalized = token.trim().toLowerCase();
  if (!expected) return false;
  if (normalized.startsWith('full:')) return expected === normalized.slice(5);
  if (normalized.startsWith('domain:')) {
    const suffix = normalized.slice(7).replace(/^\./, '');
    return expected === suffix || expected.endsWith('.' + suffix);
  }
  return expected === normalized || expected.endsWith('.' + normalized);
}

function matchesIP(token: string, ip: string) {
  const expected = ip.trim();
  const normalized = token.trim();
  if (!expected) return false;
  if (!normalized.includes('/')) return expected === normalized;
  const [network, prefixText] = normalized.split('/');
  const prefix = Number(prefixText);
  const addressValue = ipv4Value(expected);
  const networkValue = ipv4Value(network);
  if (addressValue == null || networkValue == null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (addressValue & mask) === (networkValue & mask);
}

function ipv4Value(value: string) {
  const parts = value.split('.');
  if (parts.length !== 4) return null;
  let result = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    result = (result << 8) | octet;
  }
  return result >>> 0;
}

import { describe, expect, it } from 'vitest';
import type { Edge, Node } from '@xyflow/react';
import { applyLightweightLayout, clampContextMenuPosition, mergeTopologyNodes, revisionDiffSummary, shouldUseLightweightLayout, topologyNodeHasActivity, topologyRateLabel } from './TopologyPage';
import type { TopologyEdgeData, TopologyNodeData } from './topologyGraph';
import { movedTopologyRuleIds, replaceHistoryRuleId, type RouteHistoryEntry } from './topologyHistory';
import { simulateRoute } from './topologySimulation';

function node(id: string, kind: TopologyNodeData['kind']): Node<TopologyNodeData> {
  return {
    id,
    type: 'topologyNode',
    position: { x: -1, y: -1 },
    data: { kind, title: id, enabled: true, meta: [] },
  };
}

function edge(id: string, source: string, target: string): Edge<TopologyEdgeData> {
  return { id, source, target, data: { kind: 'routing', label: id, ruleId: 1, enabled: true } };
}

describe('topology layout strategy', () => {
  it('uses lightweight layout for small graphs', () => {
    const nodes = [node('inbound:1', 'inbound'), node('client:1', 'client'), node('outbound:direct', 'outbound')];
    const edges = [edge('client-1', 'inbound:1', 'client:1'), edge('route-1', 'inbound:1', 'outbound:direct')];

    expect(shouldUseLightweightLayout(nodes, edges)).toBe(true);
    expect(applyLightweightLayout(nodes, edges).map((item) => item.position)).toEqual([
      { x: 0, y: 0 },
      { x: 380, y: 0 },
      { x: 760, y: 0 },
    ]);
  });

  it('marks large graphs as above the lightweight threshold', () => {
    const nodes = Array.from({ length: 29 }, (_, index) => node(`inbound:${index}`, 'inbound'));
    expect(shouldUseLightweightLayout(nodes, [])).toBe(false);
  });

  it('keeps dragged positions and selection when graph data changes', () => {
    const previous = { ...node('client:1', 'client'), position: { x: 123, y: 456 }, selected: true, dragging: true };
    const [updated, added] = mergeTopologyNodes([previous], [node('client:1', 'client'), node('client:2', 'client')], { 'client:2': { x: 20, y: 10 } });
    expect(updated).toMatchObject({ position: previous.position, selected: true, dragging: true });
    expect(added.position).toEqual({ x: 20, y: 10 });
  });

  it('keeps context menus inside the visible viewport', () => {
    expect(clampContextMenuPosition(10, 20, 1200, 800)).toEqual({ x: 10, y: 20 });
    expect(clampContextMenuPosition(1195, 795, 1200, 800)).toEqual({ x: 1016, y: 572 });
    expect(clampContextMenuPosition(-40, -20, 1200, 800)).toEqual({ x: 8, y: 8 });
  });
});

describe('topology route history', () => {
  it('moves a rule across several visible rows while preserving other rules’ slots', () => {
    expect(movedTopologyRuleIds([1, 2, 3, 4, 5, 6], [1, 3, 5, 6], 0, 3)).toEqual([3, 2, 5, 4, 6, 1]);
  });

  it('uses the restored rule ID throughout earlier edits, future reorder operations, and deletion anchors', () => {
    const rule = { id: 2, outbound_tag: 'direct', enabled: true };
    const entries: RouteHistoryEntry[] = [
      { kind: 'update', before: { ...rule, domain: 'example.com' }, after: rule },
      { kind: 'delete', rule: { ...rule, id: 1 }, nextRuleId: 2 },
      { kind: 'delete', rule, nextRuleId: 3 },
      { kind: 'reorder', before: [2, 3], after: [3, 2] },
    ];
    expect(replaceHistoryRuleId(entries, 2, 4)).toEqual([
      { kind: 'update', before: { ...rule, id: 4, domain: 'example.com' }, after: { ...rule, id: 4 } },
      { kind: 'delete', rule: { ...rule, id: 1 }, nextRuleId: 4 },
      { kind: 'delete', rule: { ...rule, id: 4 }, nextRuleId: 3 },
      { kind: 'reorder', before: [4, 3], after: [3, 4] },
    ]);
  });
});

describe('topology traffic labels', () => {
  it('distinguishes an observed zero, stale rates, and an unavailable endpoint', () => {
    const text = (value: string) => value;
    const realtime = { rate_up: 0, rate_down: 0, rate_total: 0, delta_up: 0, delta_down: 0, delta_total: 0, status: 'ok', observed_at: '', window_seconds: 5, source: '', message: '' };
    expect(topologyRateLabel(realtime, text)).toContain('0 B/s');
    expect(topologyRateLabel({ ...realtime, status: 'stale', rate_up: 1024 }, text)).toBe('统计状态过期');
    expect(topologyRateLabel(undefined, text, true)).toBe('统计接口不可用');
  });

  it('filters active inbound, client and outbound nodes by observed traffic paths', () => {
    const inbound = { ...node('inbound:1', 'inbound'), data: { ...node('inbound:1', 'inbound').data, realtime: { rate_total: 20, status: 'ok' } as TopologyNodeData['realtime'] } };
    const client = { ...node('client:2', 'client'), data: { ...node('client:2', 'client').data, realtime: { rate_total: 0, status: 'ok' } as TopologyNodeData['realtime'] } };
    const outbound = node('outbound:direct', 'outbound');
    const edges = [edge('route', inbound.id, outbound.id)];
    expect(topologyNodeHasActivity(inbound, [inbound, client, outbound], edges)).toBe(true);
    expect(topologyNodeHasActivity(client, [inbound, client, outbound], edges)).toBe(false);
    expect(topologyNodeHasActivity(outbound, [inbound, client, outbound], edges)).toBe(true);
  });
});

describe('topology route simulation', () => {
  const inbounds = [{ id: 1, remark: 'edge', protocol: 'vless', enabled: true, port: 443, network: 'tcp', security: 'none' }];
  const outbounds = [{ id: 2, tag: 'proxy', protocol: 'socks', enabled: true }];

  it('selects the first enabled route whose source and traffic fields match', () => {
    const result = simulateRoute({ inboundId: 1, domain: 'video.example.com', ip: '192.0.2.8', protocol: 'tcp' }, inbounds, outbounds, [
      { id: 1, inbound_id: 1, outbound_id: 2, outbound_tag: 'proxy', domain: 'domain:example.org', enabled: true },
      { id: 2, inbound_id: 1, outbound_id: 2, outbound_tag: 'proxy', domain: 'domain:example.com', ip: '192.0.2.0/24', protocol: 'tcp', enabled: true },
    ]);
    expect(result.matchedRule?.id).toBe(2);
    expect(result.outbound?.tag).toBe('proxy');
    expect(result.unmatchedRules[0].reason).toBe('域名不匹配');
  });

  it('marks rule-set decisions as uncertain and continues to later simulatable rules', () => {
    const result = simulateRoute({ inboundId: 1, domain: 'video.example.com' }, inbounds, outbounds, [
      { id: 1, inbound_id: 1, outbound_id: 2, outbound_tag: 'proxy', rule_set: 'streaming', enabled: true },
      { id: 2, inbound_id: 1, outbound_id: 2, outbound_tag: 'proxy', domain: 'example.com', enabled: true },
    ]);
    expect(result.matchedRule?.id).toBe(2);
    expect(result.uncertain).toBe(true);
  });

  it('uses client scope before evaluating traffic fields', () => {
    const inboundsWithClient = [{ ...inbounds[0], clients: [{ id: 9, inbound_id: 1, email: 'alice', uuid: 'u', enabled: true }] }];
    const result = simulateRoute({ inboundId: 1, clientId: 9, domain: 'video.example.com' }, inboundsWithClient, outbounds, [
      { id: 1, inbound_id: 1, client_id: 8, outbound_id: 2, outbound_tag: 'proxy', domain: 'video.example.com', enabled: true },
      { id: 2, inbound_id: 1, client_id: 9, outbound_id: 2, outbound_tag: 'proxy', domain: 'video.example.com', enabled: true },
    ]);
    expect(result.matchedRule?.id).toBe(2);
    expect(result.unmatchedRules[0].reason).toBe('客户端不匹配');
  });
});

describe('topology revision diff', () => {
  it('summarizes changed, unchanged and unavailable core hashes', () => {
    const current = { id: 2, reason: 'apply', source: 'topology', status: 'success', config_version: 2, created_at: '', cores: [
      { core: 'xray', generated_hash: 'new', validation_status: 'passed', apply_status: 'applied', verify_status: 'passed', rollback_status: '', can_rollback: true },
      { core: 'sing-box', generated_hash: 'same', validation_status: 'passed', apply_status: 'applied', verify_status: 'passed', rollback_status: '', can_rollback: true },
    ] };
    const previous = { ...current, id: 1, cores: [
      { ...current.cores![0], generated_hash: 'old' },
      { ...current.cores![1] },
    ] };
    expect(revisionDiffSummary(current, previous).map((item) => item.changed)).toEqual([true, false]);
    expect(revisionDiffSummary(current).every((item) => item.changed === undefined)).toBe(true);
  });
});

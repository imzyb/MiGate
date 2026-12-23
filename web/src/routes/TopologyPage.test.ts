import { describe, expect, it } from 'vitest';
import type { Edge, Node } from '@xyflow/react';
import { applyLightweightLayout, mergeTopologyNodes, shouldUseLightweightLayout, topologyRateLabel } from './TopologyPage';
import type { TopologyEdgeData, TopologyNodeData } from './topologyGraph';
import { movedTopologyRuleIds, replaceHistoryRuleId, type RouteHistoryEntry } from './topologyHistory';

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
});

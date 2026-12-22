import type { RoutingRule } from '../api/types';

export type RouteHistoryEntry =
  | { kind: 'create' | 'delete'; rule: RoutingRule; nextRuleId?: number }
  | { kind: 'update'; before: RoutingRule; after: RoutingRule }
  | { kind: 'reorder'; before: number[]; after: number[] };

export function replaceHistoryRuleId(entries: RouteHistoryEntry[], from: number, to: number): RouteHistoryEntry[] {
  const replaceId = (id: number) => id === from ? to : id;
  const replaceRule = (rule: RoutingRule) => rule.id === from ? { ...rule, id: to } : rule;
  return entries.map((entry) => {
    if (entry.kind === 'reorder') return { ...entry, before: entry.before.map(replaceId), after: entry.after.map(replaceId) };
    if (entry.kind === 'update') return { ...entry, before: replaceRule(entry.before), after: replaceRule(entry.after) };
    return { ...entry, rule: replaceRule(entry.rule), nextRuleId: entry.nextRuleId === from ? to : entry.nextRuleId };
  });
}

export function movedTopologyRuleIds(allIds: number[], visibleIds: number[], from: number, to: number) {
  const ordered = [...visibleIds];
  if (from === to || from < 0 || to < 0 || from >= ordered.length || to >= ordered.length) return allIds;
  const [moved] = ordered.splice(from, 1);
  ordered.splice(to, 0, moved);
  const visible = new Set(visibleIds);
  let index = 0;
  return allIds.map((id) => visible.has(id) ? ordered[index++] : id);
}

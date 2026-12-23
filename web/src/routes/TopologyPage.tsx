import '@xyflow/react/dist/style.css';

import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Background,
  BackgroundVariant,
  Controls,
  Handle,
  MarkerType,
  MiniMap,
  Position,
  ReactFlow,
  type Connection,
  type ReactFlowInstance,
  type Edge,
  type Node,
  type NodeProps,
  useEdgesState,
  useNodesState,
} from '@xyflow/react';
import { Activity, AlertTriangle, ArrowRight, Boxes, Check, Copy, GripVertical, History, Library, Power, Redo2, RotateCcw, Search, Shield, Trash2, Undo2, Users, X } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import clsx from 'clsx';
import { ApiError, basePath, getAPIErrorMessage } from '../api/client';
import { api } from '../api/endpoints';
import type { ConfigRevision, Inbound, Outbound, RoutingRule, TrafficV2Realtime, TrafficV2Snapshot } from '../api/types';
import { Card, EmptyState, Field, LoadingBlock, SpinnerButton, StatusBadge, useConfirm, useToast } from '../components/ui';
import { inboundCore, outboundSupportsCore } from '../lib/cores';
import { showCoreApplyWarning } from '../lib/coreApply';
import { useI18n } from '../lib/i18n';
import { refreshTopologyWriteDependencies } from '../lib/queryInvalidation';
import { generatedInboundTag } from '../lib/routing';
import { realtimeRateLabel, trafficStatusLabel } from './OverviewPage';
import { outboundDisabledReason, requiredRouteCores, routingPayload } from './RoutingPage';
import { movedTopologyRuleIds, replaceHistoryRuleId, type RouteHistoryEntry } from './topologyHistory';
import { buildInboundTagLookup, buildTopologyGraph, hasTrafficConditions, withTopologyTraffic, type TopologyEdgeData, type TopologyNodeData } from './topologyGraph';

const nodeWidth = 236;
const nodeHeight = 132;
const clientNodeHeight = 126;
const lightweightLayoutNodeLimit = 28;
const lightweightLayoutEdgeLimit = 42;
const nodeTypes = { topologyNode: TopologyNode };
type PendingConnection = { mode: 'create' | 'reconnect'; source: string; target: string; edgeId?: string; draft?: RoutingRule };
const routeConflictMessage = '路由已在别处变更，请检查当前规则';
class RouteConflict extends Error {}
type RouteTemplate = Pick<RoutingRule, 'outbound_id' | 'outbound_tag' | 'domain' | 'ip' | 'protocol' | 'rule_set' | 'enabled'> & { name: string };

export default function TopologyPage() {
  const { text } = useI18n();
  const { showToast } = useToast();
  const confirm = useConfirm();
  const queryClient = useQueryClient();
  const inbounds = useQuery({ queryKey: ['inbounds'], queryFn: api.inbounds, staleTime: 30_000 });
  const outbounds = useQuery({ queryKey: ['outbounds'], queryFn: api.outbounds, staleTime: 30_000 });
  const routingRules = useQuery({ queryKey: ['routing-rules'], queryFn: api.routingRules, staleTime: 30_000 });
  const trafficSnapshot = useQuery({ queryKey: ['traffic-v2-snapshot'], queryFn: api.trafficV2Snapshot, staleTime: 1_000, refetchInterval: 5_000 });
  const xrayStatus = useQuery({ queryKey: ['xray', 'status'], queryFn: api.xrayStatus, staleTime: 5_000, refetchInterval: 15_000 });
  const singboxStatus = useQuery({ queryKey: ['singbox', 'status'], queryFn: api.singboxStatus, staleTime: 5_000, refetchInterval: 15_000 });
  const [revisionOpen, setRevisionOpen] = useState(false);
  const revisions = useQuery({ queryKey: ['config-revisions', 'topology'], queryFn: () => api.configRevisions(7), enabled: revisionOpen, refetchInterval: revisionOpen ? 5_000 : false });
  const graph = useMemo(
    () => buildTopologyGraph(inbounds.data || [], outbounds.data || [], routingRules.data || []),
    [inbounds.data, outbounds.data, routingRules.data],
  );
  const [reactFlow, setReactFlow] = useState<ReactFlowInstance<Node<TopologyNodeData>, Edge<TopologyEdgeData>> | null>(null);
  const [nodes, setNodes, onNodesChange] = useNodesState<Node<TopologyNodeData>>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge<TopologyEdgeData>>([]);
  const [selectedNodeId, setSelectedNodeId] = useState('');
  const [selectedRuleId, setSelectedRuleId] = useState<number | null>(null);
  const [selectedSourceNodeId, setSelectedSourceNodeId] = useState('');
  const [canvasStatus, setCanvasStatus] = useState('');
  const [connectingSourceId, setConnectingSourceId] = useState('');
  const [working, setWorking] = useState(false);
  const [pendingConnection, setPendingConnection] = useState<PendingConnection | null>(null);
  const [showClients, setShowClients] = useState(true);
  const [libraryOpen, setLibraryOpen] = useState(false);
  const [libraryFilter, setLibraryFilter] = useState('');
  const [{ entries: routeHistory, cursor: historyCursor }, setHistory] = useState<{ entries: RouteHistoryEntry[]; cursor: number }>({ entries: [], cursor: -1 });
  const [routeTemplates, setRouteTemplates] = useState<RouteTemplate[]>(() => readRouteTemplates());
  const writeInProgress = useRef(false);
  const initializedLayout = useRef(false);
  const positionStorageKey = topologyStorageKey('node-positions');
  const loading = inbounds.isLoading || outbounds.isLoading || routingRules.isLoading;
  const hasData = (inbounds.data?.length || 0) > 0 || (outbounds.data?.length || 0) > 0 || (routingRules.data?.length || 0) > 0;
  const stats = useMemo(() => topologyStats(graph.nodes, graph.edges), [graph]);
  const snapshot = trafficSnapshot.isError ? undefined : trafficSnapshot.data;
  const displayNodes = useMemo(() => withTopologyTraffic(nodes, snapshot, trafficSnapshot.isError), [nodes, snapshot, trafficSnapshot.isError]);
  const styledEdges = useMemo(() => {
    const editedRuleId = pendingConnection?.mode === 'reconnect' ? edges.find((edge) => edge.id === pendingConnection.edgeId)?.data?.ruleId : undefined;
    const next: Array<Edge<TopologyEdgeData>> = edges.map((edge) => {
      if (!pendingConnection || editedRuleId == null || editedRuleId !== edge.data?.ruleId) return edge;
      const source = pendingConnection.edgeId === edge.id ? pendingConnection.source : edge.source;
      return { ...edge, source, target: pendingConnection.target, data: { ...edge.data, pending: true } };
    });
    if (pendingConnection?.mode === 'create') {
      next.push({
        id: 'pending-route-' + pendingConnection.source + '-' + pendingConnection.target,
        source: pendingConnection.source,
        target: pendingConnection.target,
        type: 'smoothstep',
        label: text(working ? '正在保存' : '待保存路由'),
        data: { kind: 'routing', label: text(working ? '正在保存' : '待保存路由'), enabled: true, pending: true },
        reconnectable: false,
        deletable: false,
      });
    }
    return next.map((edge) => withEdgeDefaults(working || pendingConnection ? { ...edge, reconnectable: false } : edge));
  }, [edges, pendingConnection, text, working]);
  const visibleNodes = useMemo(() => {
    if (showClients) return displayNodes;
    const routedClientIds = new Set(graph.edges.filter((edge) => edge.data?.kind === 'client-routing').map((edge) => edge.source));
    return displayNodes.filter((node) => node.data.kind !== 'client' || routedClientIds.has(node.id) || node.id === pendingConnection?.source);
  }, [displayNodes, graph.edges, pendingConnection?.source, showClients]);
  const visibleNodeIds = useMemo(() => new Set(visibleNodes.map((node) => node.id)), [visibleNodes]);
  const visibleEdges = useMemo(() => styledEdges.filter((edge) => visibleNodeIds.has(edge.source) && visibleNodeIds.has(edge.target)), [styledEdges, visibleNodeIds]);
  const selectedNode = visibleNodes.find((node) => node.id === selectedNodeId) || null;
  const selectedRule = routingRules.data?.find((rule) => rule.id === selectedRuleId) || null;
  const sourceEdges = selectedRule ? graph.edges.filter((edge) => edge.data?.ruleId === selectedRule.id) : [];
  const sourceId = sourceEdges.find((edge) => edge.source === selectedSourceNodeId)?.source || sourceEdges[0]?.source;
  const sourceNode = nodes.find((node) => node.id === sourceId) || null;
  const selectedTarget = selectedRule ? outbounds.data?.find((outbound) => outbound.id === selectedRule.outbound_id) : null;
  const selectedResources = visibleNodes.filter((node) => node.selected && node.data.resourceId);
  const templateSource = selectedResources.length === 1 ? selectedResources[0] : null;
  const selectedSourceRules = useMemo(() => {
    if (selectedNode?.data.kind !== 'inbound' && selectedNode?.data.kind !== 'client') return [];
    const parentId = selectedNode.data.kind === 'client' ? 'inbound:' + selectedNode.data.inboundId : null;
    const ids = new Set(graph.edges.filter((edge) => edge.source === selectedNodeId || edge.source === parentId).map((edge) => edge.data?.ruleId));
    return (routingRules.data || []).filter((rule) => ids.has(rule.id));
  }, [graph.edges, routingRules.data, selectedNode, selectedNodeId]);

  useEffect(() => {
    const layouted = applyLightweightLayout(graph.nodes, graph.edges);
    const positions = readNodePositions(positionStorageKey);
    setNodes((current) => mergeTopologyNodes(current, layouted, positions));
    setEdges((current) => {
      const selected = new Set(current.filter((edge) => edge.selected).map((edge) => edge.id));
      return graph.edges.map((edge) => ({ ...edge, selected: selected.has(edge.id) }));
    });
  }, [graph, positionStorageKey, setEdges, setNodes]);

  useEffect(() => {
    if (!reactFlow || nodes.length === 0 || initializedLayout.current) return;
    const frame = requestAnimationFrame(() => {
      initializedLayout.current = true;
      void reactFlow.fitView({ padding: 0.2, duration: 0 });
    });
    return () => cancelAnimationFrame(frame);
  }, [reactFlow, nodes.length]);

  const persistNodePositions = useCallback((nextNodes: Node<TopologyNodeData>[]) => {
    const positions = Object.fromEntries(nextNodes.map((node) => [node.id, node.position]));
    try {
      window.localStorage.setItem(positionStorageKey, JSON.stringify(positions));
    } catch {
      setCanvasStatus(text('浏览器无法保存画布位置'));
    }
  }, [positionStorageKey, text]);

  const runWrite = useCallback(async (failure: string, write: () => Promise<void>) => {
    if (writeInProgress.current) return;
    writeInProgress.current = true;
    setWorking(true);
    try {
      await write();
    } catch (error) {
      const conflict = error instanceof RouteConflict || (error instanceof ApiError && error.code === 'routing_order_changed');
      const message = conflict ? text(routeConflictMessage) : getAPIErrorMessage(error, text(failure));
      setCanvasStatus(message);
      showToast(message, 'error');
    } finally {
      try {
        await refreshTopologyWriteDependencies(queryClient);
      } finally {
        writeInProgress.current = false;
        setWorking(false);
      }
    }
  }, [queryClient, showToast, text]);

  const reportWrite = useCallback((response: unknown, message: string) => {
    showCoreApplyWarning(response, message + '，但核心配置未生效', showToast, text);
    setCanvasStatus(text(message));
  }, [showToast, text]);

  const recordRouteHistory = useCallback((entry: RouteHistoryEntry) => {
    setHistory(({ entries, cursor }) => ({ entries: [...entries.slice(0, cursor + 1), entry], cursor: cursor + 1 }));
  }, []);

  const saveRule = useCallback((payload: Record<string, unknown>, previousRule?: RoutingRule, preview?: PendingConnection) => {
    return runWrite('保存路由失败', async () => {
      if (preview) setPendingConnection(preview);
      setCanvasStatus(text('正在保存路由'));
      try {
        if (previousRule) {
          const current = (await api.routingRules()).find((rule) => rule.id === previousRule.id);
          if (!sameRule(current, previousRule, inbounds.data)) throw new RouteConflict();
        }
        const saved = previousRule ? await api.updateRoutingRule(previousRule.id, payload) : await api.createRoutingRule(payload);
        recordRouteHistory(previousRule ? { kind: 'update', before: previousRule, after: saved } : { kind: 'create', rule: saved });
        reportWrite(saved, '路由已保存');
        setSelectedRuleId(saved.id);
        setSelectedNodeId('');
        setPendingConnection(null);
      } catch (error) {
        if (preview?.mode === 'reconnect') setPendingConnection(null);
        throw error;
      }
    });
  }, [inbounds.data, recordRouteHistory, reportWrite, runWrite, text]);

  const sourceForNode = useCallback((nodeId: string) => {
    const node = nodes.find((item) => item.id === nodeId);
    return node && routingSourceFromNode(node, inbounds.data || []);
  }, [inbounds.data, nodes]);

  const targetForNode = useCallback((nodeId: string) => {
    const outboundId = nodes.find((node) => node.id === nodeId)?.data.outboundId;
    return outbounds.data?.find((outbound) => outbound.id === outboundId);
  }, [nodes, outbounds.data]);

  const canConnect = useCallback((connection: Connection | Edge<TopologyEdgeData>) => {
    const source = sourceForNode(connection.source);
    const target = targetForNode(connection.target);
    return !!source && !!target && outboundSupportsCore(target, inboundCore(source.inbound));
  }, [sourceForNode, targetForNode]);

  const connectionTargets = useMemo(() => {
    if (!connectingSourceId) return null;
    const compatible = new Set<string>();
    const incompatible = new Set<string>();
    for (const node of visibleNodes) {
      if (node.data.kind !== 'outbound') continue;
      (canConnect({ source: connectingSourceId, target: node.id, sourceHandle: null, targetHandle: null }) ? compatible : incompatible).add(node.id);
    }
    return { compatible, incompatible };
  }, [canConnect, connectingSourceId, visibleNodes]);
  const interactiveNodes = useMemo(() => visibleNodes.map((node) => {
    if (!connectionTargets) return node;
    const connectionClass = node.id === connectingSourceId
      ? 'topology-node-connecting-source'
      : connectionTargets.compatible.has(node.id)
        ? 'topology-node-connect-compatible'
        : connectionTargets.incompatible.has(node.id)
          ? 'topology-node-connect-incompatible'
          : '';
    if (!connectionClass) return node;
    return { ...node, className: clsx(node.className, connectionClass) };
  }), [connectingSourceId, connectionTargets, visibleNodes]);

  const createConnection = useCallback((connection: Connection) => {
    if (writeInProgress.current || pendingConnection || !canConnect(connection)) return;
    const source = sourceForNode(connection.source);
    const target = targetForNode(connection.target);
    if (!source || !target) return;
    const existing = routingRules.data?.find((rule) =>
      ruleMatchesSource(rule, source) && rule.outbound_id === target.id && !hasTrafficConditions(rule),
    );
    setRevisionOpen(false);
    setSelectedNodeId('');
    setSelectedSourceNodeId(connection.source);
    setSelectedRuleId(existing?.id ?? null);
    setPendingConnection(existing ? null : {
      mode: 'create', source: connection.source, target: connection.target,
      draft: { id: 0, ...routeSourceFields(source), outbound_id: target.id, outbound_tag: target.tag, enabled: true },
    });
    setCanvasStatus(text(existing ? '该来源到目标的路由已存在' : '待保存路由'));
  }, [canConnect, pendingConnection, routingRules.data, sourceForNode, targetForNode, text]);

  const reconnect = useCallback((oldEdge: Edge<TopologyEdgeData>, connection: Connection) => {
    if (writeInProgress.current || pendingConnection) return;
    const rule = routingRules.data?.find((item) => item.id === oldEdge.data?.ruleId);
    const target = targetForNode(connection.target);
    if (!rule || !target || (connection.source === oldEdge.source && connection.target === oldEdge.target)) return;
    const source = sourceForNode(connection.source);
    const preserveScope = connection.source === oldEdge.source;
    if (!preserveScope && (!source || oldEdge.data?.kind === 'all-inbounds-routing')) return;
    const next = { ...rule, ...(!preserveScope && source ? routeSourceFields(source) : {}), outbound_id: target.id, outbound_tag: target.tag };
    const reason = targetCompatibility(next, target, inbounds.data || []);
    if (reason) {
      setCanvasStatus(text(reason));
      showToast(text(reason), 'error');
      return;
    }
    setSelectedSourceNodeId(connection.source);
    void saveRule(routingPayload(next), rule, { mode: 'reconnect', source: connection.source, target: connection.target, edgeId: oldEdge.id });
  }, [inbounds.data, pendingConnection, routingRules.data, saveRule, showToast, sourceForNode, targetForNode, text]);

  const removeRules = useCallback(async (ids: number[]) => {
    if (writeInProgress.current || !ids.length) return;
    await runWrite('删除路由失败', async () => {
      const ordered = await api.routingRules();
      if (!ids.every((id) => ordered.some((rule) => rule.id === id))) throw new RouteConflict();
      if (!await confirm({ title: ids.length > 1 ? text('删除所选路由规则？') : text('删除路由规则？'), tone: 'danger' })) return;
      for (const id of ids) {
        const index = ordered.findIndex((rule) => rule.id === id);
        const rule = ordered[index];
        const nextRuleId = ordered[index + 1]?.id;
        const response = await api.deleteRoutingRule(id);
        recordRouteHistory({ kind: 'delete', rule, nextRuleId });
        ordered.splice(index, 1);
        setSelectedRuleId((selected) => selected === id ? null : selected);
        reportWrite(response, '路由已删除');
      }
    });
  }, [confirm, recordRouteHistory, reportWrite, runWrite, text]);

  const writeNodeEnabled = useCallback((node: Node<TopologyNodeData>, enabled: boolean) => {
    const data = node.data;
    if (!data.resourceId || data.enabled === enabled) return;
    if (data.kind === 'inbound') return api.toggleInbound(data.resourceId, enabled);
    if (data.kind === 'client' && data.inboundId) return api.toggleClient(data.inboundId, data.resourceId, enabled);
    if (data.kind === 'outbound') {
      const outbound = outbounds.data?.find((item) => item.id === data.resourceId);
      if (outbound) return api.toggleOutbound(outbound, enabled);
    }
  }, [outbounds.data]);

  const toggleNodes = useCallback((selection: Node<TopologyNodeData>[], enabled: boolean) => {
    const changed = selection.filter((node) => node.data.enabled !== enabled);
    if (!changed.length) return;
    return runWrite('更新资源状态失败', async () => {
      for (const node of changed) {
        const response = await writeNodeEnabled(node, enabled);
        if (response) reportWrite(response, '资源状态已保存');
      }
      if (changed.length > 1) setCanvasStatus(text(enabled ? '已批量启用资源' : '已批量停用资源'));
    });
  }, [reportWrite, runWrite, text, writeNodeEnabled]);

  const autoLayout = useCallback(() => {
    const layouted = applyLightweightLayout(graph.nodes, graph.edges);
    setNodes((current) => mergeTopologyNodes(current, layouted, {}, true));
    persistNodePositions(layouted);
    void reactFlow?.fitView({ padding: 0.2, duration: 180 });
  }, [graph.edges, graph.nodes, persistNodePositions, reactFlow, setNodes]);

  const saveDroppedNodePosition = useCallback((event: React.DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    const nodeId = event.dataTransfer.getData('application/migate-node');
    if (!nodeId || !reactFlow || !nodes.some((node) => node.id === nodeId)) return;
    if (nodes.find((node) => node.id === nodeId)?.data.kind === 'client') setShowClients(true);
    const position = reactFlow.screenToFlowPosition({ x: event.clientX, y: event.clientY });
    const moved = nodes.map((node) => node.id === nodeId ? { ...node, position } : node);
    setNodes(moved);
    persistNodePositions(moved);
    setCanvasStatus(text('资源已加入画布视图'));
  }, [nodes, persistNodePositions, reactFlow, setNodes, text]);

  const createRuleFromTemplate = useCallback((template: RouteTemplate) => {
    if (writeInProgress.current || !templateSource) return;
    const source = sourceForNode(templateSource.id);
    const target = outbounds.data?.find((outbound) => outbound.id === template.outbound_id && outbound.tag === template.outbound_tag);
    if (!target) {
      showToast(text('模板目标出站已缺失'), 'error');
      return;
    }
    if (!source || !outboundSupportsCore(target, inboundCore(source.inbound))) {
      showToast(text('模板目标与当前来源的核心不兼容'), 'error');
      return;
    }
    const { name: _name, ...conditions } = template;
    setRevisionOpen(false);
    setSelectedNodeId('');
    setSelectedRuleId(null);
    setSelectedSourceNodeId(templateSource.id);
    setPendingConnection({
      mode: 'create', source: templateSource.id, target: 'outbound:' + target.tag,
      draft: { ...conditions, id: 0, ...routeSourceFields(source), outbound_id: target.id, outbound_tag: target.tag },
    });
    setCanvasStatus(text('待保存路由'));
  }, [outbounds.data, showToast, sourceForNode, templateSource, text]);

  const replayHistory = useCallback((direction: 'undo' | 'redo') => {
    if (pendingConnection) return;
    const undo = direction === 'undo';
    const index = undo ? historyCursor : historyCursor + 1;
    const entry = routeHistory[index];
    if (!entry) return;
    void runWrite(undo ? '撤销失败' : '重做失败', async () => {
      const ordered = await api.routingRules();
      const message = undo ? '已撤销路由变更' : '已重做路由变更';
      let entries = routeHistory;
      if (entry.kind === 'reorder') {
        const expected = undo ? entry.after : entry.before;
        if (!sameOrder(ordered, expected)) throw new RouteConflict();
        reportWrite(await api.reorderRoutingRules(undo ? entry.before : entry.after, expected), message);
      } else if (entry.kind === 'update') {
        const expected = undo ? entry.after : entry.before;
        if (!sameRule(ordered.find((rule) => rule.id === expected.id), expected, inbounds.data)) throw new RouteConflict();
        reportWrite(await api.updateRoutingRule(expected.id, routingPayload(undo ? entry.before : entry.after)), message);
      } else if ((entry.kind === 'create') === undo) {
        const ruleIndex = ordered.findIndex((rule) => rule.id === entry.rule.id);
        if (!sameRule(ordered[ruleIndex], entry.rule, inbounds.data)) throw new RouteConflict();
        const response = await api.deleteRoutingRule(entry.rule.id);
        entries = routeHistory.map((item, i) => i === index ? { ...entry, nextRuleId: ordered[ruleIndex + 1]?.id } : item);
        setSelectedRuleId((selected) => selected === entry.rule.id ? null : selected);
        reportWrite(response, message);
      } else {
        if (ordered.some((rule) => rule.id === entry.rule.id) || (entry.nextRuleId && !ordered.some((rule) => rule.id === entry.nextRuleId))) throw new RouteConflict();
        const restored = await api.createRoutingRule({ ...routingPayload(entry.rule), before_rule_id: entry.nextRuleId });
        entries = replaceHistoryRuleId(routeHistory, entry.rule.id, restored.id);
        reportWrite(restored, message);
      }
      setHistory({ entries, cursor: undo ? index - 1 : index });
    });
  }, [historyCursor, inbounds.data, pendingConnection, reportWrite, routeHistory, runWrite]);

  const reorderRules = useCallback((ids: number[], before: number[]) => {
    if (ids === before) return;
    void runWrite('保存规则顺序失败', async () => {
      const response = await api.reorderRoutingRules(ids, before);
      recordRouteHistory({ kind: 'reorder', before, after: ids });
      reportWrite(response, '规则顺序已保存');
    });
  }, [recordRouteHistory, reportWrite, runWrite]);

  const copyRule = useCallback(async (rule: RoutingRule) => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(routingPayload(rule), null, 2));
      showToast(text('路由模板已复制'), 'success');
    } catch {
      showToast(text('复制路由模板失败'), 'error');
    }
  }, [showToast, text]);

  const saveTemplate = useCallback((rule: RoutingRule) => {
    const target = outbounds.data?.find((outbound) => outbound.id === rule.outbound_id);
    if (!target) {
      showToast(text('模板目标出站已缺失'), 'error');
      return;
    }
    const name = window.prompt(text('模板名称'), rule.remark || '路由模板');
    if (!name?.trim()) return;
    const template: RouteTemplate = {
      name: name.trim(),
      outbound_id: Number(rule.outbound_id || 0),
      outbound_tag: target.tag,
      domain: rule.domain || '',
      ip: rule.ip || '',
      protocol: rule.protocol || '',
      rule_set: rule.rule_set || '',
      enabled: rule.enabled !== false,
    };
    const next = [...routeTemplates.filter((item) => item.name !== template.name), template];
    if (!writeRouteTemplates(next)) {
      showToast(text('浏览器无法保存路由模板'), 'error');
      return;
    }
    setRouteTemplates(next);
    showToast(text('路由模板已保存'), 'success');
  }, [outbounds.data, routeTemplates, showToast, text]);

  const removeTemplate = useCallback((name: string) => {
    const next = routeTemplates.filter((item) => item.name !== name);
    if (writeRouteTemplates(next)) setRouteTemplates(next);
    else showToast(text('浏览器无法删除路由模板'), 'error');
  }, [routeTemplates, showToast, text]);

  const onBeforeDelete = useCallback(async ({ nodes: deletingNodes, edges: deletingEdges }: { nodes: Node<TopologyNodeData>[]; edges: Edge<TopologyEdgeData>[] }) => {
    if (deletingNodes.length || pendingConnection) return false;
    const ids = new Set(deletingEdges.flatMap((edge) => edge.data?.ruleId ? [edge.data.ruleId] : []));
    await removeRules([...ids]);
    return false;
  }, [pendingConnection, removeRules]);

  const draftRule = pendingConnection?.draft;
  const draftSource = draftRule ? visibleNodes.find((node) => node.id === pendingConnection.source) : null;
  const draftTarget = draftRule ? outbounds.data?.find((item) => item.id === draftRule.outbound_id) : null;
  const closeInspector = () => {
    if (working) return;
    setSelectedNodeId('');
    setSelectedRuleId(null);
    setSelectedSourceNodeId('');
    if (pendingConnection) {
      setPendingConnection(null);
      setCanvasStatus('');
    }
  };

  if (loading) return <LoadingBlock />;

  return (
    <div className="topology-page">
      <header className="topology-workspace-header">
        <div className="topology-workspace-heading">
          <div className="topology-workspace-title">
            <h1>{text('链路画布')}</h1>
            <span>{stats.inbounds} {text('入站')}</span>
            <span>{stats.clients} {text('客户端')}</span>
            <span>{stats.outbounds} {text('出站')}</span>
            <span>{stats.routingEdges} {text('路由')}</span>
          </div>
          <p>{text('拖动连接点创建和调整路由，选择节点或连线后在右侧编辑。')}</p>
        </div>
        <div className="topology-workspace-header-actions">
          <div className="topology-header-live">
            <span className="topology-header-rate"><Activity className="h-4 w-4" />{topologyRateLabel(snapshot?.total.realtime, text, trafficSnapshot.isError)}</span>
            <CoreLiveStatus label="Xray" status={xrayStatus.data?.service_status || xrayStatus.data?.status} connections={xrayStatus.data?.active_connections} />
            <CoreLiveStatus label="sing-box" status={singboxStatus.data?.service_status || singboxStatus.data?.status} connections={singboxStatus.data?.active_connections} />
          </div>
          <details className="topology-help">
            <summary aria-label={text('链路说明')}>?</summary>
            <div className="topology-help-popover">
              <strong>{text('链路说明')}</strong>
              <div><span className="legend-line legend-line-real" />{text('实线路由：RoutingRule 入站/客户端 -> 出站')}</div>
              <div><span className="legend-line legend-line-all" />{text('全部入站：同一条规则显示在各入站上')}</div>
              <div><span className="legend-line legend-line-default" />{text('默认出站：未命中启用规则时使用核心的默认出站')}</div>
              <div><span className="legend-line legend-line-client" />{text('虚线客户端：仅表示附属/继承入站，不是真实客户端路由规则')}</div>
            </div>
          </details>
          <button className="btn secondary compact topology-layout-button" onClick={autoLayout}><RotateCcw className="h-4 w-4" />{text('自动布局')}</button>
        </div>
      </header>

      {!hasData ? (
        <EmptyState title={text('暂无链路数据')} description={text('创建入站、出站或路由规则后，将在这里看到拓扑关系。')} />
      ) : (
        <div className={clsx('topology-workbench', libraryOpen && 'has-library')}>
          {libraryOpen ? <aside className="topology-library">
            <div className="topology-library-heading"><h2>{text('资源库')}</h2><button className="icon-button" onClick={() => setLibraryOpen(false)} aria-label={text('关闭')}><X className="h-4 w-4" /></button></div>
            <label className="topology-library-search"><Search className="h-4 w-4" /><input value={libraryFilter} onChange={(event) => setLibraryFilter(event.target.value)} placeholder={text('搜索资源')} /></label>
            <div className="topology-library-list">
              {nodes.filter((node) => node.data.kind === 'inbound' || node.data.kind === 'outbound' || node.data.kind === 'client').filter((node) => (node.data.title + ' ' + (node.data.subtitle || '')).toLowerCase().includes(libraryFilter.toLowerCase())).map((node) => <div key={node.id} className="topology-library-item" draggable onDragStart={(event) => { event.dataTransfer.setData('application/migate-node', node.id); event.dataTransfer.effectAllowed = 'move'; }}><GripVertical className="h-4 w-4" /><span><b>{node.data.title}</b><small>{node.data.subtitle || text(node.data.kind)}</small></span></div>)}
            </div>
            <div className="topology-template-section"><h3>{text('路由模板')}</h3>{routeTemplates.length ? routeTemplates.map((template) => <div key={template.name} className="topology-template-row"><button disabled={working || !!pendingConnection || !templateSource || templateSource.data.kind === 'outbound'} onClick={() => createRuleFromTemplate(template)}>{template.name}<small>{template.outbound_tag}</small></button><button className="icon-button" onClick={() => removeTemplate(template.name)} aria-label={text('删除模板')}><X className="h-3 w-3" /></button></div>) : <p>{text('从已有路由保存模板。')}</p>}</div>
          </aside> : null}

          <Card className="topology-canvas-card">
            <div className="topology-canvas-toolbar">
              <div className={clsx('topology-connect-guide', connectingSourceId && 'is-active')}>
                <span className="topology-connect-guide-source">{text(connectingSourceId ? '正在创建路由' : '拖动连接点创建路由')}</span>
                {connectingSourceId ? <><span>{text('请选择高亮的出站节点')}</span><ArrowRight className="h-4 w-4" /></> : null}
              </div>
              <span role="status" className={canvasStatus ? 'topology-sync-status' : 'topology-sync-status topology-sync-ready'}><span />{canvasStatus || text('画布位置自动保存')}</span>
            </div>
            <ReactFlow
              nodes={interactiveNodes}
              edges={visibleEdges}
              nodeTypes={nodeTypes}
              onInit={setReactFlow}
              onNodesChange={onNodesChange}
              onEdgesChange={onEdgesChange}
              nodesDraggable
              nodesConnectable={!working && !pendingConnection}
              edgesReconnectable={!working && !pendingConnection}
              selectionOnDrag
              selectionKeyCode="Shift"
              elementsSelectable={true}
              isValidConnection={canConnect}
              onConnectStart={(_, state) => {
                if (state.handleType !== 'source' || !state.nodeId) return;
                setConnectingSourceId(state.nodeId);
              }}
              onConnect={createConnection}
              onConnectEnd={(_, state) => {
                setConnectingSourceId('');
                if (state.toHandle && state.isValid === false) setCanvasStatus(text('当前来源与目标出站不兼容'));
              }}
              onReconnect={reconnect}
              onReconnectEnd={() => setConnectingSourceId('')}
              onBeforeDelete={onBeforeDelete}
              onNodeClick={(_, node) => {
                if (pendingConnection || working) return;
                setRevisionOpen(false);
                setSelectedNodeId(node.id);
                setSelectedRuleId(null);
                setSelectedSourceNodeId('');
              }}
              onEdgeClick={(_, edge) => {
                if (pendingConnection || working) return;
                setRevisionOpen(false);
                if (edge.data?.ruleId) { setSelectedRuleId(edge.data.ruleId); setSelectedSourceNodeId(edge.source); setSelectedNodeId(''); }
                else { closeInspector(); setCanvasStatus(text(edge.data?.kind === 'client-inherits' ? '客户端归属入站' : '默认出站')); }
              }}
              onPaneClick={() => { if (!pendingConnection && !working) closeInspector(); }}
              onDragOver={(event) => { event.preventDefault(); event.dataTransfer.dropEffect = 'move'; }}
              onDrop={saveDroppedNodePosition}
              onNodeDragStop={(_, __, movedNodes) => persistNodePositions(nodes.map((node) => movedNodes.find((moved) => moved.id === node.id) || node))}
              fitView
              fitViewOptions={{ padding: 0.2 }}
              minZoom={0.25}
              maxZoom={1.4}
            >
              <Background variant={BackgroundVariant.Dots} gap={18} size={1} />
              <MiniMap pannable zoomable nodeStrokeWidth={3} nodeColor={miniMapNodeColor} />
              <Controls showInteractive={false} />
            </ReactFlow>
            <div className="topology-bottom-toolbar">
              <div className="topology-bottom-toolbar-group">
                <button className={clsx('topology-tool-button', libraryOpen && 'is-active')} onClick={() => setLibraryOpen((open) => !open)}><Library className="h-4 w-4" />{text('资源库')}</button>
                <button className="topology-tool-button" onClick={() => setShowClients((show) => !show)}><Users className="h-4 w-4" />{text(showClients ? '折叠客户端' : '展开客户端')}</button>
              </div>
              <div className="topology-bottom-toolbar-group topology-history-actions">
                <button className="topology-tool-button" disabled={historyCursor < 0 || working || !!pendingConnection} onClick={() => replayHistory('undo')}><Undo2 className="h-4 w-4" />{text('撤销')}</button>
                <button className="topology-tool-button" disabled={historyCursor >= routeHistory.length - 1 || working || !!pendingConnection} onClick={() => replayHistory('redo')}><Redo2 className="h-4 w-4" />{text('重做')}</button>
                <button className={clsx('topology-tool-button', revisionOpen && 'is-active')} aria-pressed={revisionOpen} disabled={working || !!pendingConnection} onClick={() => setRevisionOpen((open) => !open)}><History className="h-4 w-4" />{text('历史')}</button>
              </div>
              {selectedResources.length > 0 ? <div className="topology-bulk-actions topology-bottom-selection"><span>{selectedResources.length} {text('项已选')}</span><button className="topology-tool-button" disabled={working || !!pendingConnection} onClick={() => void toggleNodes(selectedResources, true)}>{text('启用')}</button><button className="topology-tool-button" disabled={working || !!pendingConnection} onClick={() => void toggleNodes(selectedResources, false)}>{text('停用')}</button></div> : null}
            </div>
          </Card>

          {revisionOpen ? <RevisionHistory revisions={revisions.data || []} loading={revisions.isLoading} error={revisions.isError} text={text} /> : null}
          {(selectedNode || selectedRule || draftRule) ? <TopologyInspector
            key={draftRule ? pendingConnection.source : selectedRule?.id || selectedNode?.id}
            node={selectedNode}
            rule={draftRule || selectedRule}
            source={draftSource || sourceNode}
            target={draftTarget || selectedTarget}
            inbounds={inbounds.data || []}
            outbounds={outbounds.data || []}
            working={working}
            hidden={revisionOpen}
            trafficUnavailable={trafficSnapshot.isError}
            onClose={closeInspector}
            onPreviewTarget={(target) => { setPendingConnection((pending) => pending?.draft ? { ...pending, target: 'outbound:' + target.tag } : pending); }}
            onToggle={() => selectedNode && void toggleNodes([selectedNode], !selectedNode.data.enabled)}
            onSaveRule={(rule, target, draft) => { const next = { ...draft, outbound_id: target.id, outbound_tag: target.tag }; void saveRule(routingPayload(next), rule.id ? rule : undefined); }}
            onDeleteRule={() => selectedRule && void removeRules([selectedRule.id])}
            rules={selectedSourceRules}
            onMoveRule={(from, to) => { const before = (routingRules.data || []).map((rule) => rule.id); reorderRules(movedTopologyRuleIds(before, selectedSourceRules.map((rule) => rule.id), from, to), before); }}
            onCopyRule={() => selectedRule && void copyRule(selectedRule)}
            onSaveTemplate={() => selectedRule && saveTemplate(selectedRule)}
          /> : !revisionOpen && <TopologyOverviewPanel
            stats={stats}
            snapshot={snapshot}
            trafficUnavailable={trafficSnapshot.isError}
            xrayStatus={xrayStatus.data}
            singboxStatus={singboxStatus.data}
            text={text}
          />}
        </div>
      )}
    </div>
  );

}

function TopologyOverviewPanel({ stats, snapshot, trafficUnavailable, xrayStatus, singboxStatus, text }: {
  stats: ReturnType<typeof topologyStats>;
  snapshot: TrafficV2Snapshot | null | undefined;
  trafficUnavailable: boolean;
  xrayStatus: { service_status?: string; status?: string; active_connections?: number } | undefined;
  singboxStatus: { service_status?: string; status?: string; active_connections?: number } | undefined;
  text: (value: string) => string;
}) {
  return <aside className="topology-inspector topology-overview-panel">
    <div className="topology-inspector-header"><div><div className="topology-inspector-kicker">{text('画布')}</div><h2>{text('链路概览')}</h2></div></div>
    <div className="topology-overview-stats">
      <div><span>{text('入站')}</span><strong>{stats.inbounds}</strong></div>
      <div><span>{text('客户端')}</span><strong>{stats.clients}</strong></div>
      <div><span>{text('出站')}</span><strong>{stats.outbounds}</strong></div>
      <div><span>{text('路由')}</span><strong>{stats.routingEdges}</strong></div>
    </div>
    <section className="topology-overview-section">
      <h3>{text('实时状态')}</h3>
      <div className="topology-overview-live-row"><span>{text('总速率')}</span><strong>{topologyRateLabel(snapshot?.total?.realtime, text, trafficUnavailable)}</strong></div>
      <div className="topology-overview-live-row"><span>Xray</span><CoreLiveStatus label="" status={xrayStatus?.service_status || xrayStatus?.status} connections={xrayStatus?.active_connections} /></div>
      <div className="topology-overview-live-row"><span>sing-box</span><CoreLiveStatus label="" status={singboxStatus?.service_status || singboxStatus?.status} connections={singboxStatus?.active_connections} /></div>
    </section>
    <section className="topology-overview-section">
      <h3>{text('画布操作')}</h3>
      <p>{text('选择节点查看资源信息，选择路由线编辑匹配条件和目标出站。')}</p>
    </section>
  </aside>;
}

function TopologyInspector({ node, rule, source, target, inbounds, outbounds, working, hidden, trafficUnavailable, onClose, onPreviewTarget, onToggle, onSaveRule, onDeleteRule, rules, onMoveRule, onCopyRule, onSaveTemplate }: {
  node: Node<TopologyNodeData> | null;
  rule: RoutingRule | null;
  source: Node<TopologyNodeData> | null;
  target: Outbound | null | undefined;
  inbounds: Inbound[];
  outbounds: Outbound[];
  working: boolean;
  hidden: boolean;
  trafficUnavailable: boolean;
  onClose: () => void;
  onPreviewTarget: (target: Outbound) => void;
  onToggle: () => void;
  onSaveRule: (rule: RoutingRule, target: Outbound, draft: RoutingRule) => void;
  onDeleteRule: () => void;
  rules: RoutingRule[];
  onMoveRule: (from: number, to: number) => void;
  onCopyRule: () => void;
  onSaveTemplate: () => void;
}) {
  const { text } = useI18n();
  const [edit, setEdit] = useState<{ base: RoutingRule; draft: RoutingRule }>();
  const [draggedRuleId, setDraggedRuleId] = useState<number | null>(null);
  const draft = rule && edit && sameRule(rule, edit.base) ? edit.draft : rule;
  const setDraft = (draft: RoutingRule) => { if (rule) setEdit({ base: rule, draft }); };
  const compatibleTargets = rule ? outbounds.filter((item) => item.tag !== 'migate-system-direct' && !targetCompatibility(rule, item, inbounds)) : [];
  const selectedOutbound = compatibleTargets.find((item) => item.id === Number(draft?.outbound_id || 0));
  const creating = rule?.id === 0;
  const hasChanges = !!draft && !!rule && !sameRule(draft, rule);

  if (rule && draft) {
    return <aside className="topology-inspector" hidden={hidden}>
      <div className="topology-inspector-header"><div><div className="topology-inspector-kicker">{creating ? text('待保存路由') : text('路由规则') + ' #' + rule.id}</div><h2>{text(creating ? '新建链路' : '编辑链路')}</h2></div><button className="icon-button" onClick={onClose} aria-label={text('关闭')}><X className="h-4 w-4" /></button></div>
      <div className="topology-inspector-path"><span>{isGlobalRule(rule) ? text('全部入站') : source?.data.title || text('来源')}</span><span>→</span><strong>{selectedOutbound?.remark || selectedOutbound?.tag || target?.tag || text('目标')}</strong></div>
      {source?.data.missing ? <div className="topology-inspector-note">{text('来源已缺失，请先重连到有效来源。')}</div> : null}
      <label className="topology-inspector-toggle"><input type="checkbox" checked={draft.enabled !== false} onChange={(event) => setDraft({ ...draft, enabled: event.target.checked })} /> {text('启用路由')}</label>
      <Field label={text('目标出站')}>
        <select disabled={working} value={Number(draft.outbound_id || 0)} onChange={(event) => {
          const next = compatibleTargets.find((item) => item.id === Number(event.target.value));
          if (next) {
            setDraft({ ...draft, outbound_id: next.id, outbound_tag: next.tag });
            if (creating) onPreviewTarget(next);
          }
        }}>
          {!selectedOutbound ? <option value={Number(draft.outbound_id || 0)} disabled>{draft.outbound_tag || text('请选择目标出站')}</option> : null}
          {compatibleTargets.map((outbound) => <option key={outbound.id} value={outbound.id}>{outbound.remark || outbound.tag} · {outbound.protocol}</option>)}
        </select>
      </Field>
      <Field label={text('域名匹配')} help={text('逗号或换行分隔，留空表示不设置域名条件。')}><textarea rows={3} value={draft.domain || ''} onChange={(event) => setDraft({ ...draft, domain: event.target.value })} /></Field>
      <Field label={text('IP 匹配')} help={text('支持 CIDR、单 IP 和 geoip 标签。')}><textarea rows={3} value={draft.ip || ''} onChange={(event) => setDraft({ ...draft, ip: event.target.value })} /></Field>
      <Field label={text('协议匹配')}><input value={draft.protocol || ''} onChange={(event) => setDraft({ ...draft, protocol: event.target.value })} placeholder="dns, bittorrent" /></Field>
      <div className="topology-inspector-note">{text('规则集条件暂未接入双核心配置生成。')}</div>
      <div className="topology-inspector-actions">
        {creating ? <button className="btn secondary" disabled={working} onClick={onClose}>{text('取消')}</button> : <>
          <button className="btn danger" disabled={working} onClick={onDeleteRule}><Trash2 className="h-4 w-4" />{text('删除')}</button>
          <button className="btn secondary" onClick={onCopyRule}><Copy className="h-4 w-4" />{text('复制')}</button>
        </>}
        <SpinnerButton className="btn primary" loading={working} disabled={(!creating && !hasChanges) || !selectedOutbound || !!source?.data.missing || (creating && !source)} onClick={() => selectedOutbound && onSaveRule(rule, selectedOutbound, draft)}><Check className="h-4 w-4" />{text('保存路由')}</SpinnerButton>
      </div>
      {!creating ? <button className="btn secondary" onClick={onSaveTemplate}>{text('保存为模板')}</button> : null}
    </aside>;
  }

  if (!node) return null;
  const canToggle = ['inbound', 'client', 'outbound'].includes(node.data.kind);
  return <aside className="topology-inspector" hidden={hidden}>
    <div className="topology-inspector-header"><div><div className="topology-inspector-kicker">{text(node.data.kind)}</div><h2>{node.data.title}</h2></div><button className="icon-button" onClick={onClose} aria-label={text('关闭')}><X className="h-4 w-4" /></button></div>
    {node.data.subtitle ? <div className="topology-inspector-subtitle">{node.data.subtitle}</div> : null}
    <StatusBadge enabled={node.data.enabled}>{node.data.missing ? text('缺失') : undefined}</StatusBadge>
    <dl className="topology-inspector-meta">
      {node.data.meta.map((item) => <div key={item.label}><dt>{text(item.label)}</dt><dd>{text(item.value)}</dd></div>)}
      {(node.data.kind === 'inbound' || node.data.kind === 'client') ? <div><dt>{text('实时速率')}</dt><dd>{topologyRateLabel(node.data.realtime, text, trafficUnavailable)}</dd></div> : null}
    </dl>
    {canToggle ? <button className="btn secondary topology-inspector-toggle-action" disabled={working} onClick={onToggle}><Power className="h-4 w-4" />{text(node.data.enabled ? '停用资源' : '启用资源')}</button> : null}
    {(node.data.kind === 'inbound' || node.data.kind === 'client') && rules.length > 0 ? <div className="topology-rule-order">
      <h3>{text('路由优先级')}</h3>
      {rules.map((item, index) => <div key={item.id} draggable={!working}
        onDragStart={(event) => {
          setDraggedRuleId(item.id);
          event.dataTransfer.setData('text/plain', String(item.id));
          event.dataTransfer.effectAllowed = 'move';
        }}
        onDragEnd={() => setDraggedRuleId(null)}
        onDragOver={(event) => { if (draggedRuleId !== null) event.preventDefault(); }}
        onDrop={(event) => {
          event.preventDefault();
          const from = rules.findIndex((rule) => rule.id === draggedRuleId);
          if (!working && from >= 0) onMoveRule(from, index);
          setDraggedRuleId(null);
        }}
      >
        <span>{index + 1}</span><b>{item.domain || item.ip || item.protocol || text('全部流量')}</b><small>{item.outbound_tag}</small>
        <button className="icon-button" disabled={working || index === 0} onClick={() => onMoveRule(index, index - 1)} aria-label={text('上移')}><Undo2 className="h-3 w-3" /></button>
        <button className="icon-button" disabled={working || index === rules.length - 1} onClick={() => onMoveRule(index, index + 1)} aria-label={text('下移')}><Redo2 className="h-3 w-3" /></button>
      </div>)}
    </div> : null}
    {node.data.kind === 'missing-inbound' || node.data.kind === 'missing-outbound' || node.data.kind === 'missing-client' ? <div className="topology-inspector-note">{text('请到对应资源页面修复缺失引用。')}</div> : null}
  </aside>;
}

function routingSourceFromNode(node: Node<TopologyNodeData>, inbounds: Inbound[]) {
  if (node.data.kind === 'inbound' && node.data.inboundId) {
    const inbound = inbounds.find((item) => item.id === node.data.inboundId);
    return inbound ? { inbound, inboundId: inbound.id, inboundTag: generatedInboundTag(inbound), clientId: 0, clientEmail: '' } : null;
  }
  if (node.data.kind === 'client' && node.data.inboundId && node.data.clientId) {
    const inbound = inbounds.find((item) => item.id === node.data.inboundId);
    const client = inbound?.clients?.find((item) => item.id === node.data.clientId);
    return inbound && client ? { inbound, inboundId: inbound.id, inboundTag: generatedInboundTag(inbound), clientId: client.id, clientEmail: client.email } : null;
  }
  return null;
}

function routeSourceFields(source: NonNullable<ReturnType<typeof routingSourceFromNode>>) {
  return { inbound_id: source.inboundId, inbound_tag: source.inboundTag, client_id: source.clientId, client_email: source.clientEmail };
}

function targetCompatibility(rule: RoutingRule, target: Outbound, inbounds: Inbound[]) {
  return outboundDisabledReason(target, requiredRouteCores(inbounds, rule.inbound_id || 0, rule.inbound_tag?.trim() || '', rule.client_id || 0));
}

function sameRule(actual: RoutingRule | undefined, expected: RoutingRule, inbounds?: Inbound[]) {
  if (actual?.id !== expected.id) return false;
  const lookup = inbounds && buildInboundTagLookup(inbounds);
  const comparable = (rule: RoutingRule) => {
    const inboundId = rule.inbound_id || lookup?.get(rule.inbound_tag?.trim() || '')?.id;
    return routingPayload({
      ...rule,
      inbound_id: inboundId,
      inbound_tag: inboundId ? '' : rule.inbound_tag?.trim(),
      outbound_tag: rule.outbound_id ? '' : rule.outbound_tag,
      client_email: rule.client_id ? '' : rule.client_email,
    });
  };
  return JSON.stringify(comparable(actual)) === JSON.stringify(comparable(expected));
}

function isGlobalRule(rule: RoutingRule) {
  return !rule.inbound_id && !rule.inbound_tag?.trim() && !rule.client_id;
}

function sameOrder(rules: RoutingRule[], ids: number[]) {
  return rules.length === ids.length && rules.every((rule, index) => rule.id === ids[index]);
}

function topologyStorageKey(kind: string) {
  const key = 'migate-topology-' + kind + '-v1';
  const panel = basePath();
  return panel ? key + ':' + panel : key;
}

function readRouteTemplates(): RouteTemplate[] {
  try {
    const value = JSON.parse(window.localStorage.getItem(topologyStorageKey('route-templates')) || '[]');
    return Array.isArray(value) ? value.filter((item) => item && typeof item.name === 'string' && Number(item.outbound_id) > 0) : [];
  } catch {
    return [];
  }
}

function writeRouteTemplates(templates: RouteTemplate[]) {
  try {
    window.localStorage.setItem(topologyStorageKey('route-templates'), JSON.stringify(templates));
    return true;
  } catch {
    return false;
  }
}

export function topologyRateLabel(sample: TrafficV2Realtime | undefined, text: (value: string) => string, unavailable = false) {
  if (unavailable) return trafficStatusLabel('unavailable', text);
  return sample?.status === 'ok' ? realtimeRateLabel(sample.rate_up, sample.rate_down) : trafficStatusLabel(sample?.status, text);
}

export function ruleMatchesSource(rule: RoutingRule, source: NonNullable<ReturnType<typeof routingSourceFromNode>>) {
  if (Number(rule.client_id || 0) !== source.clientId) return false;
  if (rule.inbound_id) return rule.inbound_id === source.inboundId;
  const tag = rule.inbound_tag?.trim();
  return tag ? tag === source.inboundTag || tag === source.inbound.remark?.trim() : source.clientId > 0;
}

function readNodePositions(key: string): Record<string, { x: number; y: number }> {
  try {
    const value = JSON.parse(window.localStorage.getItem(key) || '{}');
    if (!value || typeof value !== 'object') return {};
    return Object.fromEntries(Object.entries(value).filter(([, position]) => {
      const point = position as { x?: unknown; y?: unknown };
      return Number.isFinite(point?.x) && Number.isFinite(point?.y);
    })) as Record<string, { x: number; y: number }>;
  } catch {
    return {};
  }
}

function TopologyNode({ data, isConnectable }: NodeProps<Node<TopologyNodeData>>) {
  const { text } = useI18n();
  const Icon = data.kind === 'inbound' ? Shield : data.kind === 'client' ? Users : data.kind === 'missing-inbound' || data.kind === 'missing-client' || data.kind === 'missing-outbound' ? AlertTriangle : Boxes;
  return (
    <div className={clsx('topology-node', `topology-node-${data.kind}`, !data.enabled && 'topology-node-disabled', data.missing && 'topology-node-missing')}>
      <Handle type="target" position={Position.Left} className="topology-handle topology-handle-target" aria-label={text('接收路由连接')} isConnectable={isConnectable && data.kind === 'outbound'} />
      <Handle type="source" position={Position.Right} className="topology-handle topology-handle-source" aria-label={text('拖动创建路由')} isConnectable={isConnectable && (data.kind === 'inbound' || data.kind === 'client')} />
      <div className="topology-node-header">
        <div className="topology-node-icon"><Icon className="h-4 w-4" /></div>
        <div className="min-w-0 flex-1">
          <div className="topology-node-title">{data.title}</div>
          {data.subtitle ? <div className="topology-node-subtitle">{data.subtitle}</div> : null}
        </div>
        <StatusBadge enabled={data.enabled}>{data.missing ? text('缺失') : undefined}</StatusBadge>
      </div>
      <div className="topology-node-meta">
        {data.meta.slice(0, 2).map((item) => (
          <div key={item.label} className="topology-node-meta-row">
            <span>{text(item.label)}</span>
            <b>{text(item.value)}</b>
          </div>
        ))}
      </div>
      {(data.kind === 'inbound' || data.kind === 'client') ? <div className="topology-node-activity"><span><Activity className="h-3 w-3" />{topologyRateLabel(data.realtime, text, data.trafficUnavailable)}</span></div> : null}
    </div>
  );
}

function CoreLiveStatus({ label, status, connections }: { label: string; status?: string; connections?: number }) {
  const healthy = status === 'running' || status === 'active';
  return <span className={clsx('topology-core-live', healthy ? 'is-running' : 'is-stopped')}><i />{label} {status || 'unknown'}{Number.isFinite(connections) ? ' · ' + connections + ' conn' : ''}</span>;
}

function RevisionHistory({ revisions, loading, error, text }: { revisions: ConfigRevision[]; loading: boolean; error: boolean; text: (value: string) => string }) {
  const [selected, setSelected] = useState<number | null>(null);
  const current = revisions.find((revision) => revision.id === selected);
  const previous = current ? revisions.find((revision) => revision.id < current.id) : undefined;
  return <Card className="topology-revision-panel">
    <div className="topology-revision-heading"><h2>{text('配置历史')}</h2><span>{text('最近六次核心配置变更')}</span></div>
    {loading ? <div className="topology-inspector-note">{text('正在读取配置历史')}</div> : null}
    {error ? <div className="topology-inspector-note">{text('配置历史读取失败')}</div> : null}
    {!loading && !error && !revisions.length ? <div className="topology-inspector-note">{text('暂无配置修订记录')}</div> : null}
    {revisions.slice(0, 6).map((revision) => <button key={revision.id} className={clsx('topology-revision-item', selected === revision.id && 'is-selected')} onClick={() => setSelected(selected === revision.id ? null : revision.id)}><b>#{revision.id}</b><span>{revision.reason || revision.source}</span><small>{revision.status} · {revision.created_at}</small></button>)}
    {current ? <div className="topology-revision-diff"><strong>{text('与上一版本对比')}</strong>{(current.cores || []).map((core) => {
      const before = previous?.cores?.find((item) => item.core === core.core);
      const comparable = !!before?.generated_hash && !!core.generated_hash;
      const changed = comparable && before.generated_hash !== core.generated_hash;
      return <div key={core.core}><b>{core.core}</b><span>{text(changed ? '配置哈希已变化' : comparable ? '配置哈希未变化' : '没有可比较的前序版本')}</span><small>{core.apply_status} · {core.verify_status}</small></div>;
    })}</div> : null}
  </Card>;
}

export function shouldUseLightweightLayout(nodes: Array<Node<TopologyNodeData>>, edges: Array<Edge<TopologyEdgeData>>) {
  return nodes.length <= lightweightLayoutNodeLimit && edges.length <= lightweightLayoutEdgeLimit;
}

export function applyLightweightLayout(nodes: Array<Node<TopologyNodeData>>, edges: Array<Edge<TopologyEdgeData>>) {
  const byId = new Map(nodes.map((node) => [node.id, node]));
  const inboundIds = nodes.filter((node) => node.data.kind === 'inbound' || node.data.kind === 'missing-inbound').map((node) => node.id);
  const clientIds = nodes.filter((node) => node.data.kind === 'client' || node.data.kind === 'missing-client').map((node) => node.id);
  const outboundIds = nodes.filter((node) => node.data.kind === 'outbound' || node.data.kind === 'missing-outbound').map((node) => node.id);
  const positioned = new Map<string, { x: number; y: number }>();
  placeColumn(orderByConnectivity(inboundIds, edges), 0, positioned, byId);
  placeColumn(orderByConnectivity(clientIds, edges), 380, positioned, byId);
  placeColumn(orderByConnectivity(outboundIds, edges), 760, positioned, byId);
  const remaining = nodes.filter((node) => !positioned.has(node.id)).map((node) => node.id);
  placeColumn(remaining, clientIds.length ? 380 : 0, positioned, byId);
  return nodes.map((node) => ({ ...node, position: positioned.get(node.id) || node.position }));
}

export function mergeTopologyNodes(
  current: Array<Node<TopologyNodeData>>,
  next: Array<Node<TopologyNodeData>>,
  positions: Record<string, { x: number; y: number }>,
  reset = false,
) {
  const currentById = new Map(current.map((node) => [node.id, node]));
  return next.map((node) => {
    const existing = currentById.get(node.id);
    if (!existing) return { ...node, position: positions[node.id] || node.position };
    return {
      ...node,
      position: reset ? node.position : existing.position,
      selected: existing.selected,
      dragging: existing.dragging,
    };
  });
}

function orderByConnectivity(ids: string[], edges: Array<Edge<TopologyEdgeData>>) {
  const score = new Map(ids.map((id) => [id, 0]));
  for (const edge of edges) {
    if (score.has(edge.source)) score.set(edge.source, (score.get(edge.source) || 0) + 1);
    if (score.has(edge.target)) score.set(edge.target, (score.get(edge.target) || 0) + 1);
  }
  return [...ids].sort((a, b) => (score.get(b) || 0) - (score.get(a) || 0) || a.localeCompare(b));
}

function placeColumn(ids: string[], x: number, positioned: Map<string, { x: number; y: number }>, byId: Map<string, Node<TopologyNodeData>>) {
  const gap = 34;
  let y = 0;
  for (const id of ids) {
    const node = byId.get(id);
    if (!node) continue;
    positioned.set(id, { x, y });
    y += (node.data.kind === 'client' ? clientNodeHeight : nodeHeight) + gap;
  }
}

function withEdgeDefaults(edge: Edge<TopologyEdgeData>): Edge<TopologyEdgeData> {
  const clientEdge = edge.data?.kind === 'client-inherits';
  const defaultEdge = edge.data?.kind === 'default-direct';
  const missingEdge = edge.data?.missingTarget || edge.data?.invalidTarget;
  const pendingEdge = edge.data?.pending;
  const enabledEdge = edge.data?.enabled !== false;
  const stroke = pendingEdge ? '#d97706' : missingEdge ? '#dc2626' : defaultEdge ? '#64748b' : enabledEdge ? '#0f766e' : '#64748b';
  return {
    ...edge,
    style: {
      ...edge.style,
      stroke,
      strokeWidth: pendingEdge || missingEdge ? 3.6 : clientEdge || defaultEdge ? 2.6 : 3.4,
      opacity: defaultEdge ? (enabledEdge ? 0.62 : 0.36) : enabledEdge ? 0.94 : 0.58,
      strokeDasharray: pendingEdge ? '7 5' : edge.style?.strokeDasharray,
    },
    markerEnd: clientEdge || defaultEdge ? undefined : {
      type: MarkerType.ArrowClosed,
      width: 24,
      height: 24,
      color: stroke,
    },
    className: clsx(
      edge.className,
      clientEdge && 'topology-edge-client',
      defaultEdge && 'topology-edge-default',
      edge.data?.kind === 'all-inbounds-routing' && 'topology-edge-all',
      missingEdge && !pendingEdge && 'topology-edge-missing',
      edge.data?.enabled === false && 'topology-edge-disabled',
    ),
  };
}

function topologyStats(nodes: Array<Node<TopologyNodeData>>, edges: Array<Edge<TopologyEdgeData>>) {
  return {
    inbounds: nodes.filter((node) => node.data.kind === 'inbound').length,
    disabledInbounds: nodes.filter((node) => node.data.kind === 'inbound' && !node.data.enabled).length,
    clients: nodes.filter((node) => node.data.kind === 'client').length,
    outbounds: nodes.filter((node) => node.data.kind === 'outbound').length,
    missingOutbounds: nodes.filter((node) => node.data.kind === 'missing-outbound').length,
    routingEdges: edges.filter((edge) => edge.data?.kind === 'routing' || edge.data?.kind === 'all-inbounds-routing' || edge.data?.kind === 'client-routing').length,
    disabledRoutes: edges.filter((edge) => (edge.data?.kind === 'routing' || edge.data?.kind === 'all-inbounds-routing' || edge.data?.kind === 'client-routing') && !edge.data.enabled).length,
  };
}

function miniMapNodeColor(node: Node<TopologyNodeData>) {
  if (node.data.kind === 'missing-inbound') return '#dc2626';
  if (node.data.kind === 'missing-outbound') return '#dc2626';
  if (!node.data.enabled) return '#94a3b8';
  if (node.data.kind === 'inbound') return '#0f766e';
  if (node.data.kind === 'client') return '#2563eb';
  return '#b45309';
}

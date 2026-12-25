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
  type NodeChange,
  type NodeProps,
  useEdgesState,
  useNodesState,
} from '@xyflow/react';
import { Activity, AlertTriangle, ArrowRight, Boxes, Check, Copy, Edit2, FolderKanban, Gauge, GripVertical, History, Library, Lock, Plus, Power, Redo2, RotateCcw, Search, Shield, Trash2, Undo2, Unlock, Upload, UserPlus, Users, X } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import clsx from 'clsx';
import { ApiError, basePath, getAPIErrorMessage } from '../api/client';
import { api } from '../api/endpoints';
import type { Client, ConfigRevision, ConfigValidation, Inbound, Outbound, RoutingRule, TrafficV2Realtime, TrafficV2Snapshot } from '../api/types';
import { Card, EmptyState, Field, LoadingBlock, SpinnerButton, StatusBadge, useConfirm, useToast } from '../components/ui';
import { inboundCore, outboundSupportedCores, outboundSupportsCore } from '../lib/cores';
import { showCoreApplyWarning } from '../lib/coreApply';
import { useI18n } from '../lib/i18n';
import { refetchTopologyDependencies, refreshTopologyWriteDependencies } from '../lib/queryInvalidation';
import { generatedInboundTag } from '../lib/routing';
import { realtimeRateLabel, trafficStatusLabel } from './OverviewPage';
import { outboundDisabledReason, requiredRouteCores, routingPayload } from './RoutingPage';
import { movedTopologyRuleIds, replaceHistoryRuleId, type RouteHistoryEntry } from './topologyHistory';
import { buildInboundTagLookup, buildTopologyGraph, hasTrafficConditions, withTopologyTraffic, type TopologyEdgeData, type TopologyNodeData } from './topologyGraph';
import { ClientModal, InboundModal } from './InboundsPageForms';
import { applyInboundCapabilitiesFromAPI, createDefaultInbound, generatedProtocolCredential } from './InboundsPage';
import { OutboundImportModal, OutboundModal } from './OutboundsPage';
import { simulateRoute, type RouteSimulationResult } from './topologySimulation';
import { chooseStrategyOutbound, strategyHealthLabel, type OutboundHealth, type StrategyDraft, type StrategyMode } from './topologyStrategy';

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
type CanvasGroup = { id: string; name: string; nodeIds: string[]; collapsed: boolean; color: string };
type CanvasViewSnapshot = { name: string; positions: Record<string, { x: number; y: number }>; showClients: boolean; coreFilter: string; healthFilter: string; typeFilter: string; activityFilter: string };
type SceneTemplate = { name: string; rules: Array<Pick<RoutingRule, 'domain' | 'ip' | 'protocol' | 'rule_set' | 'outbound_id' | 'outbound_tag' | 'enabled'>> };
type LayoutDensity = 'compact' | 'comfortable' | 'spacious';
type CanvasContextMenu = { x: number; y: number; kind: 'node' | 'edge'; nodeId?: string; ruleId?: number };
const contextMenuWidth = 176;
const contextMenuHeight = 220;

export default function TopologyPage() {
  const { text } = useI18n();
  const { showToast } = useToast();
  const confirm = useConfirm();
  const queryClient = useQueryClient();
  const inbounds = useQuery({ queryKey: ['inbounds'], queryFn: api.inbounds, staleTime: 30_000 });
  const outbounds = useQuery({ queryKey: ['outbounds'], queryFn: api.outbounds, staleTime: 30_000 });
  const routingRules = useQuery({ queryKey: ['routing-rules'], queryFn: api.routingRules, staleTime: 30_000 });
  const inboundCapabilities = useQuery({ queryKey: ['inbound-capabilities'], queryFn: api.inboundCapabilities, staleTime: 10 * 60_000 });
  const outboundCapabilities = useQuery({ queryKey: ['outbound-capabilities'], queryFn: api.outboundCapabilities, staleTime: 10 * 60_000 });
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
  const [editingInbound, setEditingInbound] = useState<Inbound | null>(null);
  const [editingClient, setEditingClient] = useState<{ inbound: Inbound; client?: Client; copyFrom?: Client } | null>(null);
  const [editingOutbound, setEditingOutbound] = useState<Outbound | null>(null);
  const [outboundImportOpen, setOutboundImportOpen] = useState(false);
  const [pingResult, setPingResult] = useState<{ outboundId: number; label: string } | null>(null);
  const [validation, setValidation] = useState<{ xray?: ConfigValidation; singbox?: ConfigValidation } | null>(null);
  const [validationErrors, setValidationErrors] = useState<{ xray?: string; singbox?: string }>({});
  const [validationRunning, setValidationRunning] = useState(false);
  const [validationOpen, setValidationOpen] = useState(false);
  const [simulatorOpen, setSimulatorOpen] = useState(false);
  const [simulation, setSimulation] = useState<RouteSimulationResult | null>(null);
  const [simulatorSourceId, setSimulatorSourceId] = useState('');
  const [simulatorDomain, setSimulatorDomain] = useState('');
  const [simulatorIP, setSimulatorIP] = useState('');
  const [simulatorProtocol, setSimulatorProtocol] = useState('tcp');
  const [searchQuery, setSearchQuery] = useState('');
  const [coreFilter, setCoreFilter] = useState<'all' | 'xray' | 'sing-box'>('all');
  const [healthFilter, setHealthFilter] = useState<'all' | 'issues'>('all');
  const [typeFilter, setTypeFilter] = useState<'all' | 'inbound' | 'client' | 'outbound'>('all');
  const [activityFilter, setActivityFilter] = useState<'all' | 'active'>('all');
  const [focusNodeId, setFocusNodeId] = useState('');
  const [focusRuleId, setFocusRuleId] = useState<number | null>(null);
  const [layoutDensity, setLayoutDensity] = useState<LayoutDensity>(() => readLayoutDensity());
  const [contextMenu, setContextMenu] = useState<CanvasContextMenu | null>(null);
  const [canvasMode, setCanvasMode] = useState<'topology' | 'rules'>('topology');
  const [strategyOpen, setStrategyOpen] = useState(false);
  const [strategy, setStrategy] = useState<StrategyDraft>(() => readStrategyDraft());
  const [canvasGroups, setCanvasGroups] = useState<CanvasGroup[]>(() => readCanvasGroups());
  const [viewSnapshots, setViewSnapshots] = useState<CanvasViewSnapshot[]>(() => readViewSnapshots());
  const [lockedNodeIds, setLockedNodeIds] = useState<Set<string>>(() => new Set(readLockedNodeIds()));
  const [sceneTemplates, setSceneTemplates] = useState<SceneTemplate[]>(() => readSceneTemplates());
  const [scenePreview, setScenePreview] = useState<SceneTemplate | null>(null);
  const [collapsedRouteGroups, setCollapsedRouteGroups] = useState<Set<string>>(() => new Set(readCollapsedRouteGroups()));
  const [layoutHistory, setLayoutHistory] = useState<Array<{ before: Record<string, { x: number; y: number }>; after: Record<string, { x: number; y: number }> }>>([]);
  const [layoutHistoryCursor, setLayoutHistoryCursor] = useState(-1);
  const [lastHistoryKind, setLastHistoryKind] = useState<'route' | 'layout'>('route');
  const writeInProgress = useRef(false);
  const initializedLayout = useRef(false);
  const searchInputRef = useRef<HTMLInputElement>(null);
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
    const routedClientIds = new Set(graph.edges.filter((edge) => edge.data?.kind === 'client-routing').map((edge) => edge.source));
    const issueNodeIds = new Set(graph.edges.filter((edge) => edge.data?.missingTarget || edge.data?.invalidTarget).flatMap((edge) => [edge.source, edge.target]));
    return displayNodes.filter((node) => {
      if (!showClients && node.data.kind === 'client' && !routedClientIds.has(node.id) && node.id !== pendingConnection?.source) return false;
      if (coreFilter !== 'all' && !topologyNodeSupportsCore(node, coreFilter, inbounds.data || [], outbounds.data || [])) return false;
      if (typeFilter !== 'all' && node.data.kind !== typeFilter) return false;
      if (healthFilter === 'issues' && !node.data.missing && !node.data.invalid && node.data.enabled && !issueNodeIds.has(node.id)) return false;
      if (activityFilter === 'active' && !topologyNodeHasActivity(node, displayNodes, graph.edges)) return false;
      if (canvasGroups.some((group) => group.collapsed && group.nodeIds.includes(node.id))) return false;
      return true;
    });
  }, [activityFilter, canvasGroups, coreFilter, displayNodes, graph.edges, healthFilter, inbounds.data, outbounds.data, pendingConnection?.source, showClients, typeFilter]);
  const visibleNodeIds = useMemo(() => new Set(visibleNodes.map((node) => node.id)), [visibleNodes]);
  const selectedRuleNodeIds = useMemo(() => {
    if (!selectedRuleId) return new Set<string>();
    return new Set(graph.edges.filter((edge) => edge.data?.ruleId === selectedRuleId).flatMap((edge) => [edge.source, edge.target]));
  }, [graph.edges, selectedRuleId]);
  const routeGroups = useMemo(() => {
    const groups = new Map<string, RoutingRule[]>();
    (routingRules.data || []).forEach((rule) => {
      const key = rule.outbound_tag || text('未指定出站');
      groups.set(key, [...(groups.get(key) || []), rule]);
    });
    return [...groups.entries()].map(([name, rules]) => ({ name, rules }));
  }, [routingRules.data, text]);
  const collapsedRuleIds = useMemo(() => new Set(routeGroups.filter((group) => collapsedRouteGroups.has(group.name)).flatMap((group) => group.rules.map((rule) => rule.id))), [collapsedRouteGroups, routeGroups]);
  const collapsedEdgeSummaries = useMemo(() => {
    const firstRuleByOutbound = new Map<string, number>();
    const countByOutbound = new Map<string, number>();
    for (const group of routeGroups) {
      if (!collapsedRouteGroups.has(group.name)) continue;
      countByOutbound.set(group.name, group.rules.length);
      for (const rule of group.rules) firstRuleByOutbound.set(group.name + ':' + rule.id, group.rules[0].id);
    }
    return { firstRuleByOutbound, countByOutbound };
  }, [collapsedRouteGroups, routeGroups]);
  const visibleEdges = useMemo(() => styledEdges.filter((edge) => visibleNodeIds.has(edge.source) && visibleNodeIds.has(edge.target) && (!edge.data?.ruleId || !collapsedRuleIds.has(edge.data.ruleId) || isFirstCollapsedRule(edge.data.ruleId, routeGroups, collapsedRouteGroups))).map((edge) => {
    if (!edge.data?.ruleId || !collapsedRouteGroups.size) return edge;
    const rule = routingRules.data?.find((item) => item.id === edge.data?.ruleId);
    const groupName = rule?.outbound_tag || '';
    const count = collapsedEdgeSummaries.countByOutbound.get(groupName);
    if (!count || collapsedEdgeSummaries.firstRuleByOutbound.get(groupName + ':' + rule?.id) !== rule?.id) return edge;
    return { ...edge, label: count + ' ' + text('条规则'), data: { ...edge.data, label: count + ' ' + text('条规则') } };
  }).map((edge) => ({ ...edge, selected: edge.selected || (!!selectedRuleId && edge.data?.ruleId === selectedRuleId), className: clsx(edge.className, !!focusRuleId && edge.data?.ruleId === focusRuleId && 'topology-edge-focus') })), [collapsedEdgeSummaries, collapsedRouteGroups, collapsedRuleIds, focusRuleId, routeGroups, routingRules.data, selectedRuleId, styledEdges, text, visibleNodeIds]);
  const selectedNode = nodes.find((node) => node.id === selectedNodeId) || null;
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

  const refreshCanvas = useCallback(() => refreshTopologyWriteDependencies(queryClient), [queryClient]);

  const handleNodesChange = useCallback((changes: NodeChange<Node<TopologyNodeData>>[]) => {
    const allowed = changes.filter((change) => change.type !== 'position' || !lockedNodeIds.has(change.id));
    onNodesChange(allowed);
  }, [lockedNodeIds, onNodesChange]);

  const persistGroups = useCallback((groups: CanvasGroup[]) => {
    setCanvasGroups(groups);
    writeCanvasGroups(groups);
  }, []);

  const createCanvasGroup = useCallback(() => {
    const nodeIds = selectedResources.map((node) => node.id);
    if (!nodeIds.length) {
      showToast(text('请先选择要分组的节点'), 'info');
      return;
    }
    const name = window.prompt(text('分组名称'), text('新分组'))?.trim();
    if (!name) return;
    const next = [...canvasGroups, { id: 'group-' + Date.now(), name, nodeIds, collapsed: false, color: '#0f766e' }];
    persistGroups(next);
  }, [canvasGroups, persistGroups, selectedResources, showToast, text]);

  const toggleCanvasGroup = useCallback((id: string) => {
    persistGroups(canvasGroups.map((group) => group.id === id ? { ...group, collapsed: !group.collapsed } : group));
  }, [canvasGroups, persistGroups]);

  const removeCanvasGroup = useCallback((id: string) => {
    persistGroups(canvasGroups.filter((group) => group.id !== id));
  }, [canvasGroups, persistGroups]);

  const toggleLockedSelection = useCallback(() => {
    const ids = selectedResources.map((node) => node.id);
    if (!ids.length) return;
    const allLocked = ids.every((id) => lockedNodeIds.has(id));
    const next = new Set(lockedNodeIds);
    ids.forEach((id) => allLocked ? next.delete(id) : next.add(id));
    setLockedNodeIds(next);
    writeLockedNodeIds([...next]);
  }, [lockedNodeIds, selectedResources]);

  const saveViewSnapshot = useCallback(() => {
    const name = window.prompt(text('视图名称'), text('新视图'))?.trim();
    if (!name) return;
    const snapshot: CanvasViewSnapshot = {
      name,
      positions: Object.fromEntries(nodes.map((node) => [node.id, node.position])),
      showClients,
      coreFilter,
      healthFilter,
      typeFilter,
      activityFilter,
    };
    const next = [...viewSnapshots.filter((item) => item.name !== name), snapshot];
    setViewSnapshots(next);
    writeViewSnapshots(next);
    showToast(text('视图已保存'), 'success');
  }, [activityFilter, coreFilter, healthFilter, nodes, showClients, showToast, text, typeFilter, viewSnapshots]);

  const saveSceneTemplate = useCallback(() => {
    if (!selectedSourceRules.length) {
      showToast(text('请先选择包含路由的入站或客户端节点'), 'info');
      return;
    }
    const name = window.prompt(text('场景模板名称'), text('新场景'))?.trim();
    if (!name) return;
    const template: SceneTemplate = { name, rules: selectedSourceRules.map((rule) => ({ domain: rule.domain, ip: rule.ip, protocol: rule.protocol, rule_set: rule.rule_set, outbound_id: rule.outbound_id, outbound_tag: rule.outbound_tag, enabled: rule.enabled })) };
    const next = [...sceneTemplates.filter((item) => item.name !== name), template];
    setSceneTemplates(next);
    writeSceneTemplates(next);
    setScenePreview(template);
    showToast(text('场景模板已保存'), 'success');
  }, [sceneTemplates, selectedSourceRules, showToast, text]);

  const applyPositionChange = useCallback((nextPositions: Record<string, { x: number; y: number }>) => {
    const applicablePositions = Object.fromEntries(Object.entries(nextPositions).filter(([id, position]) => {
      const current = nodes.find((node) => node.id === id);
      return current && !lockedNodeIds.has(id) && (current.position.x !== position.x || current.position.y !== position.y);
    }));
    if (!Object.keys(applicablePositions).length) return;
    const before = Object.fromEntries(nodes.map((node) => [node.id, node.position]));
    setNodes((current) => current.map((node) => applicablePositions[node.id] ? { ...node, position: applicablePositions[node.id] } : node));
    const historyEntry = { before, after: { ...before, ...applicablePositions } };
    setLayoutHistory((entries) => [...entries.slice(0, layoutHistoryCursor + 1), historyEntry]);
    setLayoutHistoryCursor(layoutHistoryCursor + 1);
    setLastHistoryKind('layout');
    writeNodePositionMap(positionStorageKey, { ...before, ...applicablePositions });
  }, [layoutHistoryCursor, lockedNodeIds, nodes, positionStorageKey, setNodes]);

  const alignSelection = useCallback((axis: 'x' | 'y') => {
    const movable = selectedResources.filter((node) => !lockedNodeIds.has(node.id));
    if (movable.length < 2) return;
    const coordinate = movable[0].position[axis];
    applyPositionChange(Object.fromEntries(movable.map((node) => [node.id, { ...node.position, [axis]: coordinate }])));
  }, [applyPositionChange, lockedNodeIds, selectedResources]);

  const distributeSelection = useCallback((axis: 'x' | 'y') => {
    const movable = selectedResources.filter((node) => !lockedNodeIds.has(node.id)).sort((a, b) => a.position[axis] - b.position[axis]);
    if (movable.length < 3) return;
    const start = movable[0].position[axis];
    const end = movable[movable.length - 1].position[axis];
    const gap = (end - start) / (movable.length - 1);
    applyPositionChange(Object.fromEntries(movable.map((node, index) => [node.id, { ...node.position, [axis]: start + gap * index }])));
  }, [applyPositionChange, lockedNodeIds, selectedResources]);

  const layoutSelected = useCallback(() => {
    const movable = selectedResources.filter((node) => !lockedNodeIds.has(node.id));
    if (movable.length < 2) return;
    const byId = new Map(movable.map((node) => [node.id, node]));
    const selectedEdges = graph.edges.filter((edge) => byId.has(edge.source) && byId.has(edge.target));
    const layouted = applyLightweightLayout(movable, selectedEdges, layoutDensity);
    applyPositionChange(Object.fromEntries(layouted.map((node) => [node.id, node.position])));
  }, [applyPositionChange, graph.edges, layoutDensity, lockedNodeIds, selectedResources]);

  const replayLayoutHistory = useCallback((direction: 'undo' | 'redo') => {
    const index = direction === 'undo' ? layoutHistoryCursor : layoutHistoryCursor + 1;
    const entry = layoutHistory[index];
    if (!entry) return;
    const positions = direction === 'undo' ? entry.before : entry.after;
    const restored = Object.fromEntries(nodes.map((node) => [node.id, !lockedNodeIds.has(node.id) && positions[node.id] ? positions[node.id] : node.position]));
    setNodes((current) => current.map((node) => ({ ...node, position: restored[node.id] })));
    setLayoutHistoryCursor(direction === 'undo' ? index - 1 : index);
    setLastHistoryKind('layout');
    writeNodePositionMap(positionStorageKey, restored);
  }, [layoutHistory, layoutHistoryCursor, lockedNodeIds, nodes, positionStorageKey, setNodes]);

  const applyViewSnapshot = useCallback((snapshot: CanvasViewSnapshot) => {
    const positions = Object.fromEntries(nodes.map((node) => [node.id, !lockedNodeIds.has(node.id) && snapshot.positions[node.id] ? snapshot.positions[node.id] : node.position]));
    setNodes((current) => current.map((node) => ({ ...node, position: positions[node.id] })));
    writeNodePositionMap(positionStorageKey, positions);
    setShowClients(snapshot.showClients);
    setCoreFilter(snapshot.coreFilter as typeof coreFilter);
    setHealthFilter(snapshot.healthFilter as typeof healthFilter);
    setTypeFilter(snapshot.typeFilter as typeof typeFilter);
    setActivityFilter(snapshot.activityFilter as typeof activityFilter);
    setCanvasStatus(text('已切换视图'));
  }, [lockedNodeIds, nodes, positionStorageKey, setNodes, text]);

  const validateConfiguration = useCallback(async () => {
    setValidationRunning(true);
    setValidationOpen(true);
    const [xrayResult, singboxResult] = await Promise.allSettled([api.xrayValidate(), api.singboxValidate()]);
    const next: { xray?: ConfigValidation; singbox?: ConfigValidation } = {};
    if (xrayResult.status === 'fulfilled') next.xray = xrayResult.value;
    if (singboxResult.status === 'fulfilled') next.singbox = singboxResult.value;
    setValidation(next);
    setValidationErrors({
      xray: xrayResult.status === 'rejected' ? getAPIErrorMessage(xrayResult.reason, text('Xray 配置检查失败')) : undefined,
      singbox: singboxResult.status === 'rejected' ? getAPIErrorMessage(singboxResult.reason, text('sing-box 配置检查失败')) : undefined,
    });
    setValidationRunning(false);
    if (xrayResult.status === 'rejected' && singboxResult.status === 'rejected') {
      const message = getAPIErrorMessage(xrayResult.reason, text('配置检查失败'));
      setCanvasStatus(message);
      showToast(message, 'error');
    }
  }, [showToast, text]);

  const locateNode = useCallback((nodeId: string) => {
    const node = nodes.find((item) => item.id === nodeId);
    if (!node) return;
    setShowClients(true);
    setCoreFilter('all');
    setHealthFilter('all');
    setTypeFilter('all');
    setActivityFilter('all');
    setSelectedNodeId(node.id);
    setSelectedRuleId(null);
    setSelectedSourceNodeId('');
    setFocusNodeId(node.id);
    setFocusRuleId(null);
    setValidationOpen(false);
    setSimulatorOpen(false);
    void reactFlow?.fitView({ nodes: [{ id: node.id }], padding: 0.4, duration: 220 });
  }, [nodes, reactFlow]);

  const locateRule = useCallback((ruleId: number) => {
    const edge = graph.edges.find((item) => item.data?.ruleId === ruleId);
    if (!edge) return;
    const rule = routingRules.data?.find((item) => item.id === ruleId);
    const groupName = rule?.outbound_tag || text('未指定出站');
    if (collapsedRouteGroups.has(groupName)) {
      const next = new Set(collapsedRouteGroups);
      next.delete(groupName);
      setCollapsedRouteGroups(next);
      writeCollapsedRouteGroups([...next]);
    }
    setSelectedNodeId('');
    setSelectedRuleId(ruleId);
    setSelectedSourceNodeId(edge.source);
    setFocusNodeId('');
    setFocusRuleId(ruleId);
    setValidationOpen(false);
    setSimulatorOpen(false);
    void reactFlow?.fitView({ nodes: [{ id: edge.source }, { id: edge.target }], padding: 0.4, duration: 220 });
  }, [collapsedRouteGroups, graph.edges, reactFlow, routingRules.data, text]);

  const searchMatches = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    if (!query) return [];
    const nodeMatches = nodes.filter((node) => (node.data.title + ' ' + (node.data.subtitle || '') + ' ' + node.data.kind).toLowerCase().includes(query)
      || node.data.meta.some((item) => item.value.toLowerCase().includes(query)));
    const ruleMatches = (routingRules.data || []).filter((rule) => [rule.remark, rule.domain, rule.ip, rule.protocol, rule.outbound_tag, rule.client_email].some((value) => String(value || '').toLowerCase().includes(query)));
    return [...nodeMatches.map((node) => ({ kind: 'node' as const, id: node.id, label: node.data.title, subtitle: node.data.kind })),
      ...ruleMatches.map((rule) => ({ kind: 'rule' as const, id: String(rule.id), ruleId: rule.id, label: rule.remark || rule.domain || rule.ip || rule.protocol || text('全部流量'), subtitle: rule.outbound_tag }))].slice(0, 12);
  }, [nodes, routingRules.data, searchQuery, text]);

  useEffect(() => {
    applyInboundCapabilitiesFromAPI(inboundCapabilities.data);
  }, [inboundCapabilities.data]);

  useEffect(() => {
    const layouted = applyLightweightLayout(graph.nodes, graph.edges, layoutDensity);
    const positions = readNodePositions(positionStorageKey);
    setNodes((current) => mergeTopologyNodes(current, layouted, positions));
    setEdges((current) => {
      const selected = new Set(current.filter((edge) => edge.selected).map((edge) => edge.id));
      return graph.edges.map((edge) => ({ ...edge, selected: selected.has(edge.id) }));
    });
  }, [graph, layoutDensity, positionStorageKey, setEdges, setNodes]);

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

  const applySceneTemplate = useCallback(async (template: SceneTemplate) => {
    const source = selectedNode ? routingSourceFromNode(selectedNode, inbounds.data || []) : null;
    if (!source || !template.rules.length) return;
    if (!await confirm({ title: text('应用场景模板？'), description: template.name + ' · ' + template.rules.length + ' ' + text('条规则') })) return;
    await runWrite('应用场景模板失败', async () => {
      for (const rule of template.rules) {
        const target = outbounds.data?.find((item) => item.id === rule.outbound_id);
        if (!target || !outboundSupportsCore(target, inboundCore(source.inbound))) continue;
        await api.createRoutingRule({ ...routeSourceFields(source), ...routingPayload({ ...rule, outbound_id: target.id, outbound_tag: target.tag, enabled: rule.enabled !== false }) });
      }
      setScenePreview(null);
      setCanvasStatus(text('场景模板已应用'));
    });
  }, [confirm, inbounds.data, outbounds.data, runWrite, selectedNode, text]);

  const batchUpdateRouteGroup = useCallback(async (group: { name: string; rules: RoutingRule[] }) => {
    const tag = window.prompt(text('目标出站 tag'), group.rules[0]?.outbound_tag || '')?.trim();
    if (!tag) return;
    const target = outbounds.data?.find((item) => item.tag === tag);
    if (!target) {
      showToast(text('目标出站不存在'), 'error');
      return;
    }
    if (!await confirm({ title: text('批量修改路由目标？'), description: group.name + ' · ' + group.rules.length + ' ' + text('条规则') })) return;
    await runWrite('批量修改路由失败', async () => {
      for (const rule of group.rules) {
        const source = rule.inbound_id ? inbounds.data?.find((item) => item.id === rule.inbound_id) : undefined;
        if (source && !outboundSupportsCore(target, inboundCore(source))) continue;
        await api.updateRoutingRule(rule.id, routingPayload({ ...rule, outbound_id: target.id, outbound_tag: target.tag }));
      }
      setCanvasStatus(text('路由目标已批量修改'));
    });
  }, [confirm, inbounds.data, outbounds.data, runWrite, showToast, text]);

  const reportWrite = useCallback((response: unknown, message: string) => {
    showCoreApplyWarning(response, message + '，但核心配置未生效', showToast, text);
    setCanvasStatus(text(message));
  }, [showToast, text]);

  const recordRouteHistory = useCallback((entry: RouteHistoryEntry) => {
    setHistory(({ entries, cursor }) => ({ entries: [...entries.slice(0, cursor + 1), entry], cursor: cursor + 1 }));
    setLastHistoryKind('route');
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

  const deleteNode = useCallback(async (node: Node<TopologyNodeData>) => {
    if (writeInProgress.current || !node.data.resourceId) return;
    const kind = node.data.kind;
    if (kind !== 'inbound' && kind !== 'client' && kind !== 'outbound') return;
    if (kind === 'client' && !node.data.inboundId) return;
    const resourceId = node.data.resourceId;
    const inbound = kind === 'inbound' ? inbounds.data?.find((item) => item.id === resourceId) : undefined;
    const linkedRules = (routingRules.data || []).filter((rule) => kind === 'outbound'
      ? Number(rule.outbound_id || 0) === resourceId
      : kind === 'client'
        ? Number(rule.client_id || 0) === resourceId
        : Number(rule.inbound_id || 0) === resourceId || (!rule.inbound_id && rule.inbound_tag === (inbound ? generatedInboundTag(inbound) : '')));
    if (routingRules.isError || inbounds.isError || outbounds.isError) {
      const message = text('引用关系读取失败，请刷新后再删除');
      setCanvasStatus(message);
      showToast(message, 'error');
      return;
    }
    const clientCount = inbound?.clients?.length || 0;
    const affectedRules = linkedRules.map((rule) => '#' + rule.id + ' ' + (rule.domain || rule.ip || rule.protocol || text('全部流量')));
    const description = [
      affectedRules.length ? text('受影响路由') + '：' + affectedRules.join('、') : '',
      clientCount ? clientCount + ' ' + text('个客户端将随入站删除') : '',
    ].filter(Boolean).join(' · ') || undefined;
    const confirmed = await confirm({ title: text(kind === 'inbound' ? '删除入站？' : kind === 'client' ? '删除客户端？' : '删除出站？'), description, tone: 'danger' });
    if (!confirmed) return;
    await runWrite('删除资源失败', async () => {
      const response = kind === 'inbound'
        ? await api.deleteInbound(resourceId)
        : kind === 'client'
          ? await api.deleteClient(node.data.inboundId!, resourceId)
          : await api.deleteOutbound(resourceId);
      showCoreApplyWarning(response, text('资源已删除，但核心配置未生效'), showToast, text);
      setSelectedNodeId('');
      setSelectedRuleId(null);
      setCanvasStatus(text('资源已删除'));
    });
  }, [confirm, inbounds.data, inbounds.isError, outbounds.isError, routingRules.data, routingRules.isError, runWrite, showToast, text]);

  const pingOutbound = useCallback(async (outbound: Outbound) => {
    try {
      const result = await api.pingOutbound(outbound.id);
      const latency = result.latency == null ? '' : String(result.latency) + ' ms';
      const label = [latency, result.error || ''].filter(Boolean).join(' · ');
      setPingResult({ outboundId: outbound.id, label: label || text('测速完成') });
    } catch (error) {
      const message = getAPIErrorMessage(error, text('测速失败'));
      setPingResult({ outboundId: outbound.id, label: message });
    }
  }, [text]);

  const copyInbound = useCallback((inbound: Inbound) => {
    const generated = createDefaultInbound();
    setEditingInbound({
      ...generated,
      ...inbound,
      id: 0,
      uuid: generatedProtocolCredential(inbound.protocol),
      remark: (inbound.remark || text('入站')) + ' ' + text('副本'),
      clients: [],
      reality_private_key: '',
      reality_public_key: '',
      reality_short_id: '',
      hy2_obfs_password: '',
      shadowtls_password: '',
    });
  }, [text]);

  const copyClient = useCallback((inbound: Inbound, client: Client) => {
    setEditingClient({ inbound, copyFrom: client });
  }, []);

  const copyOutbound = useCallback((outbound: Outbound) => {
    setEditingOutbound({
      ...outbound,
      id: 0,
      tag: '',
      remark: (outbound.remark || outbound.tag || text('出站')) + ' ' + text('副本'),
      username: '',
      password: '',
      source: 'manual',
      subscription_id: undefined,
      subscription_identity: undefined,
      last_seen_at: undefined,
    });
  }, [text]);

  const createRouteFromNode = useCallback((node: Node<TopologyNodeData>) => {
    const source = sourceForNode(node.id);
    if (!source) return;
    const target = (outbounds.data || []).find((outbound) => outbound.tag !== 'migate-system-direct' && outboundSupportsCore(outbound, inboundCore(source.inbound)));
    if (!target) {
      showToast(text('没有兼容的目标出站'), 'error');
      return;
    }
    const existing = routingRules.data?.find((rule) => ruleMatchesSource(rule, source) && rule.outbound_id === target.id && !hasTrafficConditions(rule));
    if (existing) {
      setRevisionOpen(false);
      setSelectedNodeId('');
      setSelectedRuleId(existing.id);
      setSelectedSourceNodeId(node.id);
      setCanvasStatus(text('该来源到目标的路由已存在'));
      return;
    }
    setRevisionOpen(false);
    setSelectedNodeId('');
    setSelectedRuleId(null);
    setSelectedSourceNodeId(node.id);
    setPendingConnection({ mode: 'create', source: node.id, target: 'outbound:' + target.tag, draft: { id: 0, ...routeSourceFields(source), outbound_id: target.id, outbound_tag: target.tag, enabled: true } });
    setCanvasStatus(text('待保存路由'));
  }, [outbounds.data, routingRules.data, showToast, sourceForNode, text]);

  const quickEditNode = useCallback((node: Node<TopologyNodeData>) => {
    if (node.data.kind === 'inbound' && node.data.resourceId) {
      const inbound = inbounds.data?.find((item) => item.id === node.data.resourceId);
      if (inbound) setEditingInbound(inbound);
    } else if (node.data.kind === 'client' && node.data.resourceId && node.data.inboundId) {
      const inbound = inbounds.data?.find((item) => item.id === node.data.inboundId);
      const client = inbound?.clients?.find((item) => item.id === node.data.resourceId);
      if (inbound && client) setEditingClient({ inbound, client });
    } else if (node.data.kind === 'outbound' && node.data.resourceId) {
      const outbound = outbounds.data?.find((item) => item.id === node.data.resourceId);
      if (outbound) setEditingOutbound(outbound);
    }
  }, [inbounds.data, outbounds.data]);

  const quickCopyNode = useCallback((node: Node<TopologyNodeData>) => {
    if (node.data.kind === 'inbound' && node.data.resourceId) {
      const inbound = inbounds.data?.find((item) => item.id === node.data.resourceId);
      if (inbound) copyInbound(inbound);
    } else if (node.data.kind === 'client' && node.data.resourceId && node.data.inboundId) {
      const inbound = inbounds.data?.find((item) => item.id === node.data.inboundId);
      const client = inbound?.clients?.find((item) => item.id === node.data.resourceId);
      if (inbound && client) copyClient(inbound, client);
    } else if (node.data.kind === 'outbound' && node.data.resourceId) {
      const outbound = outbounds.data?.find((item) => item.id === node.data.resourceId);
      if (outbound) copyOutbound(outbound);
    }
  }, [copyClient, copyInbound, copyOutbound, inbounds.data, outbounds.data]);

  const interactiveNodes = useMemo(() => visibleNodes.map((node) => {
    const connectionClass = !connectionTargets ? '' : node.id === connectingSourceId
      ? 'topology-node-connecting-source'
      : connectionTargets.compatible.has(node.id)
        ? 'topology-node-connect-compatible'
        : connectionTargets.incompatible.has(node.id)
          ? 'topology-node-connect-incompatible'
          : '';
    const core = topologyNodeCore(node, inbounds.data || [], outbounds.data || []);
    const validationClass = core === 'xray' && validation?.xray?.valid === false || core === 'sing-box' && validation?.singbox?.valid === false ? 'topology-validation-error' : '';
    const selected = node.selected || node.id === selectedNodeId || selectedRuleNodeIds.has(node.id);
    const focusClass = node.id === focusNodeId ? 'topology-node-focus' : '';
    const quickActions = {
      onEdit: () => quickEditNode(node),
      onCreateRoute: node.data.kind === 'inbound' || node.data.kind === 'client' ? () => createRouteFromNode(node) : undefined,
      onCopy: () => quickCopyNode(node),
    };
    return { ...node, data: { ...node.data, quickActions }, selected, className: clsx(node.className, connectionClass, validationClass, focusClass) };
  }), [connectionTargets, connectingSourceId, createRouteFromNode, focusNodeId, inbounds.data, quickCopyNode, quickEditNode, selectedNodeId, selectedRuleNodeIds, validation, visibleNodes]);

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
    const movable = graph.nodes.filter((node) => !lockedNodeIds.has(node.id));
    const movableIds = new Set(movable.map((node) => node.id));
    const layouted = applyLightweightLayout(movable, graph.edges.filter((edge) => movableIds.has(edge.source) && movableIds.has(edge.target)), layoutDensity);
    const positions = Object.fromEntries(layouted.map((node) => [node.id, node.position]));
    applyPositionChange(positions);
    void reactFlow?.fitView({ padding: 0.2, duration: 180 });
  }, [applyPositionChange, graph.edges, graph.nodes, layoutDensity, lockedNodeIds, reactFlow]);

  const persistMovedNodes = useCallback((movedNodes: Node<TopologyNodeData>[]) => {
    const positions = Object.fromEntries(movedNodes.filter((node) => !lockedNodeIds.has(node.id)).map((node) => [node.id, node.position]));
    if (Object.keys(positions).length) applyPositionChange(positions);
  }, [applyPositionChange, lockedNodeIds]);

  const autoLayoutSelected = useCallback(() => {
    const movable = selectedResources.filter((node) => !lockedNodeIds.has(node.id));
    if (movable.length < 2) return;
    const ids = new Set(movable.map((node) => node.id));
    const layouted = applyLightweightLayout(movable, graph.edges.filter((edge) => ids.has(edge.source) && ids.has(edge.target)), layoutDensity);
    applyPositionChange(Object.fromEntries(layouted.map((node) => [node.id, node.position])));
    void reactFlow?.fitView({ nodes: layouted.map((node) => ({ id: node.id })), padding: 0.25, duration: 180 });
  }, [applyPositionChange, graph.edges, layoutDensity, lockedNodeIds, reactFlow, selectedResources]);

  const saveDroppedNodePosition = useCallback((event: React.DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    const nodeId = event.dataTransfer.getData('application/migate-node');
    if (!nodeId || !reactFlow || !nodes.some((node) => node.id === nodeId)) return;
    if (lockedNodeIds.has(nodeId)) return;
    if (nodes.find((node) => node.id === nodeId)?.data.kind === 'client') setShowClients(true);
    const position = reactFlow.screenToFlowPosition({ x: event.clientX, y: event.clientY });
    const moved = nodes.map((node) => node.id === nodeId ? { ...node, position } : node);
    setNodes(moved);
    persistNodePositions(moved);
    setCanvasStatus(text('资源已加入画布视图'));
  }, [lockedNodeIds, nodes, persistNodePositions, reactFlow, setNodes, text]);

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

  const selectedInbound = selectedNode?.data.kind === 'inbound' ? inbounds.data?.find((item) => item.id === selectedNode.data.resourceId) || null : null;
  const selectedClientInbound = selectedNode?.data.kind === 'client' && selectedNode.data.inboundId
    ? inbounds.data?.find((item) => item.id === selectedNode.data.inboundId) || null
    : null;
  const selectedClient = selectedClientInbound && selectedNode?.data.kind === 'client' && selectedNode.data.resourceId
    ? selectedClientInbound.clients?.find((client) => client.id === selectedNode.data.resourceId)
    : undefined;
  const selectedOutbound = selectedNode?.data.kind === 'outbound' ? outbounds.data?.find((item) => item.id === selectedNode.data.resourceId) || null : null;

  const runSimulation = useCallback(() => {
    const source = simulatorSourceId || visibleNodes.find((node) => node.data.kind === 'inbound')?.id || '';
    const clientNode = source.startsWith('client:') ? visibleNodes.find((item) => item.id === source) : undefined;
    const inboundId = clientNode?.data.inboundId || Number(source.replace('inbound:', ''));
    const clientId = clientNode?.data.clientId;
    const node = inbounds.data?.find((item) => item.id === inboundId);
    if (!node) {
      setSimulation(null);
      return;
    }
    setSimulation(simulateRoute({ inboundId: node.id, clientId, domain: simulatorDomain, ip: simulatorIP, protocol: simulatorProtocol }, inbounds.data || [], outbounds.data || [], routingRules.data || []));
  }, [inbounds.data, outbounds.data, routingRules.data, simulatorDomain, simulatorIP, simulatorProtocol, simulatorSourceId, visibleNodes]);
  const topologyDiagnostics = useMemo(() => [
    ...graph.nodes.filter((node) => node.data.missing || node.data.invalid).map((node) => ({
      id: 'node:' + node.id,
      nodeId: node.id,
      title: node.data.title,
      message: node.data.missing ? text('引用资源缺失') : text('资源与 Core 能力不兼容'),
    })),
    ...graph.edges.filter((edge) => edge.data?.missingTarget || edge.data?.invalidTarget).map((edge) => ({
      id: edge.id,
      ruleId: edge.data?.ruleId,
      title: edge.data?.label || edge.id,
      message: edge.data?.missingTarget ? text('路由目标出站缺失') : text('路由来源与目标 Core 不兼容'),
    })),
  ], [graph.edges, graph.nodes, text]);

  const strategyTarget = useMemo(() => chooseStrategyOutbound(strategy, outbounds.data || []), [outbounds.data, strategy]);
  const probeStrategy = useCallback(async () => {
    const samples = await Promise.all(strategy.outboundIds.map(async (outboundId) => {
      try {
        const result = await api.pingOutbound(outboundId);
        return { outboundId, latency: result.latency, checkedAt: Date.now() } as OutboundHealth;
      } catch (error) {
        return { outboundId, error: getAPIErrorMessage(error, text('测速失败')), checkedAt: Date.now() } as OutboundHealth;
      }
    }));
    const next = { ...strategy, health: samples };
    setStrategy(next);
    writeStrategyDraft(next);
  }, [strategy, text]);

  const updateStrategy = useCallback((change: Partial<StrategyDraft>) => {
    const next = { ...strategy, ...change };
    setStrategy(next);
    writeStrategyDraft(next);
  }, [strategy]);
  const affectedRules = useMemo(() => {
    if (!selectedNode?.data.resourceId) return [];
    const { kind, resourceId } = selectedNode.data;
    const clientIds = new Set((selectedInbound?.clients || []).map((client) => client.id));
    return (routingRules.data || []).filter((rule) => kind === 'outbound'
      ? Number(rule.outbound_id || 0) === resourceId
      : kind === 'client'
        ? Number(rule.client_id || 0) === resourceId
        : kind === 'inbound'
          ? Number(rule.inbound_id || 0) === resourceId
            || (!rule.inbound_id && (!rule.inbound_tag?.trim() || (!!selectedInbound && (rule.inbound_tag.trim() === generatedInboundTag(selectedInbound) || rule.inbound_tag.trim() === selectedInbound.remark.trim()))))
            || clientIds.has(Number(rule.client_id || 0))
          : false);
  }, [routingRules.data, selectedInbound, selectedNode]);
  const affectedClients = selectedNode?.data.kind === 'inbound' ? selectedInbound?.clients || [] : [];
  const retryTopologyData = useCallback(() => {
    void refetchTopologyDependencies(queryClient);
  }, [queryClient]);
  const deleteSelectedResources = useCallback(async () => {
    const selected = selectedResources.filter((node) => node.data.resourceId && ['inbound', 'client', 'outbound'].includes(node.data.kind));
    if (!selected.length) return;
    const inboundIds = new Set(selected.filter((node) => node.data.kind === 'inbound').map((node) => node.data.resourceId));
    const targets = selected.filter((node) => node.data.kind !== 'client' || !inboundIds.has(node.data.inboundId));
    if (!await confirm({ title: text('删除所选资源？'), description: targets.length + ' ' + text('个资源将被删除，关联路由也会受到影响'), tone: 'danger' })) return;
    await runWrite('批量删除资源失败', async () => {
      for (const node of targets) {
        const id = node.data.resourceId!;
        const response = node.data.kind === 'inbound'
          ? await api.deleteInbound(id)
          : node.data.kind === 'client'
            ? await api.deleteClient(node.data.inboundId!, id)
            : await api.deleteOutbound(id);
        showCoreApplyWarning(response, text('资源已删除，但核心配置未生效'), showToast, text);
      }
      setSelectedNodeId('');
      setSelectedRuleId(null);
      setCanvasStatus(text('所选资源已删除'));
    });
  }, [confirm, runWrite, selectedResources, showToast, text]);
  const hasActiveCanvasFilter = coreFilter !== 'all' || healthFilter !== 'all' || typeFilter !== 'all' || activityFilter !== 'all' || !showClients;
  const contextNode = contextMenu?.nodeId ? nodes.find((node) => node.id === contextMenu.nodeId) : null;
  const contextRule = contextMenu?.ruleId ? routingRules.data?.find((rule) => rule.id === contextMenu.ruleId) : null;
  const hasDataError = inbounds.isError || outbounds.isError || routingRules.isError;

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      const editable = isEditableTarget(event.target);
      if (event.key === 'Escape') {
        setContextMenu(null);
        setSearchQuery('');
        closeInspector();
        return;
      }
      if (editable) return;
      const modifier = event.metaKey || event.ctrlKey;
      if (modifier && event.key.toLowerCase() === 'f') {
        event.preventDefault();
        searchInputRef.current?.focus();
        return;
      }
      if (modifier && event.key.toLowerCase() === 'z') {
        event.preventDefault();
        if (event.shiftKey) {
          if (lastHistoryKind === 'layout' && layoutHistoryCursor < layoutHistory.length - 1) replayLayoutHistory('redo');
          else replayHistory('redo');
        } else if (lastHistoryKind === 'layout' && layoutHistoryCursor >= 0) {
          replayLayoutHistory('undo');
        } else {
          replayHistory('undo');
        }
        return;
      }
      if ((event.key === 'Delete' || event.key === 'Backspace') && !working && !pendingConnection) {
        event.preventDefault();
        if (selectedRuleId) void removeRules([selectedRuleId]);
        else if (selectedResources.length > 1) void deleteSelectedResources();
        else if (selectedNode) void deleteNode(selectedNode);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [closeInspector, deleteNode, deleteSelectedResources, lastHistoryKind, layoutHistory.length, layoutHistoryCursor, pendingConnection, removeRules, replayHistory, replayLayoutHistory, selectedNode, selectedResources.length, selectedRuleId, working]);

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
          <div className="topology-global-search">
            <Search className="h-4 w-4" />
            <input ref={searchInputRef} aria-label={text('搜索画布资源和路由')} value={searchQuery} onChange={(event) => setSearchQuery(event.target.value)} placeholder={text('搜索资源或路由')} />
            {searchMatches.length ? <div className="topology-global-search-results">{searchMatches.map((match) => <button key={match.kind + ':' + match.id} onClick={() => {
              if (match.kind === 'node') locateNode(match.id);
              else if (match.ruleId) locateRule(match.ruleId);
              setSearchQuery('');
            }}><b>{match.label}</b><small>{text(match.subtitle)}</small></button>)}</div> : null}
          </div>
          <button className={clsx('btn secondary compact', validationOpen && 'is-active')} disabled={validationRunning} onClick={() => void validateConfiguration()}>{validationRunning ? text('检查中') : text('检查配置')}</button>
          <button className={clsx('btn secondary compact', simulatorOpen && 'is-active')} onClick={() => { setSimulatorOpen((open) => !open); setValidationOpen(false); }}>{text('测试路由')}</button>
          <button className={clsx('btn secondary compact', strategyOpen && 'is-active')} onClick={() => { setStrategyOpen((open) => !open); setValidationOpen(false); setSimulatorOpen(false); }}>{text('出口策略')}</button>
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
              <div className="topology-shortcut-help" aria-label={text('键盘快捷键')}>
                <b>{text('键盘快捷键')}</b>
                <span><kbd>Ctrl / ⌘</kbd><kbd>F</kbd><em>{text('搜索')}</em></span>
                <span><kbd>Ctrl / ⌘</kbd><kbd>Z</kbd><em>{text('撤销')}</em></span>
                <span><kbd>Ctrl / ⌘</kbd><kbd>Shift</kbd><kbd>Z</kbd><em>{text('重做')}</em></span>
                <span><kbd>Delete</kbd><em>{text('删除选中')}</em></span>
                <span><kbd>Esc</kbd><em>{text('关闭当前操作')}</em></span>
              </div>
            </div>
          </details>
          <button className="btn secondary compact topology-layout-button" onClick={autoLayout}><RotateCcw className="h-4 w-4" />{text('自动布局')}</button>
        </div>
      </header>

      {hasDataError ? <div className="topology-data-error" role="alert"><span>{text('链路数据加载失败，请重新加载后继续操作。')}</span><button className="btn secondary compact" onClick={retryTopologyData}>{text('重新加载')}</button></div> : null}

      {!hasData ? (
        <div className="topology-empty-state">
          <EmptyState title={text(hasDataError ? '暂时无法读取链路数据' : '暂无链路数据')} description={text(hasDataError ? '请重新加载资源数据，或检查服务连接状态。' : '创建入站、出站或路由规则后，将在这里看到拓扑关系。')} />
          <div className="flex flex-wrap justify-center gap-2">
            {hasDataError ? <button className="btn secondary" onClick={retryTopologyData}>{text('重新加载')}</button> : null}
            <button className="btn primary" onClick={() => setEditingInbound(createDefaultInbound())}><Plus className="h-4 w-4" />{text('创建入站')}</button>
            <button className="btn secondary" onClick={() => setEditingOutbound({ id: 0, tag: '', protocol: 'socks', enabled: true })}><Plus className="h-4 w-4" />{text('创建出站')}</button>
          </div>
        </div>
      ) : (
        <div className={clsx('topology-workbench', libraryOpen && 'has-library')}>
          {libraryOpen ? <aside className="topology-library">
            <div className="topology-library-heading"><h2>{text('资源库')}</h2><button className="icon-button" onClick={() => setLibraryOpen(false)} aria-label={text('关闭')}><X className="h-4 w-4" /></button></div>
            <div className="topology-library-create-actions">
              <button className="btn secondary compact" onClick={() => setEditingInbound(createDefaultInbound())}><Plus className="h-4 w-4" />{text('入站')}</button>
              <details className="topology-library-create-client">
                <summary className="btn secondary compact"><UserPlus className="h-4 w-4" />{text('客户端')}</summary>
                <div className="topology-library-create-menu">
                  {(inbounds.data || []).map((inbound) => {
                    const capability = inboundCapabilities.data?.find((item) => item.protocol === inbound.protocol);
                    const supported = capability?.credential_type !== 'none' && capability?.subscription !== 'none';
                    return <button key={inbound.id} disabled={!supported} onClick={() => setEditingClient({ inbound })}>{inbound.remark || inbound.protocol}{!supported ? ' · ' + text('不支持客户端') : ''}</button>;
                  })}
                  {!inbounds.data?.length ? <span>{text('请先创建入站')}</span> : null}
                </div>
              </details>
              <button className="btn secondary compact" onClick={() => setEditingOutbound({ id: 0, tag: '', protocol: 'socks', enabled: true })}><Plus className="h-4 w-4" />{text('出站')}</button>
              <button className="btn secondary compact" onClick={() => setOutboundImportOpen(true)}><Upload className="h-4 w-4" />{text('导入链接')}</button>
            </div>
            <label className="topology-library-search"><Search className="h-4 w-4" /><input value={libraryFilter} onChange={(event) => setLibraryFilter(event.target.value)} placeholder={text('搜索资源')} /></label>
            <div className="topology-library-list">
              {nodes.filter((node) => node.data.kind === 'inbound' || node.data.kind === 'outbound' || node.data.kind === 'client').filter((node) => (node.data.title + ' ' + (node.data.subtitle || '')).toLowerCase().includes(libraryFilter.toLowerCase())).map((node) => <div key={node.id} className="topology-library-item" draggable onDragStart={(event) => { event.dataTransfer.setData('application/migate-node', node.id); event.dataTransfer.effectAllowed = 'move'; }}><GripVertical className="h-4 w-4" /><span><b>{node.data.title}</b><small>{node.data.subtitle || text(node.data.kind)}</small></span></div>)}
            </div>
            <div className="topology-template-section"><h3>{text('路由模板')}</h3>{routeTemplates.length ? routeTemplates.map((template) => <div key={template.name} className="topology-template-row"><button disabled={working || !!pendingConnection || !templateSource || templateSource.data.kind === 'outbound'} onClick={() => createRuleFromTemplate(template)}>{template.name}<small>{template.outbound_tag}</small></button><button className="icon-button" onClick={() => removeTemplate(template.name)} aria-label={text('删除模板')}><X className="h-3 w-3" /></button></div>) : <p>{text('从已有路由保存模板。')}</p>}</div>
            <div className="topology-template-section"><h3>{text('场景模板')}</h3><button className="btn secondary compact" onClick={saveSceneTemplate}>{text('保存当前路由')}</button>{sceneTemplates.map((template) => <div key={template.name} className="topology-template-row"><button onClick={() => setScenePreview(template)}>{template.name}<small>{template.rules.length} {text('条规则')}</small></button></div>)}</div>
            <div className="topology-template-section"><h3>{text('画布分组')}</h3>{canvasGroups.length ? canvasGroups.map((group) => <div key={group.id} className="topology-template-row"><button onClick={() => toggleCanvasGroup(group.id)}><FolderKanban className="h-3 w-3" />{group.name}<small>{group.nodeIds.length} {text('个节点')} · {group.collapsed ? text('已折叠') : text('展开')}</small></button><button className="icon-button" onClick={() => removeCanvasGroup(group.id)} aria-label={text('删除分组')}><X className="h-3 w-3" /></button></div>) : <p>{text('选择节点后创建分组。')}</p>}</div>
            <div className="topology-template-section"><h3>{text('路由分组')}</h3>{routeGroups.length ? routeGroups.map((group) => <div key={group.name} className="topology-template-row topology-rule-group-row"><button onClick={() => { const next = new Set(collapsedRouteGroups); if (next.has(group.name)) next.delete(group.name); else next.add(group.name); setCollapsedRouteGroups(next); writeCollapsedRouteGroups([...next]); }}><span><b>{group.name}</b><small>{group.rules.length} {text('条规则')} · {collapsedRouteGroups.has(group.name) ? text('已折叠') : text('展开')}</small></span></button><button className="icon-button" onClick={() => void batchUpdateRouteGroup(group)} aria-label={text('批量修改目标')}>{text('改目标')}</button></div>) : <p>{text('暂无路由分组。')}</p>}</div>
          </aside> : null}

          <Card className="topology-canvas-card">
            <div className="topology-canvas-toolbar">
              <div className="topology-canvas-toolbar-row topology-canvas-filter-row">
                <span className="topology-filter-heading">{text('筛选')}</span>
                <div className="topology-filter-actions">
                <label>{text('核心')}<select value={coreFilter} onChange={(event) => setCoreFilter(event.target.value as typeof coreFilter)}><option value="all">{text('全部')}</option><option value="xray">Xray</option><option value="sing-box">sing-box</option></select></label>
                <label>{text('状态')}<select value={healthFilter} onChange={(event) => setHealthFilter(event.target.value as typeof healthFilter)}><option value="all">{text('全部')}</option><option value="issues">{text('异常')}</option></select></label>
                <label>{text('类型')}<select value={typeFilter} onChange={(event) => setTypeFilter(event.target.value as typeof typeFilter)}><option value="all">{text('全部')}</option><option value="inbound">{text('入站')}</option><option value="client">{text('客户端')}</option><option value="outbound">{text('出站')}</option></select></label>
                <label>{text('活跃')}<select value={activityFilter} onChange={(event) => setActivityFilter(event.target.value as typeof activityFilter)}><option value="all">{text('全部')}</option><option value="active">{text('有流量')}</option></select></label>
                <button className="topology-filter-reset" disabled={!hasActiveCanvasFilter} onClick={() => { setCoreFilter('all'); setHealthFilter('all'); setTypeFilter('all'); setActivityFilter('all'); setShowClients(true); }}>{text('清除筛选')}</button>
                </div>
                <span role="status" className={canvasStatus ? 'topology-sync-status' : 'topology-sync-status topology-sync-ready'}><span />{canvasStatus || text('画布位置自动保存')}</span>
              </div>
            </div>
            {canvasMode === 'rules' ? <RuleNodeView rules={routingRules.data || []} inbounds={inbounds.data || []} outbounds={outbounds.data || []} onLocate={locateRule} text={text} /> : <ReactFlow
              nodes={interactiveNodes}
              edges={visibleEdges}
              nodeTypes={nodeTypes}
              onInit={setReactFlow}
              onNodesChange={handleNodesChange}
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
                setContextMenu(null);
                setRevisionOpen(false);
                setSelectedNodeId(node.id);
                setSelectedRuleId(null);
                setSelectedSourceNodeId('');
                setFocusNodeId(node.id);
                setFocusRuleId(null);
              }}
              onEdgeClick={(_, edge) => {
                if (pendingConnection || working) return;
                setContextMenu(null);
                setRevisionOpen(false);
                if (edge.data?.ruleId) { setSelectedRuleId(edge.data.ruleId); setSelectedSourceNodeId(edge.source); setSelectedNodeId(''); setFocusNodeId(''); setFocusRuleId(edge.data.ruleId); }
                else if (edge.data?.kind === 'default-direct' && visibleNodes.some((node) => node.id === edge.target)) { setSelectedNodeId(edge.target); setSelectedRuleId(null); setSelectedSourceNodeId(''); setFocusNodeId(edge.target); setFocusRuleId(null); }
                else { closeInspector(); setCanvasStatus(text(edge.data?.kind === 'client-inherits' ? '客户端归属入站' : '默认出站')); }
              }}
              onPaneClick={() => { if (!pendingConnection && !working) { setContextMenu(null); setFocusNodeId(''); setFocusRuleId(null); closeInspector(); } }}
              onNodeContextMenu={(event, node) => {
                event.preventDefault();
                const position = clampContextMenuPosition(event.clientX, event.clientY);
                setSelectedNodeId(node.id);
                setSelectedRuleId(null);
                setSelectedSourceNodeId('');
                setFocusNodeId(node.id);
                setFocusRuleId(null);
                setContextMenu({ ...position, kind: 'node', nodeId: node.id });
              }}
              onEdgeContextMenu={(event, edge) => {
                event.preventDefault();
                if (!edge.data?.ruleId) return;
                const position = clampContextMenuPosition(event.clientX, event.clientY);
                setSelectedNodeId('');
                setSelectedRuleId(edge.data.ruleId);
                setSelectedSourceNodeId(edge.source);
                setFocusNodeId('');
                setFocusRuleId(edge.data.ruleId);
                setContextMenu({ ...position, kind: 'edge', ruleId: edge.data.ruleId });
              }}
              onPaneContextMenu={(event) => {
                event.preventDefault();
                setContextMenu(null);
              }}
              onDragOver={(event) => { event.preventDefault(); event.dataTransfer.dropEffect = 'move'; }}
              onDrop={saveDroppedNodePosition}
              onNodeDragStop={(_, __, movedNodes) => persistMovedNodes(movedNodes)}
              fitView
              fitViewOptions={{ padding: 0.2 }}
              minZoom={0.25}
              maxZoom={1.4}
            >
              <Background variant={BackgroundVariant.Dots} gap={18} size={1} />
              <MiniMap pannable zoomable nodeStrokeWidth={3} nodeColor={miniMapNodeColor} />
              <Controls showInteractive={false} />
            </ReactFlow>}
            {contextMenu ? <div className="topology-context-menu" role="menu" aria-label={text(contextMenu.kind === 'node' ? '节点操作' : '路由操作')} style={{ left: contextMenu.x, top: contextMenu.y }} onClick={(event) => event.stopPropagation()} onContextMenu={(event) => event.preventDefault()}>
              {contextMenu.kind === 'node' && contextNode ? <>
                <strong>{contextNode.data.title}</strong>
                <button role="menuitem" onClick={() => { quickEditNode(contextNode); setContextMenu(null); }}>{text('编辑')}</button>
                {(contextNode.data.kind === 'inbound' || contextNode.data.kind === 'client') ? <button role="menuitem" onClick={() => { createRouteFromNode(contextNode); setContextMenu(null); }}>{text('创建路由')}</button> : null}
                <button role="menuitem" onClick={() => { quickCopyNode(contextNode); setContextMenu(null); }}>{text('复制')}</button>
                <button role="menuitem" className="is-danger" onClick={() => { void deleteNode(contextNode); setContextMenu(null); }}>{text('删除')}</button>
              </> : null}
              {contextMenu.kind === 'edge' && contextRule ? <>
                <strong>{text('路由规则')} #{contextRule.id}</strong>
                <button role="menuitem" onClick={() => { locateRule(contextRule.id); setContextMenu(null); }}>{text('编辑')}</button>
                <button role="menuitem" onClick={() => { void copyRule(contextRule); setContextMenu(null); }}>{text('复制')}</button>
                <button role="menuitem" className="is-danger" onClick={() => { void removeRules([contextRule.id]); setContextMenu(null); }}>{text('删除')}</button>
              </> : null}
            </div> : null}
            <div className="topology-bottom-toolbar">
              <div className="topology-bottom-toolbar-group topology-bottom-toolbar-primary">
                <button className={clsx('topology-tool-button', libraryOpen && 'is-active')} onClick={() => setLibraryOpen((open) => !open)}><Library className="h-4 w-4" />{text('资源库')}</button>
                <button className="topology-tool-button" onClick={() => setShowClients((show) => !show)}><Users className="h-4 w-4" />{text(showClients ? '折叠客户端' : '展开客户端')}</button>
                <button className={clsx('topology-tool-button', canvasMode === 'rules' && 'is-active')} onClick={() => setCanvasMode((mode) => mode === 'rules' ? 'topology' : 'rules')}><FolderKanban className="h-4 w-4" />{text(canvasMode === 'rules' ? '拓扑视图' : '规则视图')}</button>
                <label className="topology-density-control">{text('密度')}<select className="topology-density-select" value={layoutDensity} onChange={(event) => { const density = event.target.value as LayoutDensity; setLayoutDensity(density); writeLayoutDensity(density); }}><option value="compact">{text('紧凑')}</option><option value="comfortable">{text('标准')}</option><option value="spacious">{text('宽松')}</option></select></label>
              </div>
              <div className="topology-bottom-toolbar-group topology-history-actions">
                <button className="topology-tool-button" disabled={(historyCursor < 0 && layoutHistoryCursor < 0) || working || !!pendingConnection} onClick={() => lastHistoryKind === 'layout' && layoutHistoryCursor >= 0 ? replayLayoutHistory('undo') : replayHistory('undo')}><Undo2 className="h-4 w-4" />{text('撤销')}</button>
                <button className="topology-tool-button" disabled={(historyCursor >= routeHistory.length - 1 && layoutHistoryCursor >= layoutHistory.length - 1) || working || !!pendingConnection} onClick={() => lastHistoryKind === 'layout' && layoutHistoryCursor < layoutHistory.length - 1 ? replayLayoutHistory('redo') : replayHistory('redo')}><Redo2 className="h-4 w-4" />{text('重做')}</button>
                <button className={clsx('topology-tool-button', revisionOpen && 'is-active')} aria-pressed={revisionOpen} disabled={working || !!pendingConnection} onClick={() => setRevisionOpen((open) => !open)}><History className="h-4 w-4" />{text('历史')}</button>
              </div>
              <details className="topology-more-tools">
                <summary className="topology-tool-button">{text('更多')}</summary>
                <div className="topology-more-tools-panel">
                  <button className="topology-tool-button" disabled={!selectedResources.length} onClick={createCanvasGroup}><FolderKanban className="h-4 w-4" />{text('创建分组')}</button>
                  <button className="topology-tool-button" disabled={!selectedResources.length} onClick={toggleLockedSelection}>{selectedResources.length && selectedResources.every((node) => lockedNodeIds.has(node.id)) ? <Unlock className="h-4 w-4" /> : <Lock className="h-4 w-4" />}{text('锁定')}</button>
                  <button className="topology-tool-button" disabled={selectedResources.length < 2} onClick={() => alignSelection('x')}>{text('左对齐')}</button>
                  <button className="topology-tool-button" disabled={selectedResources.length < 3} onClick={() => distributeSelection('x')}>{text('水平分布')}</button>
                  <button className="topology-tool-button" disabled={selectedResources.length < 2} onClick={autoLayoutSelected}><RotateCcw className="h-4 w-4" />{text('整理选中')}</button>
                  <button className="topology-tool-button" onClick={saveViewSnapshot}>{text('保存视图')}</button>
                  {viewSnapshots.length ? <select className="topology-view-select" aria-label={text('切换视图')} value="" onChange={(event) => { const snapshot = viewSnapshots.find((item) => item.name === event.target.value); if (snapshot) applyViewSnapshot(snapshot); }}><option value="">{text('切换视图')}</option>{viewSnapshots.map((snapshot) => <option key={snapshot.name} value={snapshot.name}>{snapshot.name}</option>)}</select> : null}
                  {selectedResources.length > 0 ? <div className="topology-bulk-actions topology-more-tools-bulk"><span>{selectedResources.length} {text('项已选')}</span><button className="topology-tool-button" disabled={working || !!pendingConnection} onClick={() => void toggleNodes(selectedResources, true)}>{text('启用')}</button><button className="topology-tool-button" disabled={working || !!pendingConnection} onClick={() => void toggleNodes(selectedResources, false)}>{text('停用')}</button><button className="topology-tool-button" disabled={working || !!pendingConnection} onClick={createCanvasGroup}>{text('分组')}</button><button className="topology-tool-button" disabled={working || !!pendingConnection} onClick={toggleLockedSelection}>{text('锁定')}</button><button className="topology-tool-button is-danger" disabled={working || !!pendingConnection} onClick={() => void deleteSelectedResources()}>{text('删除选中')}</button></div> : null}
                </div>
              </details>
            </div>
          </Card>

          {validationOpen ? <ValidationPanel validation={validation} errors={validationErrors} running={validationRunning} diagnostics={topologyDiagnostics} onLocate={locateNode} onLocateRule={locateRule} text={text} /> : null}
          {strategyOpen ? <StrategyPanel strategy={strategy} outbounds={outbounds.data || []} selected={strategyTarget} onChange={updateStrategy} onProbe={() => void probeStrategy()} text={text} /> : null}
          {scenePreview ? <SceneTemplatePreview template={scenePreview} onApply={() => void applySceneTemplate(scenePreview)} onClose={() => setScenePreview(null)} text={text} /> : null}
          {simulatorOpen ? <RouteSimulatorPanel
            inbounds={inbounds.data || []}
            result={simulation}
            sourceId={simulatorSourceId}
            domain={simulatorDomain}
            ip={simulatorIP}
            protocol={simulatorProtocol}
            onSourceChange={setSimulatorSourceId}
            onDomainChange={setSimulatorDomain}
            onIPChange={setSimulatorIP}
            onProtocolChange={setSimulatorProtocol}
            onRun={runSimulation}
            onLocateRule={locateRule}
            text={text}
          /> : null}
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
            onEditResource={() => {
              if (selectedInbound) setEditingInbound(selectedInbound);
              else if (selectedClient && selectedClientInbound) setEditingClient({ inbound: selectedClientInbound, client: selectedClient });
              else if (selectedOutbound) setEditingOutbound(selectedOutbound);
            }}
            onAddClient={() => selectedInbound && setEditingClient({ inbound: selectedInbound })}
            onCopyResource={() => {
              if (selectedInbound) copyInbound(selectedInbound);
              else if (selectedClient && selectedClientInbound) copyClient(selectedClientInbound, selectedClient);
              else if (selectedOutbound) copyOutbound(selectedOutbound);
            }}
            onCreateRoute={() => selectedNode && void createRouteFromNode(selectedNode)}
            onDeleteResource={() => selectedNode && void deleteNode(selectedNode)}
            onPingOutbound={() => selectedOutbound && void pingOutbound(selectedOutbound)}
            pingResult={selectedOutbound && pingResult?.outboundId === selectedOutbound.id ? pingResult.label : undefined}
            affectedRules={affectedRules}
            affectedClients={affectedClients}
            onLocateRule={locateRule}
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
      {editingInbound ? <InboundModal inbound={editingInbound} onClose={() => setEditingInbound(null)} onSaved={() => { setEditingInbound(null); void refreshCanvas(); }} /> : null}
      {editingClient ? <ClientModal inbound={editingClient.inbound} client={editingClient.client} copyFrom={editingClient.copyFrom} onClose={() => setEditingClient(null)} onSaved={() => { setEditingClient(null); void refreshCanvas(); }} /> : null}
      {editingOutbound ? <OutboundModal outbound={editingOutbound} capabilities={outboundCapabilities.data || []} onClose={() => setEditingOutbound(null)} onSaved={() => { setEditingOutbound(null); void refreshCanvas(); }} /> : null}
      {outboundImportOpen ? <OutboundImportModal capabilities={outboundCapabilities.data || []} onClose={() => setOutboundImportOpen(false)} onImported={() => { setOutboundImportOpen(false); void refreshCanvas(); }} /> : null}
    </div>
  );

}

function ValidationPanel({ validation, errors, running, diagnostics, onLocate, onLocateRule, text }: { validation: { xray?: ConfigValidation; singbox?: ConfigValidation } | null; errors: { xray?: string; singbox?: string }; running: boolean; diagnostics: Array<{ id: string; nodeId?: string; ruleId?: number; title: string; message: string }>; onLocate: (nodeId: string) => void; onLocateRule: (id: number) => void; text: (value: string) => string }) {
  const items = [['xray', validation?.xray], ['sing-box', validation?.singbox]] as Array<[string, ConfigValidation | undefined]>;
  return <aside className="topology-inspector topology-validation-panel">
    <div className="topology-inspector-header"><div><div className="topology-inspector-kicker">{text('诊断')}</div><h2>{text('配置检查')}</h2></div></div>
    {running ? <div className="topology-inspector-note">{text('正在检查 Xray 和 sing-box 配置')}</div> : null}
    {!running && !validation ? <div className="topology-inspector-note">{text('点击“检查配置”读取当前配置验证结果')}</div> : null}
    {items.map(([core, result]) => <div key={core} className="topology-validation-item"><div><strong>{core}</strong><StatusBadge enabled={result?.valid === true}>{errors[core === 'xray' ? 'xray' : 'singbox'] ? text('检查失败') : result ? result.valid ? text('通过') : text('失败') : text('未检查')}</StatusBadge></div>{errors[core === 'xray' ? 'xray' : 'singbox'] ? <p>{errors[core === 'xray' ? 'xray' : 'singbox']}</p> : null}{result?.error ? <p>{result.error}</p> : null}{result?.warnings?.map((warning) => <p key={warning}>{text('警告')} · {warning}</p>)}</div>)}
    {diagnostics.length ? <section className="topology-overview-section"><h3>{text('拓扑问题')}</h3>{diagnostics.map((item) => <button key={item.id} className="topology-diagnostic-item" onClick={() => item.ruleId ? onLocateRule(item.ruleId) : item.nodeId && onLocate(item.nodeId)}><b>{item.title}</b><span>{item.message}</span></button>)}</section> : <div className="topology-inspector-note">{text('未发现可定位的拓扑问题')}</div>}
  </aside>;
}

function SceneTemplatePreview({ template, onApply, onClose, text }: { template: SceneTemplate; onApply: () => void; onClose: () => void; text: (value: string) => string }) {
  return <aside className="topology-inspector topology-template-preview"><div className="topology-inspector-header"><div><div className="topology-inspector-kicker">{text('模板预览')}</div><h2>{template.name}</h2></div><button className="icon-button" onClick={onClose} aria-label={text('关闭')}><X className="h-4 w-4" /></button></div><div className="topology-inspector-note">{text('应用前请检查每条规则的目标出站和条件。')}</div><div className="topology-template-preview-list">{template.rules.map((rule, index) => <div key={index} className="topology-diagnostic-item"><b>{index + 1}. {rule.domain || rule.ip || rule.protocol || text('全部流量')}</b><span>{rule.outbound_tag || text('目标出站缺失')} · {rule.enabled === false ? text('停用') : text('启用')}</span></div>)}</div><div className="topology-inspector-actions"><button className="btn secondary" onClick={onClose}>{text('取消')}</button><button className="btn primary" onClick={onApply}>{text('应用模板')}</button></div></aside>;
}

function RuleNodeView({ rules, inbounds, outbounds, onLocate, text }: { rules: RoutingRule[]; inbounds: Inbound[]; outbounds: Outbound[]; onLocate: (id: number) => void; text: (value: string) => string }) {
  return <div className="topology-rule-node-view">{rules.length ? rules.map((rule, index) => {
    const inbound = rule.inbound_id ? inbounds.find((item) => item.id === rule.inbound_id) : undefined;
    const outbound = outbounds.find((item) => item.id === rule.outbound_id || item.tag === rule.outbound_tag);
    return <button key={rule.id} className={clsx('topology-rule-node-card', rule.enabled === false && 'is-disabled')} onClick={() => onLocate(rule.id)}><div className="topology-rule-node-card-header"><span>#{index + 1}</span><b>{rule.remark || text('路由规则') + ' #' + rule.id}</b><StatusBadge enabled={rule.enabled !== false}>{rule.enabled === false ? text('停用') : text('启用')}</StatusBadge></div><div className="topology-rule-node-path"><span>{rule.client_email || inbound?.remark || text('全部入站')}</span><ArrowRight className="h-3 w-3" /><strong>{outbound?.remark || outbound?.tag || rule.outbound_tag || text('缺少出站')}</strong></div><div className="topology-rule-node-conditions">{rule.domain || rule.ip || rule.protocol || rule.rule_set || text('全部流量')}</div></button>;
  }) : <EmptyState title={text('暂无路由规则')} />}</div>;
}

function RouteSimulatorPanel({ inbounds, result, sourceId, domain, ip, protocol, onSourceChange, onDomainChange, onIPChange, onProtocolChange, onRun, onLocateRule, text }: { inbounds: Inbound[]; result: RouteSimulationResult | null; sourceId: string; domain: string; ip: string; protocol: string; onSourceChange: (value: string) => void; onDomainChange: (value: string) => void; onIPChange: (value: string) => void; onProtocolChange: (value: string) => void; onRun: () => void; onLocateRule: (id: number) => void; text: (value: string) => string }) {
  return <aside className="topology-inspector topology-simulator-panel">
    <div className="topology-inspector-header"><div><div className="topology-inspector-kicker">{text('路由诊断')}</div><h2>{text('测试路由')}</h2></div></div>
    <Field label={text('来源入站或客户端')}><select value={sourceId || (inbounds[0] ? 'inbound:' + inbounds[0].id : '')} onChange={(event) => onSourceChange(event.target.value)}>{inbounds.map((inbound) => <optgroup key={inbound.id} label={inbound.remark || inbound.protocol}><option value={'inbound:' + inbound.id}>{text('全部客户端')}</option>{(inbound.clients || []).map((client) => <option key={client.id} value={'client:' + client.id}>{client.email}</option>)}</optgroup>)}</select></Field>
    <Field label={text('目标域名')}><input value={domain} onChange={(event) => onDomainChange(event.target.value)} placeholder="example.com" /></Field>
    <Field label={text('目标 IP')}><input value={ip} onChange={(event) => onIPChange(event.target.value)} placeholder="192.0.2.1" /></Field>
    <Field label={text('协议')}><input value={protocol} onChange={(event) => onProtocolChange(event.target.value)} placeholder="tcp" /></Field>
    <button className="btn primary" onClick={onRun}>{text('开始测试')}</button>
    {result ? <section className="topology-simulation-result"><div className="topology-inspector-path"><span>{result.core || text('未知 Core')}</span><span>→</span><strong>{result.outbound?.remark || result.outbound?.tag || text('默认出站')}</strong></div>{result.matchedRule ? <button className="topology-diagnostic-item" onClick={() => onLocateRule(result.matchedRule!.id)}><b>{text('命中规则')} #{result.matchedRule.id}</b><span>{result.matchedRule.domain || result.matchedRule.ip || result.matchedRule.protocol || text('全部流量')}</span></button> : <div className="topology-inspector-note">{text('未命中可模拟规则，将使用默认出站')}</div>}{result.uncertain ? <div className="topology-inspector-note">{text('结果包含规则集，最终判断需要核心运行时确认')}</div> : null}{result.unmatchedRules.slice(0, 6).map((item) => <button key={item.rule.id} className="topology-diagnostic-item" onClick={() => onLocateRule(item.rule.id)}><b>#{item.rule.id}</b><span>{item.reason}</span></button>)}</section> : null}
  </aside>;
}

function StrategyPanel({ strategy, outbounds, selected, onChange, onProbe, text }: { strategy: StrategyDraft; outbounds: Outbound[]; selected?: Outbound; onChange: (change: Partial<StrategyDraft>) => void; onProbe: () => void; text: (value: string) => string }) {
  const mode = strategy.mode;
  return <aside className="topology-inspector topology-strategy-panel"><div className="topology-inspector-header"><div><div className="topology-inspector-kicker">{text('P3 出口策略')}</div><h2>{text('出口策略工作台')}</h2></div></div><div className="topology-inspector-note">{text('当前为画布预览，策略尚未写入核心配置。')}</div><Field label={text('策略模式')}><select value={mode} onChange={(event) => onChange({ mode: event.target.value as StrategyMode })}><option value="selector">{text('手动选择')}</option><option value="fallback">{text('故障转移')}</option><option value="load-balance">{text('负载均衡')}</option></select></Field><Field label={text('策略名称')}><input value={strategy.name} onChange={(event) => onChange({ name: event.target.value })} /></Field><div className="topology-strategy-outbounds"><strong>{text('候选出站')}</strong>{outbounds.filter((item) => item.tag !== 'migate-system-direct').map((outbound) => <label key={outbound.id}><input type="checkbox" checked={strategy.outboundIds.includes(outbound.id)} onChange={(event) => onChange({ outboundIds: event.target.checked ? [...strategy.outboundIds, outbound.id] : strategy.outboundIds.filter((id) => id !== outbound.id) })} /> <span>{outbound.remark || outbound.tag}</span><small>{strategyHealthLabel(strategy.health.find((sample) => sample.outboundId === outbound.id))}</small></label>)}</div>{mode === 'selector' ? <Field label={text('当前选择')}><select value={strategy.selectedId || ''} onChange={(event) => onChange({ selectedId: Number(event.target.value) || undefined })}><option value="">{text('自动使用第一个')}</option>{outbounds.filter((item) => strategy.outboundIds.includes(item.id)).map((outbound) => <option key={outbound.id} value={outbound.id}>{outbound.remark || outbound.tag}</option>)}</select></Field> : null}<button className="btn secondary" onClick={onProbe}>{text('检测候选出站')}</button><div className="topology-inspector-path"><span>{text('当前预览出口')}</span><span>→</span><strong>{selected?.remark || selected?.tag || text('暂无可用出站')}</strong></div></aside>;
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

function TopologyInspector({ node, rule, source, target, inbounds, outbounds, working, hidden, trafficUnavailable, onClose, onPreviewTarget, onToggle, onSaveRule, onDeleteRule, rules, onMoveRule, onCopyRule, onSaveTemplate, onEditResource, onAddClient, onCopyResource, onCreateRoute, onDeleteResource, onPingOutbound, pingResult, affectedRules, affectedClients, onLocateRule }: {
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
  onEditResource: () => void;
  onAddClient: () => void;
  onCopyResource: () => void;
  onCreateRoute: () => void;
  onDeleteResource: () => void;
  onPingOutbound: () => void;
  pingResult?: string;
  affectedRules: RoutingRule[];
  affectedClients: Client[];
  onLocateRule: (id: number) => void;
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
  const [nodeTab, setNodeTab] = useState<'overview' | 'routes' | 'diagnostics'>('overview');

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
      <Field label={text('规则集')} help={text('当前为保留字段，保存后是否生效取决于核心配置生成能力。')}><textarea rows={2} value={draft.rule_set || ''} onChange={(event) => setDraft({ ...draft, rule_set: event.target.value })} /></Field>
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
    {node.data.kind === 'inbound' || node.data.kind === 'client' || node.data.kind === 'outbound' ? <div className={clsx('topology-inspector-actions', 'topology-resource-actions', 'topology-resource-actions-' + node.data.kind)}>
      <button className="btn secondary" disabled={working} onClick={onEditResource}><Edit2 className="h-4 w-4" />{text('编辑')}</button>
      {node.data.kind === 'inbound' ? <button className="btn secondary" disabled={working} onClick={onAddClient}><UserPlus className="h-4 w-4" />{text('添加客户端')}</button> : null}
      {node.data.kind !== 'outbound' ? <button className="btn secondary" disabled={working} onClick={onCreateRoute}><ArrowRight className="h-4 w-4" />{text('创建路由')}</button> : null}
      {node.data.kind === 'outbound' ? <button className="btn secondary" disabled={working} onClick={onPingOutbound}><Gauge className="h-4 w-4" />{text('测速')}</button> : null}
      <button className="btn secondary" disabled={working} onClick={onCopyResource}><Copy className="h-4 w-4" />{text('复制')}</button>
      <button className="btn danger" disabled={working} onClick={onDeleteResource}><Trash2 className="h-4 w-4" />{text('删除')}</button>
    </div> : null}
    {pingResult ? <div className="topology-inspector-note">{text('最近测速')} · {pingResult}</div> : null}
    <div className="topology-inspector-tabs" role="tablist" aria-label={text('节点信息')}>
      <button className={clsx(nodeTab === 'overview' && 'is-active')} role="tab" aria-selected={nodeTab === 'overview'} onClick={() => setNodeTab('overview')}>{text('概览')}</button>
      <button className={clsx(nodeTab === 'routes' && 'is-active')} role="tab" aria-selected={nodeTab === 'routes'} onClick={() => setNodeTab('routes')}>{text('路由')}</button>
      <button className={clsx(nodeTab === 'diagnostics' && 'is-active')} role="tab" aria-selected={nodeTab === 'diagnostics'} onClick={() => setNodeTab('diagnostics')}>{text('诊断')}</button>
    </div>
    {nodeTab === 'overview' && (node.data.kind === 'outbound' || node.data.kind === 'inbound' || node.data.kind === 'client') ? <section className="topology-overview-section"><h3>{text('影响分析')}</h3><div className="topology-impact-grid"><div><b>{affectedRules.length}</b><span>{text('受影响路由')}</span></div><div><b>{affectedClients.length}</b><span>{text('关联客户端')}</span></div><div><b>{node.data.missing || node.data.invalid ? 1 : 0}</b><span>{text('异常引用')}</span></div></div>{node.data.kind === 'inbound' ? <p>{text('停用或删除此入站会影响')} {affectedClients.length} {text('个客户端和')} {affectedRules.length} {text('条路由')}</p> : null}{node.data.kind === 'client' ? <p>{text('停用或删除此客户端会影响')} {affectedRules.length} {text('条客户端路由')}</p> : null}{node.data.kind === 'outbound' ? <p>{text('停用、修改关键配置或删除此出站会影响')} {affectedRules.length} {text('条路由')}</p> : null}{affectedClients.slice(0, 8).map((client) => <div key={client.id} className="topology-diagnostic-item"><b>{client.email}</b><span>{client.enabled ? text('已启用') : text('已停用')}</span></div>)}{affectedRules.slice(0, 8).map((item) => <button key={item.id} className="topology-diagnostic-item" onClick={() => onLocateRule(item.id)}><b>#{item.id} {item.domain || item.ip || item.protocol || text('全部流量')}</b><span>{item.inbound_tag || item.client_email || text('全部入站')}</span></button>)}{affectedRules.length > 8 ? <p>{text('还有')} {affectedRules.length - 8} {text('条路由')}</p> : null}</section> : null}
    {nodeTab === 'routes' && (node.data.kind === 'inbound' || node.data.kind === 'client') && rules.length > 0 ? <div className="topology-rule-order">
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
    {nodeTab === 'diagnostics' ? <section className="topology-overview-section"><h3>{text('诊断信息')}</h3>{node.data.missing || node.data.invalid ? <div className="topology-inspector-note">{text(node.data.missing ? '请到对应资源页面修复缺失引用。' : '资源与当前 Core 能力不兼容。')}</div> : <p>{text('当前节点没有发现资源级异常。')}</p>}{affectedRules.length ? <>{affectedRules.slice(0, 8).map((item) => <button key={item.id} className="topology-diagnostic-item" onClick={() => onLocateRule(item.id)}><b>#{item.id} {item.domain || item.ip || item.protocol || text('全部流量')}</b><span>{item.outbound_tag || item.inbound_tag || text('关联路由')}</span></button>)}{affectedRules.length > 8 ? <p>{text('还有')} {affectedRules.length - 8} {text('条路由')}</p> : null}</> : <p>{text('当前节点没有关联路由。')}</p>}</section> : null}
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

function topologyNodeCore(node: Node<TopologyNodeData>, inbounds: Inbound[], outbounds: Outbound[]) {
  if (node.data.kind === 'inbound' && node.data.inboundId) {
    const inbound = inbounds.find((item) => item.id === node.data.inboundId);
    return inbound ? inboundCore(inbound) : '';
  }
  if (node.data.kind === 'client' && node.data.inboundId) {
    const inbound = inbounds.find((item) => item.id === node.data.inboundId);
    return inbound ? inboundCore(inbound) : '';
  }
  if (node.data.kind === 'outbound' && node.data.outboundId) {
    const outbound = outbounds.find((item) => item.id === node.data.outboundId);
    if (!outbound) return '';
    const cores = outboundSupportedCores(outbound);
    return cores.length === 1 ? cores[0] : 'mixed';
  }
  return '';
}

function isFirstCollapsedRule(ruleId: number, groups: Array<{ name: string; rules: RoutingRule[] }>, collapsed: Set<string>) {
  return groups.some((group) => collapsed.has(group.name) && group.rules[0]?.id === ruleId);
}

function topologyNodeSupportsCore(node: Node<TopologyNodeData>, core: 'xray' | 'sing-box', inbounds: Inbound[], outbounds: Outbound[]) {
  if (node.data.kind === 'inbound' && node.data.inboundId) {
    const inbound = inbounds.find((item) => item.id === node.data.inboundId);
    return inbound ? inboundCore(inbound) === core : false;
  }
  if (node.data.kind === 'client' && node.data.inboundId) {
    const inbound = inbounds.find((item) => item.id === node.data.inboundId);
    return inbound ? inboundCore(inbound) === core : false;
  }
  if (node.data.kind === 'outbound' && node.data.outboundId) {
    const outbound = outbounds.find((item) => item.id === node.data.outboundId);
    return outbound ? outboundSupportedCores(outbound).includes(core) : false;
  }
  return false;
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

function isEditableTarget(target: EventTarget | null) {
  const element = target as HTMLElement | null;
  return !!element && (element.tagName === 'INPUT' || element.tagName === 'TEXTAREA' || element.tagName === 'SELECT' || element.isContentEditable);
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

function readCanvasGroups(): CanvasGroup[] {
  try {
    const value = JSON.parse(window.localStorage.getItem(topologyStorageKey('canvas-groups')) || '[]');
    return Array.isArray(value) ? value.filter((item) => item && typeof item.id === 'string' && Array.isArray(item.nodeIds)) : [];
  } catch { return []; }
}

function writeCanvasGroups(groups: CanvasGroup[]) {
  try { window.localStorage.setItem(topologyStorageKey('canvas-groups'), JSON.stringify(groups)); } catch { /* local view persistence is best effort */ }
}

function readViewSnapshots(): CanvasViewSnapshot[] {
  try {
    const value = JSON.parse(window.localStorage.getItem(topologyStorageKey('view-snapshots')) || '[]');
    return Array.isArray(value) ? value.filter((item) => item && typeof item.name === 'string' && item.positions) : [];
  } catch { return []; }
}

function writeViewSnapshots(snapshots: CanvasViewSnapshot[]) {
  try { window.localStorage.setItem(topologyStorageKey('view-snapshots'), JSON.stringify(snapshots)); } catch { /* local view persistence is best effort */ }
}

function readLockedNodeIds(): string[] {
  try {
    const value = JSON.parse(window.localStorage.getItem(topologyStorageKey('locked-nodes')) || '[]');
    return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : [];
  } catch { return []; }
}

function writeLockedNodeIds(ids: string[]) {
  try { window.localStorage.setItem(topologyStorageKey('locked-nodes'), JSON.stringify(ids)); } catch { /* local view persistence is best effort */ }
}

function readCollapsedRouteGroups(): string[] {
  try {
    const value = JSON.parse(window.localStorage.getItem(topologyStorageKey('collapsed-route-groups')) || '[]');
    return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : [];
  } catch { return []; }
}

function writeCollapsedRouteGroups(groups: string[]) {
  try { window.localStorage.setItem(topologyStorageKey('collapsed-route-groups'), JSON.stringify(groups)); } catch { /* local view persistence is best effort */ }
}

function readSceneTemplates(): SceneTemplate[] {
  try {
    const value = JSON.parse(window.localStorage.getItem(topologyStorageKey('scene-templates')) || '[]');
    return Array.isArray(value) ? value.filter((item) => item && typeof item.name === 'string' && Array.isArray(item.rules)) : [];
  } catch { return []; }
}

function writeSceneTemplates(templates: SceneTemplate[]) {
  try { window.localStorage.setItem(topologyStorageKey('scene-templates'), JSON.stringify(templates)); } catch { /* local view persistence is best effort */ }
}

function readStrategyDraft(): StrategyDraft {
  try {
    const value = JSON.parse(window.localStorage.getItem(topologyStorageKey('strategy-draft')) || '{}');
    return { name: typeof value.name === 'string' ? value.name : '默认出口策略', mode: value.mode === 'fallback' || value.mode === 'load-balance' ? value.mode : 'selector', outboundIds: Array.isArray(value.outboundIds) ? value.outboundIds.filter((id: unknown): id is number => typeof id === 'number') : [], selectedId: typeof value.selectedId === 'number' ? value.selectedId : undefined, health: Array.isArray(value.health) ? value.health : [] };
  } catch { return { name: '默认出口策略', mode: 'selector', outboundIds: [], health: [] }; }
}

function writeStrategyDraft(strategy: StrategyDraft) {
  try { window.localStorage.setItem(topologyStorageKey('strategy-draft'), JSON.stringify(strategy)); } catch { /* local strategy persistence is best effort */ }
}

function readLayoutDensity(): LayoutDensity {
  try {
    const value = window.localStorage.getItem(topologyStorageKey('layout-density'));
    return value === 'compact' || value === 'spacious' ? value : 'comfortable';
  } catch {
    return 'comfortable';
  }
}

function writeLayoutDensity(density: LayoutDensity) {
  try { window.localStorage.setItem(topologyStorageKey('layout-density'), density); } catch { /* local view persistence is best effort */ }
}

export function topologyRateLabel(sample: TrafficV2Realtime | undefined, text: (value: string) => string, unavailable = false) {
  if (unavailable) return trafficStatusLabel('unavailable', text);
  return sample?.status === 'ok' ? realtimeRateLabel(sample.rate_up, sample.rate_down) : trafficStatusLabel(sample?.status, text);
}

export function topologyNodeHasActivity(node: Node<TopologyNodeData>, nodes: Array<Node<TopologyNodeData>>, edges: Array<Edge<TopologyEdgeData>>) {
  if (node.data.kind === 'inbound' || node.data.kind === 'client') {
    return node.data.realtime?.status === 'ok' && Number(node.data.realtime.rate_total || 0) > 0;
  }
  if (node.data.kind !== 'outbound') return false;
  const nodeById = new Map(nodes.map((item) => [item.id, item]));
  return edges.some((edge) => {
    if (edge.target !== node.id || edge.data?.enabled === false || edge.data?.kind === 'client-inherits') return false;
    const source = nodeById.get(edge.source);
    return !!source && (source.data.kind === 'inbound' || source.data.kind === 'client') && source.data.realtime?.status === 'ok' && Number(source.data.realtime.rate_total || 0) > 0;
  });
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

function writeNodePositionMap(key: string, positions: Record<string, { x: number; y: number }>) {
  try { window.localStorage.setItem(key, JSON.stringify(positions)); } catch { /* local view persistence is best effort */ }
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
          <div className="topology-node-title" title={data.title}>{data.title}</div>
          {data.subtitle ? <div className="topology-node-subtitle">{data.subtitle}</div> : null}
        </div>
        <StatusBadge enabled={data.enabled}>{data.missing ? text('缺失') : undefined}</StatusBadge>
        {data.quickActions ? <div className="topology-node-quick-actions" onClick={(event) => event.stopPropagation()} onMouseDown={(event) => event.stopPropagation()}>
          <button type="button" title={text('编辑')} aria-label={text('编辑')} onClick={() => data.quickActions?.onEdit?.()}><Edit2 className="h-3 w-3" /></button>
          {data.quickActions.onCreateRoute ? <button type="button" title={text('创建路由')} aria-label={text('创建路由')} onClick={() => data.quickActions?.onCreateRoute?.()}><ArrowRight className="h-3 w-3" /></button> : null}
          <button type="button" title={text('复制')} aria-label={text('复制')} onClick={() => data.quickActions?.onCopy?.()}><Copy className="h-3 w-3" /></button>
        </div> : null}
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
    {current ? <div className="topology-revision-diff"><strong>{text('与上一版本对比')}</strong>{revisionDiffSummary(current, previous).map((item) => <div key={item.core} className={item.changed === true ? 'is-changed' : item.changed === false ? 'is-unchanged' : 'is-unavailable'}><b>{item.core}</b><span>{text(item.label)}</span><small>{item.applyStatus} · {item.verifyStatus}</small></div>)}</div> : null}
  </Card>;
}

export function revisionDiffSummary(current: ConfigRevision, previous?: ConfigRevision) {
  return (current.cores || []).map((core) => {
    const before = previous?.cores?.find((item) => item.core === core.core);
    const comparable = !!before?.generated_hash && !!core.generated_hash;
    return { core: core.core, changed: comparable ? before!.generated_hash !== core.generated_hash : undefined, label: comparable ? before!.generated_hash !== core.generated_hash ? '配置哈希已变化' : '配置哈希未变化' : '没有可比较的前序版本', applyStatus: core.apply_status, verifyStatus: core.verify_status };
  });
}

export function shouldUseLightweightLayout(nodes: Array<Node<TopologyNodeData>>, edges: Array<Edge<TopologyEdgeData>>) {
  return nodes.length <= lightweightLayoutNodeLimit && edges.length <= lightweightLayoutEdgeLimit;
}

export function applyLightweightLayout(nodes: Array<Node<TopologyNodeData>>, edges: Array<Edge<TopologyEdgeData>>, density: LayoutDensity = 'comfortable') {
  const spacing = density === 'compact'
    ? { inboundX: 0, clientX: 300, outboundX: 600, gap: 18 }
    : density === 'spacious'
      ? { inboundX: 0, clientX: 460, outboundX: 940, gap: 54 }
      : { inboundX: 0, clientX: 380, outboundX: 760, gap: 34 };
  const byId = new Map(nodes.map((node) => [node.id, node]));
  const inboundIds = nodes.filter((node) => node.data.kind === 'inbound' || node.data.kind === 'missing-inbound').map((node) => node.id);
  const clientIds = nodes.filter((node) => node.data.kind === 'client' || node.data.kind === 'missing-client').map((node) => node.id);
  const outboundIds = nodes.filter((node) => node.data.kind === 'outbound' || node.data.kind === 'missing-outbound').map((node) => node.id);
  const positioned = new Map<string, { x: number; y: number }>();
  placeColumn(orderByConnectivity(inboundIds, edges), spacing.inboundX, positioned, byId, spacing.gap);
  placeColumn(orderByConnectivity(clientIds, edges), spacing.clientX, positioned, byId, spacing.gap);
  placeColumn(orderByConnectivity(outboundIds, edges), spacing.outboundX, positioned, byId, spacing.gap);
  const remaining = nodes.filter((node) => !positioned.has(node.id)).map((node) => node.id);
  placeColumn(remaining, clientIds.length ? spacing.clientX : spacing.inboundX, positioned, byId, spacing.gap);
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

function placeColumn(ids: string[], x: number, positioned: Map<string, { x: number; y: number }>, byId: Map<string, Node<TopologyNodeData>>, gap: number) {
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
    type: edge.type || 'smoothstep',
    labelShowBg: edge.label ? true : edge.labelShowBg,
    labelBgPadding: edge.label ? [6, 3] : edge.labelBgPadding,
    labelBgBorderRadius: edge.label ? 5 : edge.labelBgBorderRadius,
    labelBgStyle: edge.label ? { fill: 'rgb(var(--surface))', fillOpacity: 0.94, stroke: 'rgb(var(--line))', strokeWidth: 1 } : edge.labelBgStyle,
    labelStyle: edge.label ? { fill: 'rgb(var(--muted))', fontSize: 10, fontWeight: 650 } : edge.labelStyle,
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

export function clampContextMenuPosition(
  x: number,
  y: number,
  viewportWidth = typeof window === 'undefined' ? 0 : window.innerWidth,
  viewportHeight = typeof window === 'undefined' ? 0 : window.innerHeight,
) {
  const inset = 8;
  if (!viewportWidth || !viewportHeight) return { x, y };
  return {
    x: Math.max(inset, Math.min(x, viewportWidth - contextMenuWidth - inset)),
    y: Math.max(inset, Math.min(y, viewportHeight - contextMenuHeight - inset)),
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

import type { Edge, Node } from '@xyflow/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, type ReactNode } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { RoutingRule } from '../api/types';
import { ToastProvider } from '../components/ui';
import { I18nProvider } from '../lib/i18n';
import TopologyPage from './TopologyPage';
import type { TopologyEdgeData, TopologyNodeData } from './topologyGraph';

type CanvasNode = Node<TopologyNodeData>;
type CanvasEdge = Edge<TopologyEdgeData>;
const canvas = vi.hoisted(() => ({ props: null as null | {
  nodes: CanvasNode[];
  edges: CanvasEdge[];
  onConnect: (connection: { source: string; target: string }) => void;
  onConnectStart: (event: unknown, state: { nodeId: string | null; handleType: 'source' | 'target' | null }) => void;
  onConnectEnd: (event: unknown, state: { toHandle: unknown; isValid: boolean }) => void;
  onEdgeClick: (event: unknown, edge: CanvasEdge) => void;
  onNodeContextMenu: (event: unknown, node: CanvasNode) => void;
  onEdgeContextMenu: (event: unknown, edge: CanvasEdge) => void;
  onPaneContextMenu: (event: unknown) => void;
  onNodeClick: (event: unknown, node: CanvasNode) => void;
  onBeforeDelete: (selection: { nodes: CanvasNode[]; edges: CanvasEdge[] }) => Promise<boolean>;
  onNodesChange: (changes: Array<{ id: string; type: string; selected?: boolean }>) => void;
} }));

vi.mock('@xyflow/react', async (importOriginal) => ({
  ...await importOriginal<typeof import('@xyflow/react')>(),
  ReactFlow: (props: NonNullable<typeof canvas.props> & { children: ReactNode }) => {
    canvas.props = props;
    return <div />;
  },
}));

vi.mock('../components/ui', async (importOriginal) => ({
  ...await importOriginal<typeof import('../components/ui')>(),
  useConfirm: () => async () => true,
}));

const api = vi.hoisted(() => ({
  inbounds: vi.fn(async () => [{ id: 1, protocol: 'vless', port: 443, enabled: true, remark: 'edge' }]),
  outbounds: vi.fn(async () => [{ id: 1, tag: 'direct', protocol: 'freedom', enabled: true }]),
  inboundCapabilities: vi.fn(async () => [{ protocol: 'vless', credential_type: 'uuid', subscription: 'full' }]),
  outboundCapabilities: vi.fn(async () => []),
  xrayValidate: vi.fn(async () => ({ target: 'xray', valid: true })),
  singboxValidate: vi.fn(async () => ({ target: 'singbox', valid: true })),
  deleteInbound: vi.fn(async () => ({ status: 'deleted' })),
  deleteClient: vi.fn(async () => ({ status: 'deleted' })),
  deleteOutbound: vi.fn(async () => ({ status: 'deleted' })),
  routingRules: vi.fn<() => Promise<RoutingRule[]>>(),
  createRoutingRule: vi.fn<(body: Record<string, unknown>) => Promise<RoutingRule>>(),
  updateRoutingRule: vi.fn<(id: number, body: Record<string, unknown>) => Promise<RoutingRule>>(),
  deleteRoutingRule: vi.fn<(id: number) => Promise<object>>(),
  trafficV2Snapshot: vi.fn(async () => null),
  xrayStatus: vi.fn(async () => ({})),
  singboxStatus: vi.fn(async () => ({})),
}));
vi.mock('../api/endpoints', () => ({ api }));

let container: HTMLDivElement;
let root: Root;
let queryClient: QueryClient;
let stored: RoutingRule[];

beforeEach(() => {
  let nextId = 3;
  stored = [1, 2, 3].map((id) => ({ id, inbound_id: 1, outbound_id: 1, outbound_tag: 'direct', domain: 'example' + id + '.com', enabled: true }));
  api.routingRules.mockImplementation(async () => stored.map((rule) => ({ ...rule })));
  api.createRoutingRule.mockImplementation(async ({ before_rule_id, ...body }) => {
    const rule = { ...body, id: ++nextId } as RoutingRule;
    const index = before_rule_id ? stored.findIndex((item) => item.id === before_rule_id) : stored.length;
    if (index < 0) throw new Error('missing order anchor');
    stored.splice(index, 0, rule);
    return rule;
  });
  api.updateRoutingRule.mockImplementation(async (id, body) => {
    const index = stored.findIndex((item) => item.id === id);
    if (index < 0) throw new Error('missing rule');
    stored[index] = { ...stored[index], ...body };
    return stored[index];
  });
  api.deleteRoutingRule.mockImplementation(async (id) => {
    stored = stored.filter((rule) => rule.id !== id);
    return { status: 'deleted' };
  });
  container = document.createElement('div');
  document.body.appendChild(container);
  root = createRoot(container);
  queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  act(() => root.render(<I18nProvider><QueryClientProvider client={queryClient}>
    <ToastProvider><TopologyPage /></ToastProvider>
  </QueryClientProvider></I18nProvider>));
});

afterEach(() => {
  act(() => root.unmount());
  queryClient.clear();
  container.remove();
  canvas.props = null;
  vi.clearAllMocks();
  localStorage.clear();
});

function button(label: string) {
  return [...container.querySelectorAll('button')].find((item) => item.textContent === label);
}

function setInputValue(input: HTMLInputElement, value: string) {
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
  setter?.call(input, value);
  input.dispatchEvent(new Event('input', { bubbles: true }));
  input.dispatchEvent(new Event('change', { bubbles: true }));
}

async function click(label: string) {
  await vi.waitFor(() => expect(button(label)?.disabled).toBe(false));
  act(() => button(label)?.click());
}

describe('topology canvas route writes', () => {
  it('highlights compatible outbounds while a connection is being dragged', async () => {
    await vi.waitFor(() => expect(canvas.props?.nodes.length).toBe(2));
    expect(container.textContent).not.toContain('拖动连接点创建路由');

    act(() => canvas.props!.onConnectStart(null, { nodeId: 'inbound:1', handleType: 'source' }));
    expect(canvas.props!.nodes.find((node) => node.id === 'outbound:direct')?.className).toContain('topology-node-connect-compatible');

    act(() => canvas.props!.onConnectEnd(null, { toHandle: null, isValid: false }));
    expect(canvas.props!.nodes.find((node) => node.id === 'outbound:direct')?.className || '').not.toContain('topology-node-connect-compatible');
  });

  it('creates a pending route from the selected source node through the inspector', async () => {
    await vi.waitFor(() => expect(canvas.props?.nodes.length).toBe(2));
    act(() => canvas.props!.onNodeClick?.(null, canvas.props!.nodes.find((node) => node.id === 'inbound:1')!));
    await click('创建路由');
    expect(canvas.props?.edges.some((edge) => edge.data?.pending)).toBe(true);
    expect(container.textContent).toContain('待保存路由');
    await click('保存路由');
    await vi.waitFor(() => expect(api.createRoutingRule).toHaveBeenCalledWith(expect.objectContaining({ inbound_id: 1, outbound_id: 1, enabled: true })));
  });

  it('opens the shared inbound editor from the node inspector', async () => {
    await vi.waitFor(() => expect(canvas.props?.nodes.length).toBe(2));
    act(() => canvas.props!.onNodeClick(null, canvas.props!.nodes.find((node) => node.id === 'inbound:1')!));
    await click('编辑');
    const dialog = container.querySelector<HTMLElement>('[role="dialog"]');
    expect(dialog?.textContent).toContain('编辑节点');
    expect([...dialog!.querySelectorAll<HTMLInputElement>('input')].some((input) => input.value === 'edge')).toBe(true);
  });

  it('exposes node quick actions and separates inspector details into tabs', async () => {
    await vi.waitFor(() => expect(canvas.props?.nodes.length).toBe(2));
    const inbound = canvas.props!.nodes.find((node) => node.id === 'inbound:1')!;
    act(() => inbound.data.quickActions?.onEdit?.());
    expect(container.querySelector('[role="dialog"]')?.textContent).toContain('编辑节点');

    act(() => canvas.props!.onNodeClick(null, inbound));
    await click('路由');
    expect(container.textContent).toContain('路由优先级');
    await click('诊断');
    expect(container.textContent).toContain('诊断信息');
  });

  it('deletes a selected inbound only after the inspector confirmation flow', async () => {
    await vi.waitFor(() => expect(canvas.props?.nodes.length).toBe(2));
    act(() => canvas.props!.onNodeClick(null, canvas.props!.nodes.find((node) => node.id === 'inbound:1')!));
    await click('删除');
    await vi.waitFor(() => expect(api.deleteInbound).toHaveBeenCalledWith(1));
  });

  it('runs both core validators from the canvas and opens the diagnostics panel', async () => {
    await vi.waitFor(() => expect(canvas.props?.nodes.length).toBe(2));
    await click('检查配置');
    await vi.waitFor(() => expect(api.xrayValidate).toHaveBeenCalledTimes(1));
    expect(api.singboxValidate).toHaveBeenCalledTimes(1);
    await vi.waitFor(() => expect(container.textContent).toContain('通过'));
    expect(container.textContent).toContain('配置检查');
  });

  it('shows a per-core failure when one validation request fails', async () => {
    api.xrayValidate.mockRejectedValueOnce(new Error('invalid config'));
    await vi.waitFor(() => expect(canvas.props?.nodes.length).toBe(2));
    await click('检查配置');
    await vi.waitFor(() => expect(container.textContent).toContain('Xray 配置检查失败'));
    expect(container.textContent).toContain('检查失败');
    expect(container.textContent).toContain('sing-box');
  });

  it('opens the route simulator from the canvas toolbar', async () => {
    await vi.waitFor(() => expect(canvas.props?.nodes.length).toBe(2));
    await click('测试路由');
    expect(container.textContent).toContain('路由诊断');
    expect(container.textContent).toContain('开始测试');
  });

  it('simulates route matching and reports the first matching outbound', async () => {
    stored = [
      { id: 1, inbound_id: 1, outbound_id: 1, outbound_tag: 'direct', domain: 'blocked.example', enabled: true },
      { id: 2, inbound_id: 1, outbound_id: 1, outbound_tag: 'direct', domain: 'video.example', enabled: true },
    ];
    api.routingRules.mockImplementation(async () => stored.map((rule) => ({ ...rule })));
    queryClient.setQueryData(['routing-rules'], stored.map((rule) => ({ ...rule })));
    await vi.waitFor(() => expect(canvas.props?.nodes.length).toBe(2));
    await click('测试路由');
    const inputs = container.querySelectorAll<HTMLInputElement>('.topology-simulator-panel input');
    act(() => {
      setInputValue(inputs[0], 'video.example');
    });
    await click('开始测试');
    await vi.waitFor(() => expect(container.querySelector('.topology-simulation-result')?.textContent).toContain('命中规则 #2'));
  });

  it('searches for a route and focuses its source in the canvas', async () => {
    await vi.waitFor(() => expect(canvas.props?.nodes.length).toBe(2));
    const search = container.querySelector<HTMLInputElement>('.topology-global-search input');
    expect(search).not.toBeNull();
    act(() => {
      setInputValue(search!, 'example1.com');
    });
    await vi.waitFor(() => expect(container.textContent).toContain('example1.com'));
    const result = [...container.querySelectorAll<HTMLButtonElement>('.topology-global-search-results button')].find((item) => item.textContent?.includes('example1.com'));
    expect(result).toBeDefined();
    act(() => result?.click());
    expect(container.querySelector('.topology-inspector')?.textContent).toContain('路由规则 #1');
    expect(canvas.props?.edges.find((edge) => edge.data?.ruleId === 1)?.className).toContain('topology-edge-focus');
  });

  it('shows outbound impact analysis with affected routes', async () => {
    await vi.waitFor(() => expect(canvas.props?.nodes.length).toBe(2));
    act(() => canvas.props!.onNodeClick(null, canvas.props!.nodes.find((node) => node.id === 'outbound:direct')!));
    expect(container.textContent).toContain('影响分析');
    expect(container.textContent).toContain('3 条路由');
  });

  it('filters the canvas by resource type', async () => {
    await vi.waitFor(() => expect(canvas.props?.nodes.length).toBe(2));
    const selects = container.querySelectorAll<HTMLSelectElement>('.topology-filter-actions select');
    act(() => {
      const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')?.set;
      setter?.call(selects[2], 'outbound');
      selects[2].dispatchEvent(new Event('change', { bubbles: true }));
    });
    await vi.waitFor(() => expect(canvas.props?.nodes.every((node) => node.data.kind === 'outbound')).toBe(true));
  });

  it('keeps node and route selection highlighted between the canvas and inspector', async () => {
    await vi.waitFor(() => expect(canvas.props?.nodes.length).toBe(2));
    const inbound = canvas.props!.nodes.find((node) => node.id === 'inbound:1')!;
    act(() => canvas.props!.onNodeClick(null, inbound));
    expect(canvas.props!.nodes.find((node) => node.id === inbound.id)?.selected).toBe(true);

    const routeEdge = canvas.props!.edges.find((edge) => edge.data?.ruleId === 1)!;
    act(() => canvas.props!.onEdgeClick(null, routeEdge));
    expect(canvas.props!.edges.find((edge) => edge.data?.ruleId === 1)?.selected).toBe(true);
    expect(canvas.props!.nodes.find((node) => node.id === routeEdge.source)?.selected).toBe(true);
    expect(canvas.props!.nodes.find((node) => node.id === routeEdge.target)?.selected).toBe(true);
  });

  it('provides a single action to clear all canvas filters', async () => {
    await vi.waitFor(() => expect(canvas.props?.nodes.length).toBe(2));
    const selects = container.querySelectorAll<HTMLSelectElement>('.topology-filter-actions select');
    act(() => {
      const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')?.set;
      setter?.call(selects[0], 'xray');
      selects[0].dispatchEvent(new Event('change', { bubbles: true }));
    });
    await vi.waitFor(() => expect(button('清除筛选')?.disabled).toBe(false));
    await click('清除筛选');
    await vi.waitFor(() => expect(button('清除筛选')?.disabled).toBe(true));
  });

  it('supports keyboard search focus and node context actions', async () => {
    await vi.waitFor(() => expect(canvas.props?.nodes.length).toBe(2));
    act(() => window.dispatchEvent(new KeyboardEvent('keydown', { key: 'f', ctrlKey: true })));
    expect(document.activeElement).toBe(container.querySelector('.topology-global-search input'));

    const preventDefault = vi.fn();
    act(() => canvas.props!.onNodeContextMenu({ preventDefault, clientX: 120, clientY: 80 }, canvas.props!.nodes[0]));
    expect(preventDefault).toHaveBeenCalled();
    expect(container.querySelector('.topology-context-menu')?.textContent).toContain('编辑');
    act(() => canvas.props!.onPaneContextMenu({ preventDefault }));
    expect(container.querySelector('.topology-context-menu')).toBeNull();
  });

  it('shows keyboard shortcut help in the canvas help popover', async () => {
    await vi.waitFor(() => expect(canvas.props?.nodes.length).toBe(2));
    const shortcuts = container.querySelector('.topology-shortcut-help');
    expect(shortcuts?.textContent).toContain('Ctrl / ⌘F');
    expect(shortcuts?.textContent).toContain('Delete');
    expect(shortcuts?.textContent).toContain('Esc');
  });

  it('keeps the bottom toolbar compact and moves secondary actions into More', async () => {
    await vi.waitFor(() => expect(canvas.props?.nodes.length).toBe(2));
    const toolbar = container.querySelector('.topology-bottom-toolbar');
    expect(toolbar).not.toBeNull();
    expect(toolbar?.querySelector('.topology-more-tools')).not.toBeNull();
    expect(toolbar?.querySelector('.topology-more-tools > summary')?.textContent).toBe('更多');
    expect(toolbar?.querySelector('.topology-more-tools-panel')?.textContent).toContain('保存视图');
  });

  it('persists the selected layout density for future auto layouts', async () => {
    await vi.waitFor(() => expect(canvas.props?.nodes.length).toBe(2));
    const density = container.querySelector<HTMLSelectElement>('.topology-density-select');
    expect(density).not.toBeNull();
    act(() => {
      const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')?.set;
      setter?.call(density, 'spacious');
      density?.dispatchEvent(new Event('change', { bubbles: true }));
    });
    expect(localStorage.getItem('migate-topology-layout-density-v1')).toBe('spacious');
  });

  it('keeps both endpoints visible in the issue filter for an incompatible route', async () => {
    await vi.waitFor(() => expect(canvas.props?.nodes.length).toBe(2));
    queryClient.setQueryData(['outbounds'], [{ id: 8, tag: 'singbox-hy2', protocol: 'hysteria2', enabled: true }]);
    queryClient.setQueryData(['routing-rules'], [{ id: 9, inbound_id: 1, outbound_id: 8, outbound_tag: 'singbox-hy2', enabled: true }]);
    await vi.waitFor(() => expect(canvas.props?.edges.some((edge) => edge.data?.invalidTarget)).toBe(true));
    const status = container.querySelectorAll<HTMLSelectElement>('.topology-filter-actions select')[1];
    act(() => {
      const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')?.set;
      setter?.call(status, 'issues');
      status.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await vi.waitFor(() => expect(canvas.props?.nodes.map((node) => node.id).sort()).toEqual(['inbound:1', 'outbound:singbox-hy2']));
  });

  it('collapses route groups while keeping the group entry visible', async () => {
    await vi.waitFor(() => expect(canvas.props?.edges.filter((edge) => edge.data?.ruleId)).toHaveLength(3));
    await click('资源库');
    const groupButton = [...container.querySelectorAll<HTMLButtonElement>('.topology-rule-group-row > button:first-child')].find((item) => item.textContent?.includes('direct'));
    expect(groupButton).toBeDefined();
    act(() => groupButton?.click());
    await vi.waitFor(() => expect(canvas.props?.edges.filter((edge) => edge.data?.ruleId)).toHaveLength(1));
    expect(container.textContent).toContain('3 条规则');
  });

  it('saves and restores a canvas view snapshot', async () => {
    const prompt = vi.spyOn(window, 'prompt').mockReturnValue('监控视图');
    await vi.waitFor(() => expect(canvas.props?.nodes.length).toBe(2));
    await click('保存视图');
    expect(localStorage.getItem('migate-topology-view-snapshots-v1')).toContain('监控视图');
    expect(container.querySelector('.topology-view-select')).not.toBeNull();
    prompt.mockRestore();
  });

  it('previews a scene template made from the selected source routes', async () => {
    const prompt = vi.spyOn(window, 'prompt').mockReturnValue('流媒体场景');
    await vi.waitFor(() => expect(canvas.props?.nodes.length).toBe(2));
    act(() => canvas.props!.onNodeClick(null, canvas.props!.nodes.find((node) => node.id === 'inbound:1')!));
    await click('资源库');
    await click('保存当前路由');
    expect(container.textContent).toContain('流媒体场景');
    expect(container.textContent).toContain('模板预览');
    prompt.mockRestore();
  });

  it('switches between topology and rule node views and locates a rule', async () => {
    await vi.waitFor(() => expect(canvas.props?.nodes.length).toBe(2));
    await click('规则视图');
    expect(container.querySelector('.topology-rule-node-view')).not.toBeNull();
    expect(container.textContent).toContain('example1.com');
    await click('拓扑视图');
    expect(container.querySelector('.topology-rule-node-view')).toBeNull();
  });

  it('opens the P3 exit strategy workbench and shows preview-only semantics', async () => {
    await vi.waitFor(() => expect(canvas.props?.nodes.length).toBe(2));
    await click('出口策略');
    expect(container.textContent).toContain('出口策略工作台');
    expect(container.textContent).toContain('策略尚未写入核心配置');
    expect(container.textContent).toContain('故障转移');
  });

  it('lets the user cancel or save a dragged connection without writing on drop', async () => {
    await vi.waitFor(() => expect(canvas.props?.nodes.length).toBe(2));
    const connect = () => canvas.props!.onConnect({ source: 'inbound:1', target: 'outbound:direct' });

    act(connect);
    expect(api.createRoutingRule).not.toHaveBeenCalled();
    expect(canvas.props?.edges.some((edge) => edge.data?.pending)).toBe(true);
    await click('取消');
    expect(canvas.props?.edges.some((edge) => edge.data?.pending)).toBe(false);

    act(connect);
    await click('保存路由');
    await vi.waitFor(() => expect(stored[stored.length - 1]).toMatchObject({ inbound_id: 1, outbound_id: 1, enabled: true }));
    expect(api.createRoutingRule).toHaveBeenCalledTimes(1);
  });

  it('protects selected nodes and replays edits after restoring multiple deleted rules', async () => {
    await vi.waitFor(() => expect(canvas.props?.edges.filter((edge) => edge.data?.ruleId)).toHaveLength(3));
    const edges = canvas.props!.edges.filter((edge) => edge.data?.ruleId === 1 || edge.data?.ruleId === 2);
    await act(async () => canvas.props!.onBeforeDelete({ nodes: canvas.props!.nodes, edges }));
    expect(api.deleteRoutingRule).not.toHaveBeenCalled();

    act(() => canvas.props!.onEdgeClick(null, edges[0]));
    act(() => container.querySelector<HTMLInputElement>('.topology-inspector input[type=checkbox]')?.click());
    await click('保存路由');
    await vi.waitFor(() => expect(button('删除')?.disabled).toBe(false));

    await act(async () => canvas.props!.onBeforeDelete({ nodes: [], edges }));
    expect(stored.map((rule) => rule.id)).toEqual([3]);
    await click('撤销');
    await vi.waitFor(() => expect(stored.map((rule) => rule.id)).toEqual([4, 3]));
    await click('撤销');
    await vi.waitFor(() => expect(stored.map((rule) => rule.id)).toEqual([5, 4, 3]));
    expect(stored[0].enabled).toBe(false);
    await click('撤销');
    await vi.waitFor(() => expect(stored[0].enabled).toBe(true));
    expect(api.updateRoutingRule.mock.calls.map(([id]) => id)).toEqual([1, 5]);
    await click('重做');
    await vi.waitFor(() => expect(stored[0].enabled).toBe(false));
  });
});

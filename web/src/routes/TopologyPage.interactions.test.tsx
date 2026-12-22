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
  onBeforeDelete: (selection: { nodes: CanvasNode[]; edges: CanvasEdge[] }) => Promise<boolean>;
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
});

function button(label: string) {
  return [...container.querySelectorAll('button')].find((item) => item.textContent === label);
}

async function click(label: string) {
  await vi.waitFor(() => expect(button(label)?.disabled).toBe(false));
  act(() => button(label)?.click());
}

describe('topology canvas route writes', () => {
  it('guides a dragged connection and highlights compatible outbounds', async () => {
    await vi.waitFor(() => expect(canvas.props?.nodes.length).toBe(2));
    expect(container.textContent).toContain('拖动连接点创建路由');

    act(() => canvas.props!.onConnectStart(null, { nodeId: 'inbound:1', handleType: 'source' }));
    expect(container.textContent).toContain('请选择高亮的出站节点');
    expect(canvas.props!.nodes.find((node) => node.id === 'outbound:direct')?.className).toContain('topology-node-connect-compatible');

    act(() => canvas.props!.onConnectEnd(null, { toHandle: null, isValid: false }));
    expect(canvas.props!.nodes.find((node) => node.id === 'outbound:direct')?.className || '').not.toContain('topology-node-connect-compatible');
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

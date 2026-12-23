import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, Profiler } from 'react';
import { createRoot } from 'react-dom/client';
import { expect, it, vi } from 'vitest';
import { ToastProvider } from '../components/ui';
import { I18nProvider } from '../lib/i18n';
import TopologyPage from './TopologyPage';

vi.mock('../api/endpoints', () => ({
  api: {
    inbounds: async () => [],
    outbounds: async () => [{ id: 1, tag: 'direct', protocol: 'freedom', enabled: true }],
    routingRules: async () => [],
    trafficV2Snapshot: async () => null,
    xrayStatus: async () => ({}),
    singboxStatus: async () => ({}),
  },
}));

it('renders the real canvas and keeps resource selection working without user-created nodes', async () => {
  vi.stubGlobal('ResizeObserver', class {
    observe() {}
    unobserve() {}
    disconnect() {}
  });
  const container = document.createElement('div');
  document.body.appendChild(container);
  const onUncaughtError = vi.fn();
  const root = createRoot(container, { onUncaughtError });
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  queryClient.setQueryData(['inbounds'], []);
  queryClient.setQueryData(['outbounds'], [{ id: 1, tag: 'direct', protocol: 'freedom', enabled: true }]);
  queryClient.setQueryData(['routing-rules'], []);
  queryClient.setQueryData(['traffic-v2-snapshot'], null);
  queryClient.setQueryData(['xray', 'status'], {});
  queryClient.setQueryData(['singbox', 'status'], {});
  let updateCount = 0;
  const onRender = () => {
    if (++updateCount > 40) throw new Error('The canvas keeps re-rendering without a user action');
  };
  try {
    await act(async () => root.render(
      <I18nProvider><QueryClientProvider client={queryClient}><ToastProvider>
        <Profiler id="topology" onRender={onRender}><TopologyPage /></Profiler>
      </ToastProvider></QueryClientProvider></I18nProvider>,
    ));
    const outbound = () => container.querySelector<HTMLElement>('[data-testid="rf__node-outbound:direct"]');
    expect(onUncaughtError).not.toHaveBeenCalled();
    expect(outbound()).not.toBeNull();
    expect(container.textContent).toContain('链路画布');
    await act(async () => outbound()?.click());
    expect(container.querySelector('.topology-bulk-actions')?.textContent).toContain('1 项已选');
    expect(onUncaughtError).not.toHaveBeenCalled();
  } finally {
    act(() => root.unmount());
    queryClient.clear();
    container.remove();
    vi.unstubAllGlobals();
  }
});

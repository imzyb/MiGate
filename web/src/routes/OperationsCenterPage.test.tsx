import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';
import { api } from '../api/endpoints';

const sampleBackup = { id: 7, name: 'snapshot.tar.gz', size: 2048, sha256: 'test', status: 'ready', created_at: '2026-12-22T11:00:00Z' };
const diagnostics = {
  installed: true, managed: true, service: 'core', service_status: 'running', config_path: '/config.json',
  config_exists: true, config_valid: true, disk_generated_in_sync: true,
  expected_listeners: [], missing_listeners: [], recent_logs: [], warnings: [], suggestions: [],
};

let root: Root | undefined;
let container: HTMLElement | undefined;
let client: QueryClient | undefined;

beforeEach(() => {
  localStorage.clear();
  const session = { auth_enabled: false, authenticated: true, username: 'admin', revoked: false, default_password: false };
  vi.spyOn(api, 'session').mockResolvedValue(session);
  vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify(session), { headers: { 'content-type': 'application/json' } })));
  vi.spyOn(api, 'backups').mockResolvedValue([sampleBackup]);
  vi.spyOn(api, 'operations').mockResolvedValue([]);
  vi.spyOn(api, 'activity').mockRejectedValue(new Error('paged activity stub unavailable'));
  vi.spyOn(api, 'configRevisions').mockResolvedValue([]);
  vi.spyOn(api, 'auditEvents').mockResolvedValue([]);
  vi.spyOn(api, 'xrayStatus').mockResolvedValue({ service: 'xray', status: 'running', installed: true });
  vi.spyOn(api, 'singboxStatus').mockResolvedValue({ service: 'sing-box', status: 'running', installed: true });
  vi.spyOn(api, 'xrayDiagnostics').mockResolvedValue(diagnostics);
  vi.spyOn(api, 'singboxDiagnostics').mockResolvedValue(diagnostics);
  vi.spyOn(api, 'xrayConfigPreview').mockResolvedValue({ config_path: '/config.json', in_sync: true, disk: { config_path: '/config.json' }, generated: { config_path: '/config.json' } });
});

afterEach(() => {
  act(() => root?.unmount());
  client?.clear();
  container?.remove();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

function CurrentRoute() {
  const location = useLocation();
  return <output data-route={location.pathname + location.search + location.hash} />;
}

async function render(path: string) {
  container = document.createElement('div');
  document.body.appendChild(container);
  root = createRoot(container);
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  await act(async () => root!.render(
    <QueryClientProvider client={client!}>
      <MemoryRouter basename="/panel" initialEntries={['/panel' + path]}>
        <App /><CurrentRoute />
      </MemoryRouter>
    </QueryClientProvider>,
  ));
}

function waitFor<T>(assertion: () => T) {
  return vi.waitFor(async () => {
    await act(async () => { await new Promise<void>((resolve) => setTimeout(resolve, 0)); });
    return assertion();
  });
}

async function click(label: string, selector = 'button') {
  const element = await waitFor(() => {
    const match = [...container!.querySelectorAll<HTMLElement>(selector)].find((item) => item.textContent?.trim() === label);
    expect(match).toBeTruthy();
    return match!;
  });
  await act(async () => element.click());
}

function waitForRoute(route: string) {
  return waitFor(() => expect(container?.querySelector('output')?.dataset.route).toBe(route));
}

describe('Operations Center', () => {
  it('routes a legacy health bookmark into the workspace and opens the affected core diagnostics', async () => {
    vi.mocked(api.xrayDiagnostics).mockResolvedValue({ ...diagnostics, config_valid: false, config_error: 'configuration invalid' });
    await render('/health-center');
    await waitForRoute('/operations');
    await click('高级详情');
    await waitForRoute('/operations?view=diagnostics');
    await waitFor(() => expect(container?.querySelector('.core-diagnostics-card')?.textContent).toContain('configuration invalid'));
  });

  it('verifies a backup while previewing its contents before submitting restoration', async () => {
    const preview = vi.spyOn(api, 'previewRestore').mockResolvedValue({ backup: sampleBackup, entries: ['etc/migate/panel.json'], restorable: true });
    const restore = vi.spyOn(api, 'restoreBackup').mockResolvedValue({ operation_id: 9 });
    await render('/maintenance');
    await waitForRoute('/operations/core/xray#backups');
    const backup = await waitFor(() => {
      const row = container?.querySelector<HTMLButtonElement>('.operations-entry-trigger');
      expect(row?.textContent).toContain(sampleBackup.name);
      return row!;
    });
    await act(async () => backup.click());
    await waitFor(() => expect(container?.textContent).toContain('etc/migate/panel.json'));
    expect(preview).toHaveBeenCalledExactlyOnceWith(7);
    await click('恢复此备份');
    expect(restore).not.toHaveBeenCalled();
    await click('确认');
    await waitForRoute('/operations/activity');
    expect(restore).toHaveBeenCalledTimes(1);
    expect(restore.mock.calls[0]?.[0]).toBe(7);
  });

  it('opens the new backup task in the activity stream after creation', async () => {
    const create = vi.spyOn(api, 'createBackup').mockImplementation(async () => {
      vi.mocked(api.operations).mockResolvedValue([{ id: 8, type: 'backup.create', status: 'running', stage: 'snapshot', progress: 60, created_at: '2026-12-22T10:00:00Z', updated_at: '2026-12-22T10:00:00Z' }]);
      return { operation_id: 8 };
    });
    await render('/operations/backups');
    await waitForRoute('/operations/core/xray#backups');
    await click('创建备份');
    await click('确认');
    await waitForRoute('/operations/activity?entry=task-8');
    await waitFor(() => expect(container?.querySelector('progress')?.value).toBe(60));
    expect(create).toHaveBeenCalledTimes(1);
  });

  it('combines activity sources chronologically and filters failures across sources', async () => {
    vi.mocked(api.operations).mockResolvedValue([{ id: 7, type: 'backup.create', status: 'running', progress: 60, created_at: '2026-12-22T10:00:00Z', updated_at: '2026-12-22T10:00:00Z' }]);
    vi.mocked(api.configRevisions).mockResolvedValue([{ id: 3, reason: 'manual', source: 'manual', status: 'rolled_back', config_version: 1, created_at: '2026-12-22T09:00:00Z' }]);
    vi.mocked(api.auditEvents).mockResolvedValue([{ id: 1, actor: 'admin', action: 'auth.login', outcome: 'failed', created_at: '2026-12-22T11:00:00Z' }]);
    await render('/operations/activity');
    const titles = () => [...container!.querySelectorAll('.operations-entry-trigger strong')].map((node) => node.textContent);
    await waitFor(() => expect(titles()).toEqual(['登录面板', '创建备份', '配置变更']));
    await click('失败', '.operations-filters button');
    await waitFor(() => expect(titles()).toEqual(['登录面板', '配置变更']));
  });

  it('requests the selected activity page and resets the page when filtering', async () => {
    const activity = vi.spyOn(api, 'activity').mockResolvedValue({ items: [], page: 2, page_size: 25, total: 63, total_pages: 3 });
    await render('/operations/activity?page=2&page_size=25');
    await waitFor(() => expect(activity).toHaveBeenCalledWith('all', 2, 25));
    await click('失败', '.operations-filters button');
    await waitForRoute('/operations/activity?page_size=25&filter=failed');
    await waitFor(() => expect(activity).toHaveBeenCalledWith('failed', 1, 25));
  });
});

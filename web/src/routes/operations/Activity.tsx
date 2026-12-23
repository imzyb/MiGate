import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Activity, ChevronDown, Download, History, RefreshCw, ShieldCheck, Wrench } from 'lucide-react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { useState } from 'react';
import type { ActivityEntry, ConfigRevision, MaintenanceOperation } from '../../api/types';
import { api } from '../../api/endpoints';
import { ApiError, getAPIErrorMessage } from '../../api/client';
import { SpinnerButton, useConfirm, useToast } from '../../components/ui';
import { useI18n } from '../../lib/i18n';
import { refreshCoreHealthDependencies, refreshMaintenanceDependencies, refreshQuery } from '../../lib/queryInvalidation';
import { Notice, OperationsTime, StatusPill } from './shared';

const filters = [
  ['all', '全部'], ['running', '进行中'], ['failed', '失败'], ['task', '运行任务'], ['config', '配置变更'], ['audit', '操作审计'],
] as const;
const actionLabels: Record<string, string> = {
  'backup.create': '创建备份', 'backup.restore': '恢复系统备份', 'backup.delete': '删除备份',
  'backup.protection': '创建保护性备份', 'subscription.refresh': '刷新订阅',
  'core.apply': '应用核心配置', 'certificate.renew': '续期证书', 'system.update': '更新 MiGate',
  'post /api/backups': '创建备份请求',
  'post /api/xray/apply': 'Xray 配置应用请求',
  'post /api/singbox/apply': 'Sing-box 配置应用请求',
  'post /api/xray/restart': '重启 Xray 请求',
  'post /api/singbox/restart': '重启 Sing-box 请求',
  'auth.login': '登录面板',
  'auth.password.change': '修改面板密码',
  'totp.setup': '设置两步验证',
};
function entryStatus(entry: ActivityEntry) {
  return entry.kind === 'audit' ? entry.item.outcome : entry.item.status;
}

function statusDisplay(status: string) {
  switch (status) {
    case 'queued': return { tone: 'warning', label: '排队中' } as const;
    case 'running': case 'applying': case 'retrying': case 'pending': case 'created':
      return { tone: 'warning', label: '进行中' } as const;
    case 'rolling_back': return { tone: 'warning', label: '正在回滚' } as const;
    case 'accepted': return { tone: 'neutral', label: '已受理' } as const;
    case 'superseded': return { tone: 'ok', label: '历史版本' } as const;
    case 'succeeded': case 'applied': case 'success': case 'ok': return { tone: 'ok', label: '成功' } as const;
    case 'failed': case 'failure': case 'rejected': case 'error': case 'rollback_failed': case 'denied': return { tone: 'error', label: '失败' } as const;
    case 'interrupted': return { tone: 'error', label: '已中断' } as const;
    case 'rolled_back': return { tone: 'error', label: '已自动回滚' } as const;
    case 'partial': return { tone: 'error', label: '部分成功' } as const;
    case 'cancelled': case 'canceled': return { tone: 'neutral', label: '已取消' } as const;
    default: return { tone: 'neutral', label: status || '状态未知' } as const;
  }
}

const entryIcons = { task: Activity, config: History, audit: ShieldCheck };
const sourceLabels = { task: '运行任务', config: '配置变更', audit: '操作审计' };
const pageSizes = [10, 25, 50, 100];

export function ActivityPage() {
  const { t, text } = useI18n();
  const { showToast } = useToast();
  const [params, setParams] = useSearchParams();
  const filter = filters.find(([key]) => key === params.get('filter'))?.[0] ?? 'all';
  const rawPage = Number(params.get('page'));
  const page = Number.isSafeInteger(rawPage) && rawPage > 0 ? rawPage : 1;
  const rawPageSize = Number(params.get('page_size'));
  const pageSize = pageSizes.includes(rawPageSize) ? rawPageSize : 25;
  const selection = params.get('entry');
  const selected = /^(task|config|audit)-([1-9][0-9]*)$/.exec(selection ?? '');
  const activity = useQuery({
    queryKey: ['activity', filter, page, pageSize],
    queryFn: () => api.activity(filter, page, pageSize),
    refetchInterval: page === 1 || filter === 'running' ? 5000 : false,
  });
  const entries = activity.data?.items ?? [];
  const exportAudit = useMutation({ mutationFn: api.exportAuditEvents, onError: () => showToast(text('审计记录导出失败'), 'error') });
  const currentPage = activity.data?.page ?? page;
  const openLinkedEntry = !activity.isPending && selected && Number.isSafeInteger(Number(selected[2])) && !entries.some(({ kind, item }) => kind + '-' + item.id === selection);

  function changeParams(updates: Record<string, string | null>, replace = false) {
    const next = new URLSearchParams(params);
    for (const [key, value] of Object.entries(updates)) {
      if (value === null) next.delete(key); else next.set(key, value);
    }
    setParams(next, { replace });
  }

  function changePage(nextPage: number) {
    changeParams({ page: nextPage <= 1 ? null : String(nextPage), entry: null });
  }

  return (
    <section className="operations-stack operations-tight">
      <header className="operations-section-heading">
        <h2 className="operations-section-title">{text('活动记录')}</h2>
        <div className="operations-inline-actions">
          <SpinnerButton className="btn secondary" loading={activity.isFetching} onClick={() => refreshQuery(activity)}>
            <RefreshCw className="h-4 w-4" aria-hidden="true" /> {t('refresh')}
          </SpinnerButton>
          <SpinnerButton className="btn secondary" loading={exportAudit.isPending} onClick={() => exportAudit.mutate()}>
            <Download className="h-4 w-4" aria-hidden="true" /> {text('导出审计 CSV')}
          </SpinnerButton>
        </div>
      </header>
      <div className="operations-filters" role="group" aria-label={text('活动筛选')}>
        {filters.map(([key, label]) => (
          <button key={key} aria-pressed={filter === key} onClick={() => changeParams({ filter: key === 'all' ? null : key, page: null, entry: null })}>{text(label)}</button>
        ))}
      </div>
      {openLinkedEntry ? <aside className="operations-surface operations-linked-activity">
        <header><strong>{text('所选活动')}</strong><button className="btn secondary" onClick={() => changeParams({ entry: null }, true)}>{text('关闭详情')}</button></header>
        <ActivityDetail key={selection} kind={selected[1] as ActivityEntry['kind']} id={Number(selected[2])} />
      </aside> : null}
      <div className="operations-surface">
        {activity.isError ? <Notice error={activity.data ? '刷新失败，正在显示上次加载的记录。' : '活动记录加载失败。'} retry={() => refreshQuery(activity)} /> : null}
        {entries.length ? entries.map((entry) => {
          const key = entry.kind + '-' + entry.item.id;
          const opened = selection === key;
          return <div className="operations-entry" key={key}>
            <button className="operations-row operations-activity-row operations-entry-trigger" aria-expanded={opened} onClick={() => changeParams({ entry: opened ? null : key }, true)}>
              <ActivitySummary entry={entry} /><ChevronDown className="operations-chevron" aria-hidden="true" />
            </button>
            {opened ? <ActivityDetail kind={entry.kind} id={entry.item.id} entry={entry} /> : null}
          </div>;
        }) : !activity.isError ? <Notice loading={activity.isPending} empty={filter === 'all' ? '暂无活动记录' : '没有符合条件的活动'} /> : null}
      </div>
      {activity.data && activity.data.total > 0 ? <div className="operations-pagination">
        <label>
          <span>{text('每页')}</span>
          <select value={pageSize} onChange={(event) => changeParams({ page: null, page_size: event.target.value, entry: null })}>
            {pageSizes.map((size) => <option key={size}>{size}</option>)}
          </select>
        </label>
        <span>{text('共')} {activity.data.total} {text('条')}</span>
        <button className="btn secondary" disabled={currentPage <= 1} onClick={() => changePage(currentPage - 1)}>{text('上一页')}</button>
        <span>{currentPage} / {activity.data.total_pages}</span>
        <button className="btn secondary" disabled={currentPage >= activity.data.total_pages} onClick={() => changePage(currentPage + 1)}>{text('下一页')}</button>
      </div> : null}
      <ActivityScope />
    </section>
  );
}

function ActivitySummary({ entry }: { entry: ActivityEntry }) {
  const { text } = useI18n();
  const status = statusDisplay(entryStatus(entry));
  const Icon = entryIcons[entry.kind];
  const action = entry.kind === 'task' ? entry.item.type : entry.kind === 'audit' ? entry.item.action : '';
  const title = entry.kind === 'config'
    ? entry.item.source === 'rollback' ? '恢复配置版本' : '配置变更'
    : actionLabels[action] ?? humanizeAction(action);
  const label = entry.kind === 'audit' && status.tone === 'ok' && action.startsWith('post ') ? '请求成功' : status.label;
  const context = entry.kind === 'config' ? entry.item.cores?.map(({ core }) => core === 'xray' ? 'Xray' : core === 'sing-box' ? 'Sing-box' : core).join(' / ') : entry.item.target;
  return (
    <>
      <span className="operations-entry-icon"><Icon aria-hidden="true" /></span>
      <span className="operations-row-copy">
        <strong>{text(title)}</strong>
        <small>{text(sourceLabels[entry.kind])}{context && context !== title ? <> · {context}</> : null}</small>
      </span>
      <span className="operations-activity-time"><OperationsTime value={entry.item.created_at} /></span>
      <StatusPill tone={status.tone} label={label} />
    </>
  );
}

function ActivityScope() {
  const { text } = useI18n();
  const items = [
    { icon: Wrench, title: '运行任务', copy: '备份、恢复、订阅刷新、核心应用、证书续期和系统更新等后台任务。' },
    { icon: History, title: '配置变更', copy: '核心配置的应用、失败、回滚和可恢复历史版本。' },
    { icon: ShieldCheck, title: '操作审计', copy: '登录、安全设置，以及需要审计的管理操作结果。' },
  ];
  return (
    <details className="operations-activity-policy">
      <summary>{text('收录范围与保留规则')}<ChevronDown className="operations-chevron" aria-hidden="true" /></summary>
      <div className="operations-activity-scope">
        {items.map(({ icon: Icon, title, copy }) => (
          <div key={title} className="operations-activity-scope-item">
            <Icon aria-hidden="true" />
            <div><strong>{text(title)}</strong><p>{text(copy)}</p></div>
          </div>
        ))}
        <div className="operations-activity-retention">
          <p>{text('自动保留最近 5,000 条审计、1,000 条已结束任务和 100 条历史配置。进行中的任务、当前配置及必要的回滚版本仍会保留。')}</p>
          <p>{text('CSV 导出涵盖所有仍在保留范围内的审计记录。')}</p>
        </div>
      </div>
    </details>
  );
}

function humanizeAction(action: string) {
  const value = action.trim();
  if (!value) return '操作审计';
  const match = value.match(/^(get|post|put|patch|delete)\s+(.+)$/i);
  if (match) return match[1].toUpperCase() + ' ' + match[2];
  return value;
}

type DetailEntry = Exclude<ActivityEntry, { kind: 'config' }> | { kind: 'config'; item: ConfigRevision };

function ActivityDetail({ kind, id, entry }: { kind: ActivityEntry['kind']; id: number; entry?: ActivityEntry }) {
  const { text } = useI18n();
  const needsDetail = !entry || kind === 'config';
  const detail = useQuery<DetailEntry>({
    queryKey: ['activity-detail', kind, id],
    enabled: needsDetail,
    queryFn: async () => {
      if (kind === 'task') return { kind, item: await api.operation(id) };
      if (kind === 'config') return { kind, item: await api.configRevision(id) };
      return { kind, item: await api.auditEvent(id) };
    },
    retry: (count, error) => count < 1 && !(error instanceof ApiError && error.status === 404),
    refetchInterval: ({ state }) => state.data && state.status === 'success' && statusDisplay(entryStatus(state.data)).tone === 'warning' ? 5000 : false,
  });
  const current = entry && entry.kind !== 'config' ? entry : detail.data;
  const missing = needsDetail && detail.error instanceof ApiError && detail.error.status === 404;
  return (
    <div className="operations-entry-detail">
      {missing ? <Notice empty="该活动可能已移出保留范围。" /> : needsDetail && detail.isError ? <Notice error="活动详情加载失败。" retry={() => refreshQuery(detail)} /> : null}
      {!current && !detail.isError ? <Notice loading /> : null}
      {!entry && current && !missing ? <div className="operations-row operations-activity-row operations-linked-summary"><ActivitySummary entry={current} /></div> : null}
      {current && !missing ? (
        current.kind === 'config' ? <RevisionDetail item={current.item} /> : current.kind === 'task' ? <TaskDetail item={current.item} /> : (
          <>
            <p>{current.item.actor === 'anonymous' ? text('匿名') : current.item.actor || text('系统')}</p>
            {current.item.detail || current.item.error_code ? <p>{current.item.detail || current.item.error_code}</p> : null}
            {current.item.request_id ? <small>{text('请求编号')} <code>{current.item.request_id}</code></small> : null}
          </>
        )
      ) : null}
    </div>
  );
}

function TaskDetail({ item }: { item: MaintenanceOperation }) {
  const { text } = useI18n();
  const confirm = useConfirm();
  const { showToast } = useToast();
  const client = useQueryClient();
  const navigate = useNavigate();
  const [cancelling, setCancelling] = useState(false);
  const retry = useMutation({
    mutationFn: api.retryOperation,
    onSuccess: ({ operation_id }) => {
      void refreshMaintenanceDependencies(client);
      showToast(text('任务已提交'), 'info');
      navigate('/operations/activity' + (item.type === 'backup.restore' ? '' : '?entry=task-' + operation_id));
    },
    onError: (error) => showToast(getAPIErrorMessage(error, text('任务重试失败')), 'error'),
  });
  const cancel = useMutation({
    mutationFn: api.cancelOperation,
    onSuccess: () => {
      setCancelling(true);
      void refreshMaintenanceDependencies(client);
      showToast(text('已请求取消'), 'info');
    },
    onError: (error) => showToast(getAPIErrorMessage(error, text('任务取消失败')), 'error'),
  });
  const progress = Math.min(100, Math.max(0, item.progress || 0));
  const live = statusDisplay(item.status).tone === 'warning';
  const retryable = ['failed', 'interrupted'].includes(item.status) && ['backup.create', 'backup.restore', 'subscription.refresh'].includes(item.type);
  return (
    <>
      <p>{item.requested_by || text('系统')}{item.stage ? ' · ' + text(item.stage) : ''}</p>
      {live ? <div className="operations-progress"><progress value={progress} max={100} aria-label={text('进度')} /><span>{progress}%</span></div> : null}
      {item.detail || item.error_code ? <p>{item.detail || item.error_code}</p> : null}
      <div className="operations-inline-actions">
        {item.related_revision_id && item.related_revision_id > 0 ? (
          <Link className="btn secondary" to={'/operations/activity?filter=config&entry=config-' + item.related_revision_id}>{text('查看配置变更')}</Link>
        ) : null}
        {retryable ? <SpinnerButton className="btn secondary" loading={retry.isPending} onClick={async () => {
          if (await confirm({ title: text('重试此任务？'), description: text('将创建新的任务记录并重新执行。'), tone: 'danger' })) retry.mutate(item.id);
        }}>{text('重试')}</SpinnerButton> : null}
        {item.status === 'running' && item.type === 'backup.create' ? <SpinnerButton className="btn secondary" loading={cancel.isPending} disabled={cancelling} onClick={async () => {
          if (await confirm({ title: text('取消此任务？'), tone: 'danger' })) cancel.mutate(item.id);
        }}>{text(cancelling ? '已请求取消' : '取消任务')}</SpinnerButton> : null}
      </div>
    </>
  );
}

function RevisionDetail({ item }: { item: ConfigRevision }) {
  const { text } = useI18n();
  const confirm = useConfirm();
  const { showToast } = useToast();
  const client = useQueryClient();
  const navigate = useNavigate();
  const rollback = useMutation({
    mutationFn: api.rollbackConfigRevision,
    onSuccess: ({ revision_id }) => {
      void refreshCoreHealthDependencies(client);
      showToast(text('配置已回滚并重新应用'), 'success');
      navigate('/operations/activity?filter=config&entry=config-' + revision_id, { replace: true });
    },
    onError: (error) => showToast(getAPIErrorMessage(error, text('配置回滚失败')), 'error'),
  });
  return (
    <>
      <p>#{item.id} · {text(item.reason || item.source)}</p>
      {item.error ? <p>{item.error}</p> : null}
      {item.cores?.map((core) => (
        <div className="operations-revision-core" key={core.core}>
          <strong>{core.core}</strong>
          <span>{text('校验')} {text(core.validation_status)}</span>
          <span>{text('应用')} {text(core.apply_status)}</span>
          <span>{text('验证')} {text(core.verify_status)}</span>
          <span>{text('回滚')} {text(core.rollback_status)}</span>
          {core.error ? <p>{core.error}</p> : null}
        </div>
      ))}
      {item.attempts?.length ? <ul className="operations-attempts">
        {item.attempts.map((attempt) => <li key={attempt.id}>
          <OperationsTime value={attempt.started_at} /> · {attempt.core} · {text(attempt.phase)} · {text(attempt.status)}
          {attempt.detail ? <p>{attempt.detail}</p> : null}
        </li>)}
      </ul> : null}
      {item.cores?.some((core) => core.can_rollback) ? (
        <SpinnerButton className="btn secondary" loading={rollback.isPending} onClick={async () => {
          if (await confirm({ title: text('回滚核心配置？'), description: text('将恢复所选版本保存的核心配置，相关连接可能短暂中断。'), tone: 'danger' })) rollback.mutate(item.id);
        }}>{text('恢复到此版本')}</SpinnerButton>
      ) : null}
    </>
  );
}

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Activity, ChevronDown, ChevronRight, Download, History, ListChecks } from 'lucide-react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { useState } from 'react';
import type { AuditEvent, ConfigRevision, MaintenanceOperation } from '../../api/types';
import { api } from '../../api/endpoints';
import { getAPIErrorMessage } from '../../api/client';
import { SpinnerButton, useConfirm, useToast } from '../../components/ui';
import { useI18n } from '../../lib/i18n';
import { refreshCoreHealthDependencies, refreshMaintenanceDependencies, refreshQueries, refreshQuery } from '../../lib/queryInvalidation';
import { Notice, OperationsTime, StatusPill } from './shared';

const filters = [
  ['all', '全部'], ['running', '进行中'], ['failed', '失败'], ['config', '配置变更'], ['audit', '操作审计'],
] as const;
const actionLabels: Record<string, string> = {
  'backup.create': '创建备份', 'backup.restore': '恢复系统备份', 'backup.delete': '删除备份',
  'backup.protection': '创建保护性备份', 'subscription.refresh': '刷新订阅',
  'post /api/backups': '创建备份请求',
  'post /api/xray/apply': 'Xray 配置应用请求',
  'post /api/singbox/apply': 'Sing-box 配置应用请求',
  'post /api/xray/restart': '重启 Xray 请求',
  'post /api/singbox/restart': '重启 Sing-box 请求',
  'auth.login': '登录面板',
  'auth.password.change': '修改面板密码',
};
type Entry =
  | { kind: 'task'; item: MaintenanceOperation }
  | { kind: 'config'; item: ConfigRevision }
  | { kind: 'audit'; item: AuditEvent };

function entryStatus(entry: Entry) {
  return entry.kind === 'audit' ? entry.item.outcome : entry.item.status;
}

function statusDisplay(status: string) {
  switch (status) {
    case 'queued': return { tone: 'warning', label: '排队中' } as const;
    case 'running': case 'applying': case 'retrying': case 'pending': case 'created':
      return { tone: 'warning', label: '进行中' } as const;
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

export function useOperationsActivity() {
  const operations = useQuery({ queryKey: ['operations'], queryFn: api.operations, refetchInterval: 5000 });
  const revisions = useQuery({ queryKey: ['config-revisions', 'operations'], queryFn: () => api.configRevisions(), refetchInterval: 5000 });
  const audit = useQuery({ queryKey: ['audit-events'], queryFn: api.auditEvents, refetchInterval: 20_000 });
  const entries: Entry[] = [
    ...(operations.data ?? []).map((item) => ({ kind: 'task' as const, item })),
    ...(revisions.data ?? []).map((item) => ({ kind: 'config' as const, item })),
    ...(audit.data ?? []).map((item) => ({ kind: 'audit' as const, item })),
  ];
  entries.sort((a, b) => (Date.parse(b.item.created_at) || 0) - (Date.parse(a.item.created_at) || 0) || b.item.id - a.item.id);
  return { entries, queries: [operations, revisions, audit] };
}

export function ActivityPage() {
  const activity = useOperationsActivity();
  return <ActivityList activity={activity} />;
}

export function ActivityList({ compact = false, activity }: { compact?: boolean; activity: ReturnType<typeof useOperationsActivity> }) {
  const { text } = useI18n();
  const { showToast } = useToast();
  const [params, setParams] = useSearchParams();
  const filter = compact ? 'all' : params.get('filter') || 'all';
  const selection = compact ? '' : params.get('entry');
  const entries = activity.entries.filter((entry) => {
    if (filter === 'running') return entry.kind !== 'audit' && statusDisplay(entryStatus(entry)).tone === 'warning';
    if (filter === 'failed') return statusDisplay(entryStatus(entry)).tone === 'error';
    if (filter === 'config' || filter === 'audit') return entry.kind === filter;
    return true;
  });
  const hasError = activity.queries.some((query) => query.isError);
  const loading = activity.queries.some((query) => query.isPending);
  const exportAudit = useMutation({ mutationFn: api.exportAuditEvents, onError: () => showToast(text('审计记录导出失败'), 'error') });

  function selectEntry(key: string) {
    const next = new URLSearchParams(params);
    if (selection === key) next.delete('entry');
    else next.set('entry', key);
    setParams(next, { replace: true });
  }

  return (
    <section className="operations-stack operations-tight">
      <header className="operations-section-heading">
        <h2 className="operations-section-title">{text(compact ? '最近活动' : '活动记录')}</h2>
        {compact ? <Link className="operations-text-link" to="/operations/activity">{text('查看全部')} <ChevronRight aria-hidden="true" /></Link> : (
          <SpinnerButton className="btn secondary" loading={exportAudit.isPending} onClick={() => exportAudit.mutate()}>
            <Download className="h-4 w-4" aria-hidden="true" /> {text('导出审计 CSV')}
          </SpinnerButton>
        )}
      </header>
      {!compact ? (
        <div className="operations-filters" role="group" aria-label={text('活动筛选')}>
          {filters.map(([key, label]) => (
            <button key={key} aria-pressed={filter === key} onClick={() => setParams(key === 'all' ? {} : { filter: key })}>{text(label)}</button>
          ))}
        </div>
      ) : null}
      <div className="operations-surface">
        {hasError ? <Notice error="部分活动记录加载失败" retry={() => refreshQueries(activity.queries)} /> : null}
        {entries.length ? (compact ? entries.slice(0, 4) : entries).map((entry) => {
          const key = entry.kind + '-' + entry.item.id;
          const opened = selection === key;
          return (
            <div className="operations-entry" key={key}>
              {compact ? (
                <Link className="operations-row operations-entry-trigger" to={'/operations/activity?entry=' + key}>
                  <ActivitySummary entry={entry} /><ChevronRight className="operations-chevron" aria-hidden="true" />
                </Link>
              ) : (
                <button className="operations-row operations-entry-trigger" aria-expanded={opened} onClick={() => selectEntry(key)}>
                  <ActivitySummary entry={entry} /><ChevronDown className="operations-chevron" aria-hidden="true" />
                </button>
              )}
              {opened ? <ActivityDetail entry={entry} /> : null}
            </div>
          );
        }) : !hasError ? <Notice loading={loading} empty="没有符合条件的活动" /> : null}
      </div>
    </section>
  );
}

function ActivitySummary({ entry }: { entry: Entry }) {
  const { text } = useI18n();
  const status = statusDisplay(entryStatus(entry));
  const Icon = entry.kind === 'config' ? History : entry.kind === 'audit' ? ListChecks : Activity;
  const action = entry.kind === 'task' ? entry.item.type : entry.kind === 'audit' ? entry.item.action : '';
  const title = entry.kind === 'config'
    ? entry.item.source === 'rollback' ? '恢复配置版本' : '配置变更'
    : actionLabels[action] ?? action;
  const label = entry.kind === 'audit' && status.tone === 'ok' ? '请求成功' : status.label;
  const context = entry.kind === 'config' ? entry.item.cores?.map(({ core }) => core === 'xray' ? 'Xray' : core === 'sing-box' ? 'Sing-box' : core).join(' / ') : entry.item.target;
  return (
    <>
      <span className="operations-entry-icon"><Icon aria-hidden="true" /></span>
      <span className="operations-row-copy">
        <strong>{text(title)}</strong>
        <small>{context ? <>{context} · </> : null}<OperationsTime value={entry.item.created_at} /></small>
      </span>
      <StatusPill tone={status.tone} label={label} />
    </>
  );
}

function ActivityDetail({ entry }: { entry: Entry }) {
  const { text } = useI18n();
  return (
    <div className="operations-entry-detail">
      {entry.kind === 'config' ? <RevisionDetail revision={entry.item} /> : entry.kind === 'task' ? <TaskDetail item={entry.item} /> : (
        <>
          <p>{entry.item.actor || text('系统')} · {text(entry.item.outcome)}</p>
          {entry.item.detail || entry.item.error_code ? <p>{entry.item.detail || entry.item.error_code}</p> : null}
          {entry.item.request_id ? <small>{text('请求编号')} <code>{entry.item.request_id}</code></small> : null}
        </>
      )}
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

function RevisionDetail({ revision }: { revision: ConfigRevision }) {
  const { text } = useI18n();
  const confirm = useConfirm();
  const { showToast } = useToast();
  const client = useQueryClient();
  const navigate = useNavigate();
  const detail = useQuery({ queryKey: ['config-revision', revision.id], queryFn: () => api.configRevision(revision.id) });
  const rollback = useMutation({
    mutationFn: api.rollbackConfigRevision,
    onSuccess: ({ revision_id }) => {
      void refreshCoreHealthDependencies(client);
      showToast(text('配置已回滚并重新应用'), 'success');
      navigate('/operations/activity?filter=config&entry=config-' + revision_id, { replace: true });
    },
    onError: (error) => showToast(getAPIErrorMessage(error, text('配置回滚失败')), 'error'),
  });
  const item = detail.data ?? revision;
  return (
    <>
      <p>#{item.id} · {text(item.reason || item.source)}</p>
      {item.error ? <p>{item.error}</p> : null}
      <Notice loading={detail.isPending} error={detail.isError ? '配置变更详情加载失败' : undefined} retry={() => refreshQuery(detail)} />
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

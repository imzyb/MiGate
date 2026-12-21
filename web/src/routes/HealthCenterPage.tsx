import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { Link } from 'react-router-dom';
import { AlertTriangle, CheckCircle2, CircleHelp, RotateCcw, ShieldCheck } from 'lucide-react';
import type { ConfigRevision } from '../api/types';
import { api } from '../api/endpoints';
import { Card, SpinnerButton, useConfirm, useToast } from '../components/ui';
import { useI18n } from '../lib/i18n';
import { refreshCoreHealthDependencies } from '../lib/queryInvalidation';
import { PageTitle } from './OverviewPage';

export default function HealthCenterPage() {
  const { text } = useI18n();
  const { showToast } = useToast();
  const confirm = useConfirm();
  const queryClient = useQueryClient();
  const [selectedRevision, setSelectedRevision] = useState<number | null>(null);
  const health = useQuery({ queryKey: ['health-center'], queryFn: api.healthCenter, refetchInterval: 20_000 });
  const revisions = health.data?.recent_revisions || [];
  const detail = useQuery({
    queryKey: ['config-revision', selectedRevision],
    queryFn: () => api.configRevision(selectedRevision!),
    enabled: selectedRevision !== null,
  });
  const refresh = () => refreshCoreHealthDependencies(queryClient);
  const action = useMutation({
    mutationFn: ({ core, name }: { core: 'xray' | 'sing-box'; name: 'validate' | 'apply' | 'restart' }) => api.healthCenterAction(core, name, true),
    onSuccess: (_result, variables) => {
      showToast(text(variables.name === 'validate' ? '配置校验已完成' : variables.name === 'apply' ? '配置应用任务已启动' : '核心重启任务已启动'), 'success');
      refresh();
    },
    onError: () => showToast(text('核心操作失败'), 'error'),
  });
  const rollback = useMutation({
    mutationFn: (revisionID: number) => api.rollbackConfigRevision(revisionID),
    onSuccess: () => { showToast(text('配置已回滚并重新应用'), 'success'); refresh(); },
    onError: () => showToast(text('配置回滚失败'), 'error'),
  });
  const runCoreAction = async (core: 'xray' | 'sing-box', name: 'validate' | 'apply' | 'restart') => {
    if (name !== 'validate') {
      const accepted = await confirm({
        title: text(name === 'apply' ? '应用核心配置？' : '重启核心？'),
        description: text(name === 'apply' ? '系统将验证并应用生成配置，失败时自动恢复上一个可用配置。' : 'systemd 将重启该核心服务，现有连接会短暂中断。'),
        tone: 'danger',
      });
      if (!accepted) return;
    }
    action.mutate({ core, name });
  };

  return (
    <div className="page-stack">
      <PageTitle title={text('健康中心')} description={text('查看核心运行健康、修复状态并追踪配置变更。')} />
      {health.isError ? <Card className="border-red-200 bg-red-50 p-4 text-sm text-red-800" role="alert">{text('无法读取核心健康状态')}</Card> : null}
      <div className="grid gap-4 lg:grid-cols-2">
        <CoreHealthCard core="xray" label="Xray" diagnostics={health.data?.xray} busy={action.isPending} onAction={(name) => void runCoreAction('xray', name)} text={text} />
        <CoreHealthCard core="sing-box" label="sing-box" diagnostics={health.data?.singbox} busy={action.isPending} onAction={(name) => void runCoreAction('sing-box', name)} text={text} />
      </div>
      <Card className="p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="section-title">{text('核心变更历史')}</h2>
            <p className="mt-1 text-sm text-panel-muted">{text('每次应用和回滚都会记录独立 revision 与核心执行阶段。')}</p>
          </div>
          <button className="btn secondary" onClick={() => void refresh()}>{text('刷新')}</button>
        </div>
        {revisions.length ? <div className="mt-4 grid gap-3">
          {revisions.map((revision) => (
            <RevisionItem
              key={revision.id}
              revision={revision}
              expanded={selectedRevision === revision.id}
              detail={detail.data?.id === revision.id ? detail.data : undefined}
              detailLoading={detail.isLoading && selectedRevision === revision.id}
              busy={rollback.isPending}
              onExpand={() => setSelectedRevision(selectedRevision === revision.id ? null : revision.id)}
              onRollback={async () => {
                const accepted = await confirm({ title: text('回滚核心配置？'), description: text('系统会恢复该 revision 保存的配置快照，并重新启动对应核心。'), tone: 'danger' });
                if (accepted) rollback.mutate(revision.id);
              }}
              text={text}
            />
          ))}
        </div> : <div className="mt-4 rounded-lg bg-panel-soft p-4 text-sm text-panel-muted">{text('还没有核心变更记录。应用配置后会在这里显示。')}</div>}
      </Card>
    </div>
  );
}

function CoreHealthCard({ core, label, diagnostics, busy, onAction, text }: {
  core: 'xray' | 'sing-box';
  label: string;
  diagnostics?: { installed: boolean; managed: boolean; service_status: string; config_exists: boolean; config_valid: boolean; config_error?: string; missing_listeners: Array<{ port: number; protocol: string }> };
  busy: boolean;
  onAction: (name: 'validate' | 'apply' | 'restart') => void;
  text: (value: string) => string;
}) {
  const healthy = diagnostics?.installed && diagnostics.service_status === 'running' && diagnostics.config_valid && diagnostics.missing_listeners.length === 0;
  const tone = healthy ? 'text-emerald-700' : diagnostics ? 'text-amber-700' : 'text-panel-muted';
  return (
    <Card className="p-5">
      <div className="flex items-start justify-between gap-3">
        <div>
          <h2 className="section-title">{label}</h2>
          <div className={'mt-2 flex items-center gap-2 text-sm font-medium ' + tone}>
            {healthy ? <CheckCircle2 className="h-4 w-4" /> : diagnostics ? <AlertTriangle className="h-4 w-4" /> : <CircleHelp className="h-4 w-4" />}
            {text(healthy ? '运行正常' : diagnostics ? '需要检查' : '状态未知')}
          </div>
        </div>
        <ShieldCheck className="h-5 w-5 text-panel-muted" />
      </div>
      <dl className="mt-4 grid grid-cols-2 gap-3 text-sm">
        <HealthValue label={text('服务')} value={diagnostics?.service_status || 'unknown'} />
        <HealthValue label={text('配置')} value={diagnostics?.config_valid ? text('有效') : diagnostics?.config_exists ? text('无效') : text('缺失')} />
        <HealthValue label={text('托管')} value={diagnostics?.managed ? text('是') : text('否')} />
        <HealthValue label={text('未监听端口')} value={String(diagnostics?.missing_listeners.length || 0)} />
      </dl>
      {diagnostics?.config_error ? <div className="mt-3 rounded bg-red-50 p-3 text-xs text-red-800">{diagnostics.config_error}</div> : null}
      {diagnostics?.missing_listeners.length ? <div className="mt-3 text-xs text-amber-700">{text('缺失端口')} {diagnostics.missing_listeners.map((item) => item.port + '/' + item.protocol).join(', ')}</div> : null}
      <div className="mt-4 flex flex-wrap gap-2">
        <SpinnerButton className="btn secondary" loading={busy} disabled={!diagnostics?.installed} onClick={() => onAction('validate')}>{text('校验配置')}</SpinnerButton>
        <SpinnerButton className="btn primary" loading={busy} disabled={!diagnostics?.installed} onClick={() => onAction('apply')}>{text('应用配置')}</SpinnerButton>
        <SpinnerButton className="btn secondary" loading={busy} disabled={!diagnostics?.installed} onClick={() => onAction('restart')}><RotateCcw className="h-4 w-4" /> {text('重启核心')}</SpinnerButton>
        <Link className="btn secondary" to={'/core/' + (core === 'sing-box' ? 'singbox' : 'xray')}>{text('查看诊断')}</Link>
      </div>
    </Card>
  );
}

function HealthValue({ label, value }: { label: string; value: string }) {
  return <div className="rounded bg-panel-soft p-2"><dt className="text-xs text-panel-muted">{label}</dt><dd className="mt-1 font-medium">{value}</dd></div>;
}

function RevisionItem({ revision, expanded, detail, detailLoading, busy, onExpand, onRollback, text }: {
  revision: ConfigRevision;
  expanded: boolean;
  detail?: ConfigRevision;
  detailLoading: boolean;
  busy: boolean;
  onExpand: () => void;
  onRollback: () => void;
  text: (value: string) => string;
}) {
  return (
    <div className="rounded-lg border border-panel-line p-3">
      <div className="flex flex-wrap items-center gap-3">
        <button className="min-w-0 flex-1 text-left" onClick={onExpand} aria-expanded={expanded}>
          <span className="font-semibold">#{revision.id}</span>
          <span className="ml-2 rounded bg-panel-soft px-2 py-1 text-xs">{text(revision.status)}</span>
          <span className="ml-2 text-sm">{text(revision.reason || revision.source)}</span>
          <span className="ml-2 text-xs text-panel-muted">{revision.created_at}</span>
        </button>
        {revision.cores?.some((core) => core.can_rollback) ? <SpinnerButton className="btn secondary" loading={busy} onClick={onRollback}>{text('回滚到此配置')}</SpinnerButton> : null}
      </div>
      {revision.error ? <div className="mt-2 text-sm text-red-700">{revision.error}</div> : null}
      {expanded ? <div className="mt-3 border-t border-panel-line pt-3">
        {detailLoading ? <div className="text-sm text-panel-muted">{text('正在读取执行记录')}</div> : null}
        {detail?.cores?.length ? <div className="grid gap-2 sm:grid-cols-2">{detail.cores.map((core) => <div key={core.core} className="rounded bg-panel-soft p-3 text-sm"><div className="font-medium">{core.core}</div><div className="mt-1 text-xs text-panel-muted">{text('校验')} {text(core.validation_status)} · {text('应用')} {text(core.apply_status)} · {text('验证')} {text(core.verify_status)} · {text('回滚')} {text(core.rollback_status)}</div>{core.error ? <div className="mt-2 break-words text-xs text-red-700">{core.error}</div> : null}</div>)}</div> : null}
        {detail?.attempts?.length ? <div className="mt-3 grid gap-2">{detail.attempts.map((attempt) => <div key={attempt.id} className="text-xs text-panel-muted">{attempt.core} · {attempt.phase} · {text(attempt.status)} · {attempt.started_at}{attempt.detail ? ' · ' + attempt.detail : ''}</div>)}</div> : null}
      </div> : null}
    </div>
  );
}

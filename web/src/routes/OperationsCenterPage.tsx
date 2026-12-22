import { Activity, ArchiveRestore, ChevronRight, CircleAlert, RefreshCw, ServerCog, ShieldCheck } from 'lucide-react';
import { Link, NavLink, Navigate, Route, Routes } from 'react-router-dom';
import { SpinnerButton } from '../components/ui';
import { useI18n } from '../lib/i18n';
import { refreshQueries } from '../lib/queryInvalidation';
import CorePage, { coreHealthSummary, useCoreRuntime } from './CorePage';
import { ActivityList, ActivityPage, useOperationsActivity } from './operations/Activity';
import BackupRecovery from './operations/BackupRecovery';
import { Notice, OperationsTime, StatusPill, useBackups } from './operations/shared';
import './operations/operations.css';

const sections = [
  { path: '/operations', label: '概况', icon: ShieldCheck, end: true },
  { path: '/operations/core', label: '核心服务', icon: ServerCog },
  { path: '/operations/backups', label: '备份与恢复', icon: ArchiveRestore },
  { path: '/operations/activity', label: '活动记录', icon: Activity },
];

export default function OperationsCenterPage() {
  const { t, text } = useI18n();
  return (
    <div className="operations-center">
      <header className="operations-header">
        <h1>{t('operations_center')}</h1>
      </header>
      <nav className="operations-nav" aria-label={t('operations_center')}>
        {sections.map(({ path, label, icon: Icon, end }) => (
          <NavLink key={path} to={path} end={end}>
            <Icon aria-hidden="true" /> {text(label)}
          </NavLink>
        ))}
      </nav>
      <Routes>
        <Route index element={<OperationsOverview />} />
        <Route path="overview" element={<Navigate to="/operations" replace />} />
        <Route path="core" element={<Navigate to="/operations/core/xray" replace />} />
        <Route path="core/xray" element={<CorePage key="xray" core="xray" />} />
        <Route path="core/singbox" element={<CorePage key="singbox" core="singbox" />} />
        <Route path="backups" element={<BackupRecovery />} />
        <Route path="activity" element={<ActivityPage />} />
        <Route path="*" element={<Navigate to="/operations" replace />} />
      </Routes>
    </div>
  );
}

function OperationsOverview() {
  const { text } = useI18n();
  const xray = useCoreRuntime('xray');
  const singbox = useCoreRuntime('singbox');
  const backups = useBackups();
  const activity = useOperationsActivity();
  const cores = [
    { key: 'xray', label: 'Xray', runtime: xray },
    { key: 'singbox', label: 'Sing-box', runtime: singbox },
  ].map(({ key, label, runtime: { status, diagnostics } }) => {
    const loading = status.isPending || diagnostics.isPending;
    const unavailable = status.isError || diagnostics.isError || !diagnostics.data || !status.data;
    const health = loading || unavailable ? undefined : coreHealthSummary(status.data, diagnostics.data);
    return { key, label, loading, health, version: status.data?.version || diagnostics.data?.version };
  });
  const issues = cores.filter(({ health }) => health && health.tone !== 'ok' && health.label !== '正在同步');
  const healthy = cores.every(({ health }) => health?.tone === 'ok');
  const waiting = cores.some(({ loading }) => loading);
  const unavailable = cores.some(({ loading, health }) => !loading && !health);
  const syncing = cores.some(({ health }) => health?.label === '正在同步');
  const latest = backups.data?.[0];
  const queries = [xray.status, xray.diagnostics, singbox.status, singbox.diagnostics, backups, ...activity.queries];
  const refreshing = queries.some((query) => query.isFetching && !query.isPending);
  const title = issues.length ? '核心服务需要处理' : unavailable ? '运行状态暂不可用' : waiting ? '正在读取运行状态' : syncing ? '正在同步核心配置' : '核心服务运行正常';
  const StateIcon = healthy ? ShieldCheck : issues.length || unavailable ? CircleAlert : Activity;

  return (
    <div className="operations-stack">
      <section className="operations-hero" data-tone={healthy ? 'ok' : issues.length || unavailable ? 'warning' : 'neutral'}>
        <div className="operations-hero-top">
          <span className="operations-hero-icon"><StateIcon aria-hidden="true" /></span>
          <div className="operations-hero-copy" aria-live="polite">
            <h2>{text(title)}</h2>
            {issues.length ? <p>{text('查看受影响的核心并处理异常。')}</p> : null}
            {unavailable ? <p>{text('部分状态读取失败，请刷新重试。')}</p> : null}
            {healthy ? <p>{text('Xray 和 Sing-box 的配置与端口检查均已通过。')}</p> : null}
          </div>
          <SpinnerButton className="btn secondary" loading={refreshing} onClick={() => refreshQueries(queries)}>
            <RefreshCw className="h-4 w-4" aria-hidden="true" /> {text('刷新')}
          </SpinnerButton>
        </div>
        <div className="operations-services">
          {cores.map(({ key, label, loading, health, version }) => (
            <Link key={key} className="operations-service" to={'/operations/core/' + key + (health && health.tone !== 'ok' ? '?view=diagnostics' : '')}>
              <span className="operations-service-name">
                <strong>{label}</strong>
                {version && !['unknown', 'not_installed'].includes(version) ? <small>{version.split('\n')[0]}</small> : null}
              </span>
              <StatusPill tone={health?.tone} label={health?.label ?? (loading ? '读取中' : '状态未知')} />
              <ChevronRight aria-hidden="true" />
            </Link>
          ))}
        </div>
      </section>
      {issues.length ? (
        <section className="operations-stack operations-tight" aria-labelledby="operations-issues">
          <h2 id="operations-issues" className="operations-section-title">{text('待处理')}</h2>
          <div className="operations-surface">
            {issues.map(({ key, label, health }) => health && (
              <div className="operations-row" key={key}>
                <CircleAlert className="operations-mark" data-tone={health.tone} aria-hidden="true" />
                <div className="operations-row-copy">
                  <strong>{label} · {text(health.headline)}</strong>
                  <p>{text(health.detail)}</p>
                </div>
                <Link className="btn secondary" to={'/operations/core/' + key + '?view=diagnostics'}>{text('查看诊断')}</Link>
              </div>
            ))}
          </div>
        </section>
      ) : null}
      <div className="operations-overview-bottom">
        <ActivityList compact activity={activity} />
        <section className="operations-stack operations-tight">
          <h2 className="operations-section-title">{text('最近备份')}</h2>
          <div className="operations-surface operations-backup-summary">
            <ArchiveRestore aria-hidden="true" />
            {latest ? <strong><OperationsTime value={latest.created_at} /></strong> : (
              <Notice error={backups.isError ? '备份列表加载失败' : undefined} loading={backups.isPending} empty="暂无备份" />
            )}
            <Link className="btn secondary" to="/operations/backups">{text(latest ? '管理备份' : '前往备份')}</Link>
          </div>
        </section>
      </div>
    </div>
  );
}

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useConfirm, useToast, Card, SpinnerButton } from '../components/ui';
import { api } from '../api/endpoints';
import type { BackupArtifact, MaintenanceOperation } from '../api/types';
import { useI18n } from '../lib/i18n';
import { refreshMaintenanceDependencies } from '../lib/queryInvalidation';
import { PageTitle } from './OverviewPage';

export default function MaintenancePage() {
  const { text } = useI18n();
  const confirm = useConfirm();
  const { showToast } = useToast();
  const queryClient = useQueryClient();
  const operations = useQuery({ queryKey: ['operations'], queryFn: api.operations, refetchInterval: 5000 });
  const audit = useQuery({ queryKey: ['audit-events'], queryFn: api.auditEvents });
  const backups = useQuery({ queryKey: ['backups'], queryFn: api.backups, refetchInterval: 5000 });
  const refresh = () => refreshMaintenanceDependencies(queryClient);

  const create = useMutation({ mutationFn: api.createBackup, onSuccess: refresh, onError: () => showToast(text('备份创建失败'), 'error') });
  const restore = useMutation({ mutationFn: api.restoreBackup, onSuccess: refresh, onError: () => showToast(text('备份恢复失败'), 'error') });
  const remove = useMutation({ mutationFn: api.deleteBackup, onSuccess: refresh, onError: () => showToast(text('备份删除失败'), 'error') });
  const retry = useMutation({ mutationFn: api.retryOperation, onSuccess: refresh, onError: () => showToast(text('任务重试失败'), 'error') });
  const cancel = useMutation({ mutationFn: api.cancelOperation, onSuccess: refresh, onError: () => showToast(text('任务取消失败'), 'error') });
  const verify = useMutation({
    mutationFn: api.verifyBackup,
    onSuccess: (result) => showToast(result.restorable ? text('备份校验通过') : text('备份校验失败'), result.restorable ? 'success' : 'error'),
    onError: () => showToast(text('备份校验失败'), 'error'),
  });

  async function previewRestore(item: BackupArtifact) {
    try {
      const preview = await api.previewRestore(item.id);
      showToast(preview.restorable ? text('恢复预览已通过') : text('备份校验失败'), preview.restorable ? 'success' : 'error');
    } catch {
      showToast(text('备份校验失败'), 'error');
    }
  }

  async function restoreBackup(item: BackupArtifact) {
    try {
      const preview = await api.previewRestore(item.id);
      if (!preview.restorable) {
        showToast(text('备份校验失败'), 'error');
        return;
      }
      if (await confirm({ title: text('恢复系统备份？'), description: text('将覆盖面板配置和数据库，并在恢复前创建保护性备份。'), tone: 'danger' })) {
        restore.mutate(item.id);
      }
    } catch {
      showToast(text('备份校验失败'), 'error');
    }
  }

  async function deleteBackup(item: BackupArtifact) {
    if (await confirm({ title: text('删除备份？'), description: text('该备份文件将被永久删除。'), tone: 'danger' })) {
      remove.mutate(item.id);
    }
  }

  async function retryOperation(item: MaintenanceOperation) {
    if (await confirm({ title: text('重试此任务？'), description: text('将创建新的任务记录并重新执行。'), tone: 'danger' })) {
      retry.mutate(item.id);
    }
  }

  async function cancelOperation(item: MaintenanceOperation) {
    if (await confirm({ title: text('取消此任务？'), tone: 'danger' })) {
      cancel.mutate(item.id);
    }
  }

  return (
    <div className="page-stack">
      <PageTitle title={text('维护中心')} description={text('管理备份、恢复、后台任务和操作记录。')} />
      <Card className="p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="section-title">{text('备份')}</h2>
          <SpinnerButton
            className="btn primary"
            loading={create.isPending}
            onClick={async () => {
              if (await confirm({ title: text('创建系统备份？'), description: text('备份包含面板配置、数据库和版本信息。') })) create.mutate();
            }}
          >
            {text('立即备份')}
          </SpinnerButton>
        </div>
        {backups.isError ? <p className="mt-3 text-sm text-red-700">{text('备份列表加载失败')}</p> : null}
        <div className="mt-4 grid gap-2">
          {backups.data?.length ? backups.data.map((item) => (
            <div className="flex flex-wrap items-center gap-3 rounded border border-panel-line p-3" key={item.id + '-' + item.name}>
              <div className="min-w-0 flex-1">
                <div className="font-medium">{item.name}</div>
                <div className="text-xs text-panel-muted">{item.size} bytes · {item.created_at}</div>
                {item.id === 0 ? <div className="mt-1 text-xs text-panel-muted">{text('无法验证的旧备份')}</div> : null}
              </div>
              {item.id > 0 ? <>
                <button className="btn secondary" onClick={() => verify.mutate(item.id)}>{text('校验')}</button>
                <button className="btn secondary" onClick={() => void previewRestore(item)}>{text('预览恢复')}</button>
                <button className="btn danger" onClick={() => void restoreBackup(item)}>{text('恢复')}</button>
                <button className="btn danger" onClick={() => void deleteBackup(item)}>{text('删除')}</button>
              </> : null}
            </div>
          )) : <p className="mt-3 text-sm text-panel-muted">{text('暂无备份')}</p>}
        </div>
      </Card>

      <Card className="p-5">
        <h2 className="section-title">{text('后台任务')}</h2>
        {operations.isError ? <p className="mt-3 text-sm text-red-700">{text('任务列表加载失败')}</p> : null}
        <div className="mt-4 grid gap-2">
          {operations.data?.length ? operations.data.map((item) => (
            <div className="rounded border border-panel-line p-3" key={item.id}>
              <div className="flex flex-wrap items-center gap-2">
                <strong>#{item.id} {item.type}</strong>
                <span>{text(item.status)}</span>
                {item.status === 'failed' || item.status === 'interrupted' ? (
                  <button className="btn secondary ml-auto" onClick={() => void retryOperation(item)}>{text('重试')}</button>
                ) : null}
                {item.status === 'running' && item.type === 'backup.create' ? (
                  <button className="btn secondary ml-auto" onClick={() => void cancelOperation(item)}>{text('取消')}</button>
                ) : null}
              </div>
              <div className="mt-1 text-xs text-panel-muted">{item.stage} · {item.progress}% · {item.created_at}</div>
              {item.detail ? <div className="mt-2 break-all text-sm">{item.detail}</div> : null}
              {item.error_code ? <div className="mt-1 text-xs text-red-700">{item.error_code}</div> : null}
            </div>
          )) : <p className="mt-3 text-sm text-panel-muted">{text('暂无任务')}</p>}
        </div>
      </Card>

      <Card className="p-5">
        <div className="flex items-center justify-between gap-3">
          <h2 className="section-title">{text('操作审计')}</h2>
          <button className="btn secondary" onClick={() => void api.exportAuditEvents()}>{text('导出 CSV')}</button>
        </div>
        {audit.isError ? <p className="mt-3 text-sm text-red-700">{text('审计记录加载失败')}</p> : null}
        <div className="mt-4 grid gap-2">
          {audit.data?.length ? audit.data.map((event) => (
            <div className="rounded border border-panel-line p-3" key={event.id}>
              <div className="flex flex-wrap gap-2">
                <strong>{event.action}</strong>
                <span>{text(event.outcome)}</span>
                <span className="text-panel-muted">{event.actor} · {event.created_at}</span>
              </div>
              {event.error_code ? <div className="mt-1 text-sm text-red-700">{event.error_code}</div> : null}
            </div>
          )) : <p className="mt-3 text-sm text-panel-muted">{text('暂无操作记录')}</p>}
        </div>
      </Card>
    </div>
  );
}

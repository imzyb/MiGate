import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Archive, ChevronDown, Plus } from 'lucide-react';
import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import type { BackupArtifact } from '../../api/types';
import { getAPIErrorMessage } from '../../api/client';
import { api } from '../../api/endpoints';
import { SpinnerButton, useConfirm, useToast } from '../../components/ui';
import { formatBytes } from '../../lib/format';
import { useI18n } from '../../lib/i18n';
import { refreshMaintenanceDependencies, refreshQuery } from '../../lib/queryInvalidation';
import { Notice, OperationsTime, StatusPill, useBackups } from './shared';

export default function BackupRecovery() {
  const { text } = useI18n();
  const confirm = useConfirm();
  const { showToast } = useToast();
  const client = useQueryClient();
  const navigate = useNavigate();
  const backups = useBackups();
  const [selected, setSelected] = useState<number | null>(null);
  const create = useMutation({
    mutationFn: api.createBackup,
    onSuccess: ({ operation_id }) => {
      void refreshMaintenanceDependencies(client);
      showToast(text('备份任务已提交'), 'info');
      navigate('/operations/activity?entry=task-' + operation_id);
    },
    onError: (error) => showToast(getAPIErrorMessage(error, text('备份创建失败')), 'error'),
  });

  return (
    <section className="operations-stack operations-tight">
      <header className="operations-section-heading">
        <div>
          <h2 className="operations-section-title">{text('系统备份')}</h2>
          <p>{text('备份包含面板配置、数据库和版本信息。最多保留最近 30 份备份。')}</p>
        </div>
        <SpinnerButton className="btn primary" loading={create.isPending} onClick={async () => {
          if (await confirm({ title: text('创建系统备份？'), description: text('备份包含面板配置、数据库和版本信息。') })) create.mutate();
        }}><Plus className="h-4 w-4" aria-hidden="true" /> {text('创建备份')}</SpinnerButton>
      </header>
      <div className="operations-surface">
        <Notice loading={backups.isPending} error={backups.isError ? '备份列表加载失败' : undefined} retry={() => refreshQuery(backups)}
          empty={backups.data?.length === 0 ? '暂无备份' : undefined} />
        {backups.data?.map((item, index) => {
          const opened = item.id > 0 && selected === item.id;
          const summary = (
            <>
              <span className="operations-entry-icon"><Archive aria-hidden="true" /></span>
              <span className="operations-row-copy">
                <strong>{item.name}</strong>
                <small><OperationsTime value={item.created_at} /> · {formatBytes(item.size)}</small>
              </span>
              {item.id === 0 ? <StatusPill label="无法验证的旧备份" /> : index === 0 ? <StatusPill label="最新" /> : null}
            </>
          );
          return (
            <div className="operations-entry" key={item.id + '-' + item.name}>
              {item.id > 0 ? (
                <button className="operations-row operations-entry-trigger" aria-expanded={opened} onClick={() => setSelected(opened ? null : item.id)}>
                  {summary}<ChevronDown className="operations-chevron" aria-hidden="true" />
                </button>
              ) : <div className="operations-row">{summary}</div>}
              {opened ? <BackupDetail item={item} /> : null}
            </div>
          );
        })}
      </div>
    </section>
  );
}

function BackupDetail({ item }: { item: BackupArtifact }) {
  const { text } = useI18n();
  const confirm = useConfirm();
  const { showToast } = useToast();
  const navigate = useNavigate();
  const client = useQueryClient();
  // The preview endpoint performs the same integrity checks as standalone verification.
  const preview = useQuery({ queryKey: ['backup-preview', item.id, item.sha256], queryFn: () => api.previewRestore(item.id), staleTime: 0 });
  const restore = useMutation({
    mutationFn: api.restoreBackup,
    onSuccess: () => {
      void refreshMaintenanceDependencies(client);
      showToast(text('恢复任务已提交，面板重启期间可能短暂断开。'), 'info');
      // A successful database restore records its result in the restored database under a new ID.
      navigate('/operations/activity');
    },
    onError: (error) => showToast(getAPIErrorMessage(error, text('备份恢复失败')), 'error'),
  });
  const remove = useMutation({
    mutationFn: api.deleteBackup,
    onSuccess: () => {
      void refreshMaintenanceDependencies(client);
      showToast(text('备份已删除'), 'success');
    },
    onError: (error) => showToast(getAPIErrorMessage(error, text('备份删除失败')), 'error'),
  });
  const busy = restore.isPending || remove.isPending || remove.isSuccess;

  return (
    <div className="operations-entry-detail">
      <Notice loading={preview.isPending} error={preview.isError ? '备份校验失败' : undefined} retry={() => refreshQuery(preview)} />
      {preview.isError && preview.error ? <p>{getAPIErrorMessage(preview.error, text('备份校验失败'))}</p> : null}
      {preview.data && !preview.isError ? (
        <>
          <div className="operations-inline-actions">
            <StatusPill tone={preview.data.restorable ? 'ok' : 'error'} label={preview.data.restorable ? '备份校验通过' : '备份校验失败'} />
          </div>
          <strong>{text('恢复内容')}</strong>
          <ul className="operations-backup-contents">
            {(preview.data.entries ?? []).map((entry, index) => <li key={entry + ':' + index}><code>{entry}</code></li>)}
          </ul>
        </>
      ) : null}
      <div className="operations-inline-actions">
        <SpinnerButton className="btn primary" loading={restore.isPending} disabled={busy || preview.isFetching || preview.isError || !preview.data?.restorable} onClick={async () => {
          if (await confirm({ title: text('恢复系统备份？'), description: item.name + '\n' + text('将覆盖面板配置和数据库，并在恢复前创建保护性备份。'), tone: 'danger' })) restore.mutate(item.id);
        }}>{text('恢复此备份')}</SpinnerButton>
        <SpinnerButton className="btn secondary" loading={remove.isPending} disabled={busy} onClick={async () => {
          if (await confirm({ title: text('删除备份？'), description: item.name + '\n' + text('该备份文件将被永久删除。'), tone: 'danger' })) remove.mutate(item.id);
        }}>{text('删除')}</SpinnerButton>
      </div>
    </div>
  );
}

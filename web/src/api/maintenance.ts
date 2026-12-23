import { apiText, get, post } from './client';
import type { ActivityPage, AuditEvent, BackupArtifact, MaintenanceOperation } from './types';

const confirmedSystemAction = { confirm: true, allow_system_changes: true };

export const maintenanceAPI = {
  activity: async (filter: string, page: number, pageSize: number) => {
    const query = new URLSearchParams({ filter, page: String(page), page_size: String(pageSize) });
    const result = await get<ActivityPage>('/api/activity?' + query);
    if (!Array.isArray(result?.items)) throw new Error('invalid_activity_response');
    return result;
  },
  operations: () => get<MaintenanceOperation[]>('/api/operations'),
  operation: (id: number) => get<MaintenanceOperation>('/api/operations/' + id),
  auditEvents: () => get<AuditEvent[]>('/api/audit-events'),
  auditEvent: (id: number) => get<AuditEvent>('/api/audit-events?id=' + id),
  backups: () => get<BackupArtifact[]>('/api/backups'),
  createBackup: () => post<{ operation_id: number }>('/api/backups', confirmedSystemAction),
  verifyBackup: (id: number) => get<{ backup: BackupArtifact; entries: string[]; restorable: boolean }>('/api/backups/' + id + '/verify'),
  previewRestore: (id: number) => get<{ backup: BackupArtifact; entries: string[]; restorable: boolean }>('/api/backups/' + id + '/restore/preview'),
  restoreBackup: (id: number) => post<{ operation_id: number }>('/api/backups/' + id + '/restore', confirmedSystemAction),
  deleteBackup: (id: number) => post<{ status: string }>('/api/backups/' + id + '/delete', confirmedSystemAction),
  retryOperation: (id: number) => post<{ operation_id: number }>('/api/operations/' + id + '/retry', confirmedSystemAction),
  cancelOperation: (id: number) => post<{ operation_id: number; status: string }>('/api/operations/' + id + '/cancel', confirmedSystemAction),
  exportAuditEvents: async () => {
    const csv = await apiText('/api/audit-events/export?all=true');
    const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = 'migate-audit-events.csv';
    link.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  },
};

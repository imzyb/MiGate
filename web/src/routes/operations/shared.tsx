import { useQuery } from '@tanstack/react-query';
import { api } from '../../api/endpoints';
import { useI18n } from '../../lib/i18n';

export function useBackups() {
  return useQuery({
    queryKey: ['backups'],
    queryFn: async () => [...((await api.backups()) ?? [])].sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at) || b.id - a.id),
    refetchInterval: 10_000,
  });
}

export function OperationsTime({ value }: { value: string }) {
  const { lang } = useI18n();
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return <span>{value}</span>;
  return <time dateTime={date.toISOString()} title={date.toLocaleString(lang)}>{date.toLocaleString(lang, { dateStyle: 'medium', timeStyle: 'short' })}</time>;
}

export function Notice({ loading, error, empty, retry }: { loading?: boolean; error?: string; empty?: string; retry?: () => void }) {
  const { text, t } = useI18n();
  if (error) return <div className="operations-notice" role="alert"><span>{text(error)}</span>{retry ? <button className="btn secondary" onClick={retry}>{text('重试')}</button> : null}</div>;
  const message = loading ? t('loading') : empty && text(empty);
  return message ? <p className="operations-notice" role={loading ? 'status' : undefined}>{message}</p> : null;
}

export function StatusPill({ tone = 'neutral', label }: { tone?: 'ok' | 'warning' | 'error' | 'neutral'; label: string }) {
  const { text } = useI18n();
  return <span className="operations-status" data-tone={tone}>{text(label)}</span>;
}

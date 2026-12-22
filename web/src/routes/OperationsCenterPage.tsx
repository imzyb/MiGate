import { Activity, ServerCog } from 'lucide-react';
import { NavLink, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { useI18n } from '../lib/i18n';
import CorePage from './CorePage';
import { ActivityPage } from './operations/Activity';
import BackupRecovery from './operations/BackupRecovery';
import './operations/operations.css';

const sections = [
  { path: '/operations', label: '核心服务', icon: ServerCog, end: true },
  { path: '/operations/activity', label: '活动记录', icon: Activity },
];

export default function OperationsCenterPage() {
  const { t, text } = useI18n();
  const location = useLocation();
  return (
    <div className="operations-center">
      <header className="operations-header">
        <h1>{t('operations_center')}</h1>
      </header>
      <nav className="operations-nav" aria-label={t('operations_center')}>
        {sections.map(({ path, label, icon: Icon, end }) => (
          <NavLink key={path} to={path} end={end} className={({ isActive }) => {
            if (path === '/operations') return isActive || location.pathname.startsWith('/operations/core') ? 'active' : undefined;
            return isActive ? 'active' : undefined;
          }}>
            <Icon aria-hidden="true" /> {text(label)}
          </NavLink>
        ))}
      </nav>
      <Routes>
        <Route index element={<CoreServicePage core="xray" />} />
        <Route path="overview" element={<Navigate to="/operations/core/xray" replace />} />
        <Route path="core" element={<Navigate to="/operations/core/xray" replace />} />
        <Route path="core/xray" element={<CoreServicePage core="xray" />} />
        <Route path="core/singbox" element={<CoreServicePage core="singbox" />} />
        <Route path="backups" element={<Navigate to="/operations/core/xray#backups" replace />} />
        <Route path="activity" element={<ActivityPage />} />
        <Route path="*" element={<Navigate to="/operations/core/xray" replace />} />
      </Routes>
    </div>
  );
}

function CoreServicePage({ core }: { core: 'xray' | 'singbox' }) {
  return <><CorePage key={core} core={core} /><div id="backups"><BackupRecovery /></div></>;
}

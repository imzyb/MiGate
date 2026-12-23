import type { QueryClient } from '@tanstack/react-query';

type RefreshableQuery = {
  refetch: () => unknown;
};

export function refreshTopologyDependencies(queryClient: QueryClient) {
  return Promise.all([
    queryClient.invalidateQueries({ queryKey: ['inbounds'] }),
    queryClient.invalidateQueries({ queryKey: ['outbounds'] }),
    queryClient.invalidateQueries({ queryKey: ['routing-rules'] }),
    queryClient.invalidateQueries({ queryKey: ['dashboard-summary'] }),
    invalidateTrafficV2Snapshot(queryClient),
    invalidateTrafficV2Analytics(queryClient),
  ]);
}

export function refreshTopologyWriteDependencies(queryClient: QueryClient) {
  return Promise.all([
    refreshTopologyDependencies(queryClient),
    invalidateQueryKeys(queryClient, [
      ['config-revisions'],
      ['xray', 'status'], ['xray', 'config-preview'], ['xray', 'diagnostics'],
      ['singbox', 'status'], ['singbox', 'config-preview'], ['singbox', 'diagnostics'],
    ]),
  ]);
}

export function refreshOutboundDependencies(queryClient: QueryClient) {
  refreshTopologyDependencies(queryClient);
  queryClient.invalidateQueries({ queryKey: ['outbound-subscriptions'] });
}

function invalidateQueryKeys(queryClient: QueryClient, keys: string[][]) {
  return Promise.all(keys.map((queryKey) => queryClient.invalidateQueries({ queryKey })));
}

export function refreshSettingsDependencies(queryClient: QueryClient) {
  invalidateQueryKeys(queryClient, [['settings'], ['cert-status'], ['certificates'], ['certificate-inbounds']]);
}

export function refreshCertificateApplyDependencies(queryClient: QueryClient) {
  invalidateQueryKeys(queryClient, [['cert-status'], ['certificates'], ['certificate-inbounds'], ['inbounds'], ['dashboard-summary']]);
}

export function refreshCertificateOperationDependencies(queryClient: QueryClient) {
  invalidateQueryKeys(queryClient, [['certificate-operations']]);
}

export function refreshUpdateDependencies(queryClient: QueryClient) {
  invalidateQueryKeys(queryClient, [['update-status'], ['update-logs']]);
}

export function refreshConfigRevisionHistory(queryClient: QueryClient) {
  return queryClient.invalidateQueries({ queryKey: ['config-revisions'] });
}

export function refreshCoreHealthDependencies(queryClient: QueryClient) {
  return Promise.all([
    invalidateQueryKeys(queryClient, [['health-center'], ['config-revisions'], ['activity'], ['activity-detail', 'config'], ['xray', 'status'], ['singbox', 'status']]),
    refreshCoreRuntimeQueries(queryClient, 'xray'),
    refreshCoreRuntimeQueries(queryClient, 'singbox'),
  ]);
}

export function refreshCoreRuntimeQueries(queryClient: QueryClient, core: 'xray' | 'singbox') {
  return invalidateQueryKeys(queryClient, [[core, 'config'], [core, 'config-preview'], [core, 'diagnostics']]);
}

export function refreshSessionDependencies(queryClient: QueryClient) {
  invalidateQueryKeys(queryClient, [['sessions']]);
}

export function refreshSessionState(queryClient: QueryClient) {
  invalidateQueryKeys(queryClient, [['session']]);
}

export function refreshMaintenanceDependencies(queryClient: QueryClient) {
  return invalidateQueryKeys(queryClient, [['activity'], ['activity-detail', 'task'], ['operations'], ['backups'], ['audit-events']]);
}

export function invalidateTrafficV2Snapshot(queryClient: QueryClient) {
  return queryClient.invalidateQueries({ queryKey: ['traffic-v2-snapshot'] });
}

export function invalidateTrafficV2Analytics(queryClient: QueryClient) {
  return queryClient.invalidateQueries({ queryKey: ['traffic-v2-analytics'] });
}

export function refetchTopologyDependencies(queryClient: QueryClient) {
  return Promise.all([
    queryClient.refetchQueries({ queryKey: ['inbounds'] }),
    queryClient.refetchQueries({ queryKey: ['outbounds'] }),
    queryClient.refetchQueries({ queryKey: ['routing-rules'] }),
  ]);
}

export function refreshQuery(query: RefreshableQuery) {
  return query['refetch']();
}

export function refreshQueries(queries: RefreshableQuery[]) {
  queries.forEach(refreshQuery);
}

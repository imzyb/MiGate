import { del, get, post } from './client';
import type { Session, SessionInfo, VersionResponse } from './types';

export const sessionEndpoint = '/api/session';

export const sessionAPI = {
  login: (username: string, password: string, totpCode = '', recoveryCode = '') => post<{ status: string }>('/api/login', { username, password, totp_code: totpCode, recovery_code: recoveryCode }),
  totpStatus: () => get<{ enabled: boolean }>('/api/auth/totp/status'),
  totpSetup: () => post<{ secret: string; otpauth_uri: string }>('/api/auth/totp/setup'),
  totpConfirm: (code: string) => post<{ enabled: boolean; recovery_codes: string[] }>('/api/auth/totp/confirm', { code }),
  totpDisable: (code: string) => post<{ status: string }>('/api/auth/totp/disable', { code }),
  totpRecoveryCodes: (code: string) => post<{ recovery_codes: string[] }>('/api/auth/totp/recovery-codes/regenerate', { code }),
  changePassword: (currentPassword: string, newPassword: string) => post<{ status: string }>('/api/auth/password/change', { current_password: currentPassword, new_password: newPassword }),
  logout: () => post<{ status: string }>('/api/logout'),
  session: () => get<Session>(sessionEndpoint),
  sessions: () => get<SessionInfo[]>('/api/sessions'),
  revokeSession: (id: number) => del<{ status: string }>(`/api/sessions/${id}`),
  revokeOtherSessions: () => del<{ status: string; revoked: number }>('/api/sessions/others'),
  health: () => get<{ status: string; mode: string }>('/api/health'),
  version: () => get<VersionResponse>('/api/version'),
};

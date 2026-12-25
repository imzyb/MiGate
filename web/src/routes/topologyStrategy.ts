import type { Outbound } from '../api/types';

export type StrategyMode = 'selector' | 'fallback' | 'load-balance';
export type OutboundHealth = { outboundId: number; latency?: number; error?: string; checkedAt: number };
export type StrategyDraft = { name: string; mode: StrategyMode; outboundIds: number[]; selectedId?: number; health: OutboundHealth[] };

export function strategyModeLabel(mode: StrategyMode) {
  if (mode === 'selector') return '手动选择';
  if (mode === 'fallback') return '故障转移';
  return '负载均衡';
}

export function chooseStrategyOutbound(strategy: Pick<StrategyDraft, 'mode' | 'outboundIds' | 'selectedId' | 'health'>, outbounds: Outbound[], cursor = 0) {
  const candidates = strategy.outboundIds.map((id) => outbounds.find((item) => item.id === id)).filter((item): item is Outbound => !!item && item.enabled !== false);
  if (!candidates.length) return undefined;
  if (strategy.mode === 'selector') return candidates.find((item) => item.id === strategy.selectedId) || candidates[0];
  if (strategy.mode === 'fallback') {
    return candidates.find((item) => {
      const health = strategy.health.find((sample) => sample.outboundId === item.id);
      return health && !health.error;
    }) || candidates[0];
  }
  return candidates[Math.abs(cursor) % candidates.length];
}

export function strategyHealthLabel(sample: OutboundHealth | undefined) {
  if (!sample) return '未检测';
  if (sample.error) return sample.error;
  return sample.latency == null ? '可用' : sample.latency + ' ms';
}

import { describe, expect, it } from 'vitest';
import type { Outbound } from '../api/types';
import { chooseStrategyOutbound, strategyHealthLabel } from './topologyStrategy';

const outbounds: Outbound[] = [
  { id: 1, tag: 'a', protocol: 'socks', enabled: true },
  { id: 2, tag: 'b', protocol: 'socks', enabled: true },
];

describe('topology exit strategies', () => {
  it('keeps selector mode on the selected enabled outbound', () => {
    expect(chooseStrategyOutbound({ mode: 'selector', outboundIds: [1, 2], selectedId: 2, health: [] }, outbounds)?.id).toBe(2);
  });

  it('falls back to the first healthy candidate', () => {
    expect(chooseStrategyOutbound({ mode: 'fallback', outboundIds: [1, 2], health: [{ outboundId: 1, error: 'timeout', checkedAt: 1 }, { outboundId: 2, latency: 40, checkedAt: 1 }] }, outbounds)?.id).toBe(2);
  });

  it('rotates load-balance candidates and formats health', () => {
    expect(chooseStrategyOutbound({ mode: 'load-balance', outboundIds: [1, 2], health: [] }, outbounds, 3)?.id).toBe(2);
    expect(strategyHealthLabel({ outboundId: 1, latency: 22, checkedAt: 1 })).toBe('22 ms');
    expect(strategyHealthLabel({ outboundId: 1, error: 'timeout', checkedAt: 1 })).toBe('timeout');
  });
});

import { detectionDetail, eventFieldRows, normalizeEventId } from './event-detail';

describe('event detail helpers', () => {
  it('accepts short and full event IDs', () => {
    expect(normalizeEventId('206')).toBe('EVT-0206');
    expect(normalizeEventId(' evt-206 ')).toBe('EVT-0206');
    expect(normalizeEventId('EVT-0206')).toBe('EVT-0206');
    expect(normalizeEventId('jdavis')).toBeNull();
    expect(normalizeEventId('')).toBeNull();
  });

  it('lists every logged field and skips empty ones', () => {
    expect(
      eventFieldRows({
        event_id: 'EVT-0206',
        bucket: 'corp-share',
        bucket_owner: 'INTERNAL',
        action: '',
        file_size_bytes: 0,
      }),
    ).toEqual([
      { label: 'bucket', value: 'corp-share' },
      { label: 'bucket owner', value: 'INTERNAL' },
      { label: 'file size bytes', value: '0' },
    ]);
  });

  it('says whether the rules back up an outlier', () => {
    const row = {
      event_id: 'EVT-0001',
      detector: 'outlier' as const,
      rule_id: 'pyod-iforest',
      title: 'Statistical outlier',
      level: 'informational',
      seed: false,
      score: 0.6,
      reasons: ['rare process'],
    };
    expect(detectionDetail({ ...row, outlier_status: 'demoted' })).toContain(
      'not linked to the incident',
    );
    expect(detectionDetail({ ...row, outlier_status: 'corroborated' })).toContain(
      'Also linked',
    );
  });
});

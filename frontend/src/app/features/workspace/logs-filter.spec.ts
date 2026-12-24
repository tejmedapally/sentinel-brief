import type { LogEventDto } from '../../shared/api';
import { filterLogs } from './logs-filter';

const row = (partial: Partial<LogEventDto> & Pick<LogEventDto, 'event_id' | 'status'>): LogEventDto => ({
  timestamp: '2026-06-10T08:12:33Z',
  source_type: 'endpoint',
  event_name: 'process_create',
  host: 'WKSTN-07',
  account: 'jdavis',
  detail: 'cmd.exe',
  phase: null,
  search: `${partial.event_id} endpoint wkstn-07 jdavis cmd.exe`.toLowerCase(),
  ...partial,
});

const rows = [
  row({ event_id: 'EVT-0221', status: 'linked' }),
  row({
    event_id: 'EVT-0206',
    status: 'clear',
    source_type: 'auth',
    host: 'WKSTN-08',
    account: 'jclark',
    search: 'evt-0206 auth wkstn-08 jclark',
  }),
  row({ event_id: 'EVT-0300', status: 'flagged', search: 'evt-0300 endpoint 10.0.3.29' }),
];

describe('filterLogs', () => {
  it('finds an event by host or address', () => {
    expect(filterLogs(rows, 'WKSTN-08', 'all', 'all').map((item) => item.event_id)).toEqual([
      'EVT-0206',
    ]);
    expect(filterLogs(rows, '10.0.3.29', 'all', 'all').map((item) => item.event_id)).toEqual([
      'EVT-0300',
    ]);
  });

  it('keeps the three summary groups separate', () => {
    expect(filterLogs(rows, '', 'linked', 'all')).toHaveLength(1);
    expect(filterLogs(rows, '', 'flagged', 'all')).toHaveLength(1);
    expect(filterLogs(rows, '', 'clear', 'auth')).toHaveLength(1);
  });
});

import type { LogEventDto, LogStatus } from '../../shared/api';

export type LogStatusFilter = LogStatus | 'all';
export type LogSourceFilter = string | 'all';

/** Keep rows that match the typed search and the chosen status and source. */
export function filterLogs(
  rows: readonly LogEventDto[],
  query: string,
  status: LogStatusFilter,
  source: LogSourceFilter,
): LogEventDto[] {
  const needle = query.trim().toLowerCase();
  return rows.filter((row) => {
    if (status !== 'all' && row.status !== status) {
      return false;
    }
    if (source !== 'all' && row.source_type !== source) {
      return false;
    }
    return !needle || row.search.includes(needle);
  });
}

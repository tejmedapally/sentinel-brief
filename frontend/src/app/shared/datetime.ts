/** Shared Angular DatePipe format strings (12-hour + AM/PM). */
export const SB_DATE_SHORT = 'MMM d, h:mm a';
export const SB_DATE_TIME = 'MMM d, h:mm:ss a';

/** Format an ISO timestamp for UI copy (local time, 12-hour + AM/PM). */
export function formatSbDateShort(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) {
    return iso.slice(0, 16);
  }
  return new Intl.DateTimeFormat('en-US', {
    month: 'short',
    day: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
    hour12: true,
  }).format(d);
}

/** Format an ISO timestamp with seconds (local time, 12-hour + AM/PM). */
export function formatSbDateTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) {
    return iso.slice(0, 19);
  }
  return new Intl.DateTimeFormat('en-US', {
    month: 'short',
    day: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
    second: '2-digit',
    hour12: true,
  }).format(d);
}

/** Short format plus the viewer's time zone, for places that show it once. */
export function formatSbDateZone(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) {
    return iso.slice(0, 16);
  }
  return new Intl.DateTimeFormat('en-US', {
    month: 'short',
    day: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
    hour12: true,
    timeZoneName: 'short',
  }).format(d);
}

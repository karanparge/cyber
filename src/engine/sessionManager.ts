import type {
  NormalizedEvent,
  SessionizationMode,
  SessionRecord,
} from '../types/deception.ts';
import { extractSessionFeatures } from './featureExtractor.ts';

export function buildSessions(
  events: NormalizedEvent[],
  mode: SessionizationMode = 'inactivity_timeout',
  inactivityTimeoutMinutes = 5,
): SessionRecord[] {
  if (!events.length) return [];

  const bySource = new Map<string, NormalizedEvent[]>();
  for (const ev of events) {
    const list = bySource.get(ev.source_pseudonym) || [];
    list.push(ev);
    bySource.set(ev.source_pseudonym, list);
  }

  const sessions: SessionRecord[] = [];
  const timeoutMs = Math.max(inactivityTimeoutMinutes, 1) * 60 * 1000;

  for (const [source, sourceEvents] of bySource.entries()) {
    const sorted = [...sourceEvents].sort(
      (a, b) => Date.parse(a.event_time) - Date.parse(b.event_time),
    );

    if (mode === 'fixed_bucket') {
      const buckets = new Map<string, NormalizedEvent[]>();
      for (const ev of sorted) {
        const dt = new Date(ev.event_time);
        const bucketMinute =
          Math.floor(dt.getUTCMinutes() / inactivityTimeoutMinutes) * inactivityTimeoutMinutes;
        const pad = (n: number) => String(n).padStart(2, '0');
        const key = `${dt.getUTCFullYear()}${pad(dt.getUTCMonth() + 1)}${pad(dt.getUTCDate())}T${pad(dt.getUTCHours())}${pad(bucketMinute)}`;
        const sessionId = `sess_${source}_${key}`;
        const list = buckets.get(sessionId) || [];
        list.push({ ...ev, session_id: sessionId });
        buckets.set(sessionId, list);
      }

      for (const [sessionId, sessEvents] of buckets.entries()) {
        sessions.push({
          session_id: sessionId,
          source_pseudonym: source,
          first_seen: sessEvents[0].event_time,
          last_seen: sessEvents[sessEvents.length - 1].event_time,
          event_count: sessEvents.length,
          sessionization_mode: mode,
          features: extractSessionFeatures(sessEvents),
          events: sessEvents,
        });
      }
      continue;
    }

    let currentGroup: NormalizedEvent[] = [];
    let sessionIndex = 1;

    const flushGroup = (group: NormalizedEvent[]) => {
      if (!group.length) return;
      const dt = new Date(group[0].event_time);
      const pad = (n: number) => String(n).padStart(2, '0');
      const stamp = `${dt.getUTCFullYear()}${pad(dt.getUTCMonth() + 1)}${pad(dt.getUTCDate())}T${pad(dt.getUTCHours())}${pad(dt.getUTCMinutes())}${pad(dt.getUTCSeconds())}`;
      const sessionId = `sess_${source}_${stamp}_${sessionIndex}`;
      const tagged = group.map((ev) => ({ ...ev, session_id: sessionId }));
      sessions.push({
        session_id: sessionId,
        source_pseudonym: source,
        first_seen: tagged[0].event_time,
        last_seen: tagged[tagged.length - 1].event_time,
        event_count: tagged.length,
        sessionization_mode: mode,
        features: extractSessionFeatures(tagged),
        events: tagged,
      });
      sessionIndex += 1;
    };

    for (const ev of sorted) {
      if (!currentGroup.length) {
        currentGroup.push(ev);
        continue;
      }
      const prevTs = Date.parse(currentGroup[currentGroup.length - 1].event_time);
      const currTs = Date.parse(ev.event_time);
      if (currTs - prevTs > timeoutMs) {
        flushGroup(currentGroup);
        currentGroup = [ev];
      } else {
        currentGroup.push(ev);
      }
    }
    flushGroup(currentGroup);
  }

  return sessions.sort((a, b) => Date.parse(b.last_seen) - Date.parse(a.last_seen));
}

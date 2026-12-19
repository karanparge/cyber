import type { ActiveStage, NormalizedEvent, SessionFeatures } from '../types/deception.ts';

function inferEventStageHint(ev: NormalizedEvent): ActiveStage | 'neutral' {
  if (ev.features.command_family && ev.features.command_family !== 'none') {
    return 'post_compromise';
  }
  if (ev.features.exploit_indicator) {
    return 'exploitation';
  }
  if (ev.features.auth_outcome === 'failed') {
    return 'credential_probing';
  }
  if (
    ev.features.path_category === 'port_probe' ||
    ev.target_service === 'port_sweep' ||
    ev.features.path.includes('swagger') ||
    ev.features.path.includes('robots') ||
    ev.features.path.includes('sitemap')
  ) {
    return 'reconnaissance';
  }
  if (ev.features.path_category === 'health') {
    return 'benign';
  }
  return 'neutral';
}

export const DOS_FLOOD_RPM_THRESHOLD = 100;
export const IDOR_MIN_INCREMENTING_IDS = 3;

function detectIdorSequences(orderedEvents: NormalizedEvent[]): {
  detected: boolean;
  template: string | null;
  maxRun: number;
} {
  const byTemplate = new Map<string, number[]>();

  for (const ev of orderedEvents) {
    const rawPath = (ev.features.path || '').split('?')[0];
    if (!rawPath) continue;
    const match = rawPath.match(/\/(\d+)(?=\/|$)/);
    if (!match) continue;
    const idVal = Number.parseInt(match[1], 10);
    if (!Number.isFinite(idVal)) continue;
    const template = rawPath.replace(/\/\d+(?=\/|$)/, '/:id');
    const list = byTemplate.get(template) || [];
    list.push(idVal);
    byTemplate.set(template, list);
  }

  let bestTemplate: string | null = null;
  let bestRun = 0;

  for (const [template, ids] of byTemplate.entries()) {
    if (ids.length < IDOR_MIN_INCREMENTING_IDS) continue;
    let currentRun = 1;
    let maxRunForTemplate = 1;
    for (let i = 1; i < ids.length; i += 1) {
      if (ids[i] > ids[i - 1]) {
        currentRun += 1;
        if (currentRun > maxRunForTemplate) {
          maxRunForTemplate = currentRun;
        }
      } else if (ids[i] < ids[i - 1]) {
        currentRun = 1;
      }
    }
    if (maxRunForTemplate > bestRun) {
      bestRun = maxRunForTemplate;
      bestTemplate = template;
    }
  }

  return {
    detected: bestRun >= IDOR_MIN_INCREMENTING_IDS,
    template: bestRun >= IDOR_MIN_INCREMENTING_IDS ? bestTemplate : null,
    maxRun: bestRun,
  };
}

export function extractSessionFeatures(events: NormalizedEvent[]): SessionFeatures {
  if (!events.length) {
    return {
      event_count: 0,
      unique_services: 0,
      connection_rate_per_min: 0,
      window_events_per_min: 0,
      auth_attempts: 0,
      auth_failure_ratio: null,
      request_path_diversity: 0,
      exploit_pattern_count: 0,
      command_family_count: 0,
      session_duration_sec: 0,
      stage_transitions: 0,
      dominant_transition: 'none',
      session_depth_score: 0,
      missing_field_count: 1,
      missing_fields: ['events_empty'],
      primary_service: 'unknown',
      dos_flood_detected: false,
      idor_detected: false,
      idor_template: null,
      idor_sequence_length: 0,
      detected_attack_types: [],
    };
  }

  const ordered = [...events].sort(
    (a, b) => Date.parse(a.event_time) - Date.parse(b.event_time),
  );
  const timestamps = ordered.map((e) => Date.parse(e.event_time)).filter((t) => !Number.isNaN(t));
  const minTs = timestamps.length ? Math.min(...timestamps) : 0;
  const maxTs = timestamps.length ? Math.max(...timestamps) : 0;
  const rawDurationSec = Math.max((maxTs - minTs) / 1000, 0);
  const effectiveDurationMin = Math.max(rawDurationSec / 60, 0.25);

  // Sliding 60-second peak window rate (leakage-guarded: uses only timestamps <= current event)
  let peakWindowCount = 0;
  let left = 0;
  for (let right = 0; right < timestamps.length; right += 1) {
    while (timestamps[right] - timestamps[left] > 60_000) {
      left += 1;
    }
    peakWindowCount = Math.max(peakWindowCount, right - left + 1);
  }

  const services = new Set<string>();
  const paths = new Set<string>();
  const cmdFamilies = new Set<string>();
  const attackTypes = new Set<string>();
  const serviceCounts: Record<string, number> = {};
  const transitionCounts: Record<string, number> = {};

  let authAttempts = 0;
  let authFailures = 0;
  let exploitHits = 0;
  let stageTransitions = 0;
  let lastStage: ActiveStage | null = null;
  let missingFieldCount = 0;
  const missingFields = new Set<string>();

  for (const ev of ordered) {
    if (!ev.target_service || ev.target_service === 'unknown') {
      missingFieldCount += 1;
      missingFields.add('target_service');
    } else {
      services.add(ev.target_service);
      serviceCounts[ev.target_service] = (serviceCounts[ev.target_service] || 0) + 1;
    }

    if (!ev.features.path) {
      missingFields.add('request_path');
      missingFieldCount += 1;
    } else {
      paths.add(ev.features.path);
    }

    if (ev.features.command_family && ev.features.command_family !== 'none') {
      cmdFamilies.add(ev.features.command_family);
    }
    if (ev.features.auth_outcome === 'failed' || ev.features.auth_outcome === 'success') {
      authAttempts += 1;
      if (ev.features.auth_outcome === 'failed') {
        authFailures += 1;
      }
    }
    if (ev.features.exploit_indicator) {
      exploitHits += 1;
      if (ev.features.exploit_type && ev.features.exploit_type !== 'none') {
        attackTypes.add(ev.features.exploit_type);
      }
    }

    const hint = ev.features.event_stage_hint ?? inferEventStageHint(ev);
    if (hint !== 'neutral') {
      if (lastStage && lastStage !== hint) {
        stageTransitions += 1;
        const pair = `${lastStage} -> ${hint}`;
        transitionCounts[pair] = (transitionCounts[pair] || 0) + 1;
      }
      lastStage = hint;
    }
  }

  if (authAttempts === 0) {
    missingFields.add('auth_failure_ratio (no auth events)');
  }

  const connectionRatePerMin = Number((ordered.length / effectiveDurationMin).toFixed(2));
  const dosFloodDetected =
    connectionRatePerMin >= DOS_FLOOD_RPM_THRESHOLD || peakWindowCount >= DOS_FLOOD_RPM_THRESHOLD;
  if (dosFloodDetected) {
    attackTypes.add('dos_flood');
  }

  const idor = detectIdorSequences(ordered);
  if (idor.detected) {
    attackTypes.add('idor');
  }

  let primaryService = 'unknown';
  let maxCount = -1;
  for (const [svc, count] of Object.entries(serviceCounts)) {
    if (count > maxCount) {
      maxCount = count;
      primaryService = svc;
    }
  }

  let dominantTransition = 'none';
  let maxTrans = 0;
  for (const [pair, cnt] of Object.entries(transitionCounts)) {
    if (cnt > maxTrans) {
      maxTrans = cnt;
      dominantTransition = pair;
    }
  }

  // Normalized session depth score (0..1) combining interaction richness per §2.3 & §4.3
  const depthRaw =
    Math.min(ordered.length / 20, 0.25) +
    Math.min(cmdFamilies.size / 3, 0.35) +
    Math.min(exploitHits / 2, 0.22) +
    Math.min(authAttempts / 10, 0.1) +
    Math.min(stageTransitions / 3, 0.08) +
    (idor.detected ? 0.15 : 0) +
    (dosFloodDetected ? 0.12 : 0);
  const sessionDepthScore = Number(Math.min(depthRaw, 1).toFixed(3));

  return {
    event_count: ordered.length,
    unique_services: services.size,
    connection_rate_per_min: connectionRatePerMin,
    window_events_per_min: Number(peakWindowCount.toFixed(2)),
    auth_attempts: authAttempts,
    auth_failure_ratio: authAttempts > 0 ? Number((authFailures / authAttempts).toFixed(3)) : null,
    request_path_diversity: paths.size,
    exploit_pattern_count: exploitHits,
    command_family_count: cmdFamilies.size,
    session_duration_sec: Number(rawDurationSec.toFixed(2)),
    stage_transitions: stageTransitions,
    dominant_transition: dominantTransition,
    session_depth_score: sessionDepthScore,
    missing_field_count: missingFieldCount,
    missing_fields: [...missingFields],
    primary_service: primaryService,
    dos_flood_detected: dosFloodDetected,
    idor_detected: idor.detected,
    idor_template: idor.template,
    idor_sequence_length: idor.maxRun,
    detected_attack_types: [...attackTypes],
  };
}

import type {
  ContextHistoryEntry,
  ContextSnapshot,
  DecoyDefinition,
} from '../types/deception.ts';

export function createDefaultDecoys(): DecoyDefinition[] {
  const now = new Date().toISOString();
  return [
    {
      id: 'opencanary_low',
      name: 'OpenCanary Port Sweep Decoy',
      tier: 'low',
      services: ['port_sweep', 'ftp', 'http', 'ssh'],
      zones: ['dmz', 'internal', 'research_lab'],
      allowlisted: true,
      healthy: true,
      telemetry_value: 0.45,
      cost_risk: 0.1,
      last_health_check: now,
      port_binding: '127.0.0.1:2121,8888',
      egress_isolated: true,
      rollback_snapshot_ready: true,
    },
    {
      id: 'cowrie_ssh',
      name: 'Cowrie SSH/Telnet Medium Decoy',
      tier: 'medium',
      services: ['ssh', 'telnet'],
      zones: ['dmz', 'internal'],
      allowlisted: true,
      healthy: true,
      telemetry_value: 0.8,
      cost_risk: 0.3,
      last_health_check: now,
      port_binding: '127.0.0.1:2222',
      egress_isolated: true,
      rollback_snapshot_ready: true,
    },
    {
      id: 'vuln_web_api',
      name: 'Vulnerable Web API Container',
      tier: 'medium',
      services: ['http_api', 'http'],
      zones: ['dmz'],
      allowlisted: true,
      healthy: true,
      telemetry_value: 0.82,
      cost_risk: 0.35,
      last_health_check: now,
      port_binding: '127.0.0.1:8080',
      egress_isolated: true,
      rollback_snapshot_ready: true,
    },
    {
      id: 'isolated_kvm_vm',
      name: 'Isolated High-Interaction KVM VM',
      tier: 'high',
      services: ['ssh', 'http_api', 'multi'],
      zones: ['research_lab'],
      allowlisted: true,
      healthy: true,
      telemetry_value: 0.96,
      cost_risk: 0.85,
      last_health_check: now,
      port_binding: 'isolated_bridge_only',
      egress_isolated: true,
      rollback_snapshot_ready: true,
    },
  ];
}

export function createDefaultContext(): ContextSnapshot {
  return {
    context_version: '1.0.0',
    updated_at: new Date().toISOString(),
    updated_note: 'Initial lab baseline context',
    missing_context: false,
    network_zone: 'dmz',
    exposed_services: ['http_api', 'http', 'ssh', 'ftp', 'port_sweep'],
    time_window_label: 'business_hours',
    containment_policy: 'strict_egress_deny',
    asset_criticality: 0.85,
    current_alert_severity: 0.7,
    host_cpu_utilization: 0.35,
    host_memory_utilization: 0.42,
    high_interaction_approved: false,
    min_confidence_threshold: 0.5,
    decoys: createDefaultDecoys(),
  };
}

export function bumpContextVersion(version: string): string {
  const parts = version.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length !== 3 || parts.some((n) => Number.isNaN(n))) {
    return '1.0.1';
  }
  return `${parts[0]}.${parts[1]}.${parts[2] + 1}`;
}

export function toContextHistoryEntry(
  ctx: ContextSnapshot,
  note?: string,
): ContextHistoryEntry {
  return {
    context_version: ctx.context_version,
    updated_at: ctx.updated_at,
    note: note || ctx.updated_note || 'Context updated',
    network_zone: ctx.network_zone,
    asset_criticality: ctx.asset_criticality,
    current_alert_severity: ctx.current_alert_severity,
    host_cpu_utilization: ctx.host_cpu_utilization,
    high_interaction_approved: ctx.high_interaction_approved,
    missing_context: ctx.missing_context,
    containment_policy: ctx.containment_policy,
    time_window_label: ctx.time_window_label,
  };
}

export function getSafeFallbackContext(reason: string): ContextSnapshot {
  const now = new Date().toISOString();
  return {
    context_version: 'fallback-safe',
    updated_at: now,
    updated_note: reason,
    missing_context: true,
    missing_reason: reason,
    network_zone: 'dmz',
    exposed_services: ['port_sweep', 'http_api', 'ssh'],
    time_window_label: 'business_hours',
    containment_policy: 'strict_egress_deny',
    asset_criticality: 0.5,
    current_alert_severity: 0.5,
    host_cpu_utilization: 0.9,
    host_memory_utilization: 0.85,
    high_interaction_approved: false,
    min_confidence_threshold: 0.5,
    decoys: [
      {
        id: 'opencanary_low',
        name: 'OpenCanary Safe Fallback Decoy',
        tier: 'low',
        services: ['port_sweep', 'ssh', 'http_api', 'http', 'ftp'],
        zones: ['dmz'],
        allowlisted: true,
        healthy: true,
        telemetry_value: 0.45,
        cost_risk: 0.1,
        last_health_check: now,
        port_binding: '127.0.0.1:2121,8888',
        egress_isolated: true,
        rollback_snapshot_ready: true,
      },
    ],
  };
}

export function resolveEffectiveContext(configured: ContextSnapshot): ContextSnapshot {
  if (configured.missing_context) {
    return getSafeFallbackContext(
      configured.missing_reason ||
        'Simulated missing context fault — safe low-interaction fallback engaged',
    );
  }
  return configured;
}

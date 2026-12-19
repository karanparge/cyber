import crypto from 'node:crypto';
import type { NormalizedEvent } from '../types/deception.ts';
import { normalizeRawLogObject } from './eventCollector.ts';

export type SyntheticStagePreset =
  | 'reconnaissance'
  | 'credential_probing'
  | 'exploitation'
  | 'post_compromise'
  | 'multi_stage'
  | 'benign'
  | 'ambiguous'
  | 'nosql_injection'
  | 'ssrf'
  | 'xxe'
  | 'dos_flood'
  | 'idor';

export function generateSyntheticEvents(
  preset: SyntheticStagePreset,
  sourceIp = '127.0.0.10',
  baseTimeMs = Date.now(),
): NormalizedEvent[] {
  const rawRecords: Array<{
    format: 'vuln_api' | 'cowrie' | 'opencanary';
    payload: Record<string, unknown>;
  }> = [];

  const isoAt = (offsetSec: number) => new Date(baseTimeMs + offsetSec * 1000).toISOString();

  if (preset === 'reconnaissance') {
    const ports = [2121, 2222, 8080, 8888, 2121, 8080];
    ports.forEach((port, idx) => {
      rawRecords.push({
        format: 'opencanary',
        payload: {
          event_id: crypto.randomUUID(),
          timestamp: isoAt(idx * 2),
          src_host: sourceIp,
          dst_port: port,
          logtype: 2000,
          event_type: `port_probe_${port}`,
        },
      });
    });
    ['/robots.txt', '/sitemap.xml', '/api/v1', '/swagger.json'].forEach((path, idx) => {
      rawRecords.push({
        format: 'vuln_api',
        payload: {
          event_id: crypto.randomUUID(),
          timestamp: isoAt(14 + idx * 2),
          source_ip: sourceIp,
          target_service: 'http_api',
          event_type: 'http_request',
          decoy_id: 'vuln_web_api',
          path,
          auth_outcome: 'none',
        },
      });
    });
  } else if (preset === 'credential_probing') {
    for (let i = 0; i < 8; i += 1) {
      rawRecords.push({
        format: 'cowrie',
        payload: {
          event_id: crypto.randomUUID(),
          timestamp: isoAt(i * 3),
          src_ip: sourceIp,
          eventid: 'cowrie.login.failed',
          username: 'root',
        },
      });
    }
  } else if (preset === 'exploitation') {
    const probes = [
      { path: '/api/users', query: "id=1' OR '1'='1" },
      { path: '/api/files', query: 'path=../../etc/passwd' },
      { path: '/admin', query: 'q=<script>alert(1)</script>' },
      { path: '/api/users', query: 'filter=UNION SELECT username FROM users--' },
    ];
    probes.forEach((p, idx) => {
      rawRecords.push({
        format: 'vuln_api',
        payload: {
          event_id: crypto.randomUUID(),
          timestamp: isoAt(idx * 4),
          source_ip: sourceIp,
          target_service: 'http_api',
          event_type: 'http_request',
          decoy_id: 'vuln_web_api',
          path: p.path,
          query: p.query,
          auth_outcome: 'none',
        },
      });
    });
  } else if (preset === 'post_compromise') {
    rawRecords.push({
      format: 'cowrie',
      payload: {
        event_id: crypto.randomUUID(),
        timestamp: isoAt(0),
        src_ip: sourceIp,
        eventid: 'cowrie.login.success',
      },
    });
    const cmds = ['whoami', 'uname -a', 'cat /etc/passwd', 'netstat -tulnp', 'chmod +x /tmp/probe'];
    cmds.forEach((cmd, idx) => {
      rawRecords.push({
        format: 'cowrie',
        payload: {
          event_id: crypto.randomUUID(),
          timestamp: isoAt((idx + 1) * 5),
          src_ip: sourceIp,
          eventid: 'cowrie.command.input',
          input: cmd,
        },
      });
    });
  } else if (preset === 'multi_stage') {
    // Realistic multi-stage kill-chain exercising tactic transition tracking (§4.3 & §6.3)
    rawRecords.push(
      {
        format: 'opencanary',
        payload: {
          event_id: crypto.randomUUID(),
          timestamp: isoAt(0),
          src_host: sourceIp,
          dst_port: 2222,
          logtype: 2000,
        },
      },
      {
        format: 'opencanary',
        payload: {
          event_id: crypto.randomUUID(),
          timestamp: isoAt(4),
          src_host: sourceIp,
          dst_port: 8080,
          logtype: 2000,
        },
      },
      {
        format: 'cowrie',
        payload: {
          event_id: crypto.randomUUID(),
          timestamp: isoAt(12),
          src_ip: sourceIp,
          eventid: 'cowrie.login.failed',
        },
      },
      {
        format: 'cowrie',
        payload: {
          event_id: crypto.randomUUID(),
          timestamp: isoAt(18),
          src_ip: sourceIp,
          eventid: 'cowrie.login.failed',
        },
      },
      {
        format: 'vuln_api',
        payload: {
          event_id: crypto.randomUUID(),
          timestamp: isoAt(28),
          source_ip: sourceIp,
          target_service: 'http_api',
          path: '/api/users',
          query: "id=1' OR '1'='1",
        },
      },
      {
        format: 'cowrie',
        payload: {
          event_id: crypto.randomUUID(),
          timestamp: isoAt(40),
          src_ip: sourceIp,
          eventid: 'cowrie.command.input',
          input: 'whoami && uname -a',
        },
      },
      {
        format: 'cowrie',
        payload: {
          event_id: crypto.randomUUID(),
          timestamp: isoAt(48),
          src_ip: sourceIp,
          eventid: 'cowrie.command.input',
          input: 'cat /etc/passwd',
        },
      },
    );
  } else if (preset === 'nosql_injection') {
    const payloads = [
      { path: '/api/login', query: '{"username":{"$ne":""},"password":{"$ne":""}}' },
      { path: '/api/users', query: 'filter={"age":{"$gt":0}}' },
      { path: '/api/search', query: 'q=$where: this.role == "admin"' },
      { path: '/api/users', query: 'name[$regex]=^admin' },
    ];
    payloads.forEach((p, idx) => {
      rawRecords.push({
        format: 'vuln_api',
        payload: {
          event_id: crypto.randomUUID(),
          timestamp: isoAt(idx * 3),
          source_ip: sourceIp,
          target_service: 'http_api',
          event_type: 'http_request',
          decoy_id: 'vuln_web_api',
          path: p.path,
          query: p.query,
          auth_outcome: 'none',
        },
      });
    });
  } else if (preset === 'ssrf') {
    const probes = [
      { path: '/api/fetch', query: 'url=http://169.254.169.254/latest/meta-data/' },
      { path: '/api/proxy', query: 'target=http://localhost:8080/admin' },
      { path: '/api/webhook', query: 'callback=http://127.0.0.1:6379/' },
      { path: '/api/import', query: 'source=file:///etc/hosts' },
      { path: '/api/fetch', query: 'url=gopher://127.0.0.1:25/' },
    ];
    probes.forEach((p, idx) => {
      rawRecords.push({
        format: 'vuln_api',
        payload: {
          event_id: crypto.randomUUID(),
          timestamp: isoAt(idx * 3),
          source_ip: sourceIp,
          target_service: 'http_api',
          event_type: 'http_request',
          decoy_id: 'vuln_web_api',
          path: p.path,
          query: p.query,
          auth_outcome: 'none',
        },
      });
    });
  } else if (preset === 'xxe') {
    const probes = [
      { path: '/api/xml', query: '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>' },
      { path: '/api/upload', query: '<?xml version="1.0"?><!ENTITY secret SYSTEM "file:///etc/hosts">' },
      { path: '/api/soap', query: '<!DOCTYPE data SYSTEM "file:///app/config.xml">' },
    ];
    probes.forEach((p, idx) => {
      rawRecords.push({
        format: 'vuln_api',
        payload: {
          event_id: crypto.randomUUID(),
          timestamp: isoAt(idx * 4),
          source_ip: sourceIp,
          target_service: 'http_api',
          event_type: 'xml_upload',
          decoy_id: 'vuln_web_api',
          path: p.path,
          query: p.query,
          auth_outcome: 'none',
        },
      });
    });
  } else if (preset === 'dos_flood') {
    // 32 requests in ~12 seconds -> 128 req/min (>= 100 req/min DoS/flood threshold)
    for (let i = 0; i < 32; i += 1) {
      rawRecords.push({
        format: 'vuln_api',
        payload: {
          event_id: crypto.randomUUID(),
          timestamp: new Date(baseTimeMs + i * 350).toISOString(),
          source_ip: sourceIp,
          target_service: 'http_api',
          event_type: 'http_request',
          decoy_id: 'opencanary_low',
          path: '/api/items',
          auth_outcome: 'none',
        },
      });
    }
  } else if (preset === 'idor') {
    // Same path template with 5 incrementing numeric IDs in a single session
    [101, 102, 103, 104, 105].forEach((id, idx) => {
      rawRecords.push({
        format: 'vuln_api',
        payload: {
          event_id: crypto.randomUUID(),
          timestamp: isoAt(idx * 4),
          source_ip: sourceIp,
          target_service: 'http_api',
          event_type: 'http_request',
          decoy_id: 'vuln_web_api',
          path: `/api/users/${id}`,
          auth_outcome: 'none',
        },
      });
    });
  } else if (preset === 'benign') {
    for (let i = 0; i < 3; i += 1) {
      rawRecords.push({
        format: 'vuln_api',
        payload: {
          event_id: crypto.randomUUID(),
          timestamp: isoAt(i * 20),
          source_ip: sourceIp,
          target_service: 'http_api',
          event_type: 'health_check',
          decoy_id: 'vuln_web_api',
          path: '/health',
          auth_outcome: 'none',
        },
      });
    }
  } else {
    rawRecords.push(
      {
        format: 'vuln_api',
        payload: {
          event_id: crypto.randomUUID(),
          timestamp: isoAt(0),
          source_ip: sourceIp,
          target_service: 'http_api',
          event_type: 'auth_attempt',
          decoy_id: 'vuln_web_api',
          path: '/login',
          auth_outcome: 'failed',
        },
      },
      {
        format: 'vuln_api',
        payload: {
          event_id: crypto.randomUUID(),
          timestamp: isoAt(3),
          source_ip: sourceIp,
          target_service: 'http_api',
          event_type: 'http_request',
          decoy_id: 'vuln_web_api',
          path: '/api/items',
          auth_outcome: 'none',
        },
      },
      {
        format: 'vuln_api',
        payload: {
          event_id: crypto.randomUUID(),
          timestamp: isoAt(6),
          source_ip: sourceIp,
          target_service: 'http_api',
          event_type: 'http_request',
          decoy_id: 'vuln_web_api',
          path: '/docs',
          auth_outcome: 'none',
        },
      },
    );
  }

  const events: NormalizedEvent[] = [];
  for (const item of rawRecords) {
    const res = normalizeRawLogObject(item.payload, item.format);
    if (res.ok) events.push(res.event);
  }
  return events;
}

export const SAMPLE_RAW_JSONL_BATCH = [
  JSON.stringify({
    event_id: 'sample-api-001',
    timestamp: '2026-12-16T08:15:00Z',
    source_ip: '127.0.0.55',
    target_service: 'http_api',
    event_type: 'http_request',
    path: '/api/users',
    query: "id=1' OR '1'='1",
    auth_outcome: 'none',
  }),
  JSON.stringify({
    event_id: 'sample-api-002',
    timestamp: '2026-12-16T08:15:12Z',
    source_ip: '127.0.0.55',
    target_service: 'http_api',
    event_type: 'http_request',
    path: '/api/files',
    query: 'path=../../etc/passwd',
    auth_outcome: 'none',
  }),
  '{"timestamp": "not-a-valid-date", "source_ip": "127.0.0.55"}',
  'THIS_IS_CORRUPT_JSON_LINE',
].join('\n');

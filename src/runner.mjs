import path from 'node:path';
import {
  generateForensicMarkdownReport,
  sanitizeCapture,
} from './engine.mjs';

export const ENGINE_VERSION = '1.0.0';

export const PPE_EVENTS = {
  CAPTURE_SCRUBBED: 'capture-scrubbed',
  FORENSIC_REPORT_GENERATED: 'forensic-report-generated',
};

export function sanitizeKvKey(rawKey) {
  return String(rawKey || 'item')
    .replace(/[^A-Za-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 120) || 'item';
}

function buildSyntheticJwt(payloadObj) {
  const b64u = (obj) => Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
  return `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u(payloadObj)}.synthetic_demo_sig_001122334455`;
}

export function buildDemoHarCapture() {
  const nowSec = Math.floor(Date.now() / 1000);
  const expiredJwt = buildSyntheticJwt({ iss: 'https://auth.example.test', exp: nowSec - 600, iat: nowSec - 4200 });
  const freshJwt = buildSyntheticJwt({ iss: 'https://auth.example.test', exp: nowSec + 1800, iat: nowSec - 10 });
  return JSON.stringify({
    log: {
      version: '1.2',
      creator: { name: 'CleanHAR Demo', version: '1.0' },
      entries: [
        {
          startedDateTime: new Date(Date.now() - 2500).toISOString(),
          time: 1480,
          request: {
            method: 'GET',
            url: 'https://api.example.test/v1/orders?contact=ops.demo@example.test',
            headers: [
              { name: 'Authorization', value: `Bearer ${expiredJwt}` },
              { name: 'Cookie', value: 'session_id=demo_session_cookie_99887766; theme=dark' },
            ],
          },
          response: {
            status: 401,
            statusText: 'Unauthorized',
            headers: [{ name: 'content-type', value: 'application/json' }],
            content: {
              mimeType: 'application/json',
              text: JSON.stringify({ error: 'token_expired', traceIp: '198.51.100.42' }),
            },
          },
        },
        {
          startedDateTime: new Date(Date.now() - 800).toISOString(),
          time: 145,
          request: {
            method: 'GET',
            url: 'https://api.example.test/v1/orders?contact=ops.demo@example.test',
            headers: [
              { name: 'Authorization', value: `Bearer ${freshJwt}` },
              { name: 'Cookie', value: 'session_id=demo_session_cookie_99887766; theme=dark' },
            ],
          },
          response: {
            status: 200,
            statusText: 'OK',
            headers: [{ name: 'content-type', value: 'application/json' }],
            content: {
              mimeType: 'application/json',
              text: JSON.stringify({ ok: true, count: 12 }),
            },
          },
        },
      ],
    },
  });
}

export async function runCleanHarActor(input = {}, runtime = {}, options = {}) {
  const fetchFn = options.fetchFn || globalThis.fetch;
  const scrubPii = {
    email: input.scrubEmail !== false,
    phone: input.scrubPhone !== false,
    ipv4: input.scrubIpv4 !== false,
  };
  const slowThresholdMs = Math.max(50, Number(input.slowThresholdMs) || 1000);
  const generateMarkdownReport = input.generateMarkdownReport !== false;
  const reportLanguage = input.reportLanguage === 'zh' ? 'zh' : 'en';
  const sessionSalt = typeof input.sessionSalt === 'string' && input.sessionSalt.trim() ? input.sessionSalt.trim() : undefined;

  const log = runtime.log || { info: () => {}, warning: () => {}, error: () => {} };
  const blockedEvents = new Set();
  const canCharge = async (eventName) =>
    !blockedEvents.has(eventName) && (!runtime.canCharge || await runtime.canCharge(eventName));
  const charge = async (eventName) => {
    if (!await canCharge(eventName)) return false;
    if (!runtime.charge) return true;

    const result = await runtime.charge({ eventName, count: 1 });
    for (const [event, remaining] of Object.entries(result.chargeableWithinLimit ?? {})) {
      if (remaining < 1) blockedEvents.add(event);
    }
    if (result.eventChargeLimitReached) blockedEvents.add(eventName);
    return result.chargedCount === 1;
  };
  const pushData = async (item) => {
    if (typeof runtime.pushData === 'function') await runtime.pushData(item);
  };
  const setValue = async (key, value, opts) => {
    if (typeof runtime.setValue === 'function') await runtime.setValue(key, value, opts);
  };

  const targets = [];

  if (typeof input.rawCapture === 'string' && input.rawCapture.trim()) {
    targets.push({
      target: 'inline-capture',
      sourceUrl: null,
      content: input.rawCapture,
    });
  }

  const captureUrls = Array.isArray(input.captureUrls) ? input.captureUrls : [];
  for (const rawUrl of captureUrls) {
    const trimmed = String(rawUrl || '').trim();
    if (trimmed) targets.push({ sourceUrl: trimmed });
  }

  if (input.useDemoIfEmpty !== false) {
    targets.push({ target: 'demo-auth-race.har', sourceUrl: null, demo: true });
  }

  const results = [];
  let stopDueToBudget = false;

  for (const item of targets) {
    if (item.demo && results.length > 0) continue;
    if (!await canCharge(PPE_EVENTS.CAPTURE_SCRUBBED)) {
      stopDueToBudget = true;
      break;
    }

    if (item.sourceUrl) {
      try {
        const res = await fetchFn(item.sourceUrl, {
          headers: { 'User-Agent': `cleanhar-apify-actor/${ENGINE_VERSION}` },
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        item.target = path.basename(new URL(item.sourceUrl).pathname) || item.sourceUrl;
        item.content = await res.text();
      } catch (err) {
        log.warning(`Failed fetching capture URL ${item.sourceUrl}: ${err.message}`);
        await pushData({
          target: item.sourceUrl,
          sourceUrl: item.sourceUrl,
          detectedKind: 'fetch_error',
          error: err.message,
        });
        continue;
      }
    } else if (item.demo) {
      item.content = buildDemoHarCapture();
    }
    const scan = sanitizeCapture(item.content, {
      scrubPii,
      slowThresholdMs,
      salt: sessionSalt,
    });

    if (!await charge(PPE_EVENTS.CAPTURE_SCRUBBED)) {
      stopDueToBudget = true;
      break;
    }

    const baseKey = sanitizeKvKey(`cleanhar-${results.length + 1}-${item.target}`);
    const sanitizedKey = `${baseKey}-sanitized.${scan.kind === 'har' || scan.kind === 'har_entry' ? 'json' : 'txt'}`;
    await setValue(sanitizedKey, scan.sanitizedText, {
      contentType: scan.kind === 'har' || scan.kind === 'har_entry' ? 'application/json; charset=utf-8' : 'text/plain; charset=utf-8',
    });

    let reportKey = null;
    if (generateMarkdownReport && scan.status === 'complete') {
      const md = generateForensicMarkdownReport(scan, {
        lang: reportLanguage,
        title: `## CleanHAR Forensics — ${item.target}`,
      });
      if (md && await charge(PPE_EVENTS.FORENSIC_REPORT_GENERATED)) {
        reportKey = `${baseKey}-report.md`;
        await setValue(reportKey, md, { contentType: 'text/markdown; charset=utf-8' });
      } else if (md) {
        stopDueToBudget = true;
      }
    }

    const row = {
      target: item.target,
      sourceUrl: item.sourceUrl,
      detectedKind: scan.kind,
      status: scan.status,
      totalEntries: scan.forensics?.totalEntries ?? 0,
      failingCount: scan.forensics?.failingCount ?? 0,
      p50LatencyMs: scan.forensics?.p50LatencyMs ?? 0,
      p95LatencyMs: scan.forensics?.p95LatencyMs ?? 0,
      maxLatencyMs: scan.forensics?.maxLatencyMs ?? 0,
      secretsScrubbed: scan.vault?.totalRedactions ?? scan.vault?.uniqueSecrets ?? 0,
      uniqueSecrets: scan.vault?.uniqueSecrets ?? 0,
      expiredJwtUses: scan.vault?.expiredJwtUses ?? 0,
      sanitizedKey,
      reportKey,
      entriesSummary: (scan.entriesSummary || []).slice(0, 50),
    };

    await pushData(row);
    results.push(row);
  }

  const summary = {
    actor: 'cleanhar-apify-actor',
    version: ENGINE_VERSION,
    scrubbedCaptures: results.length,
    totalSecretsScrubbed: results.reduce((acc, r) => acc + (r.secretsScrubbed || 0), 0),
    totalFailingEntries: results.reduce((acc, r) => acc + (r.failingCount || 0), 0),
    stoppedDueToChargeLimit: stopDueToBudget,
  };
  await setValue('AUDIT_SUMMARY', summary);
  return { summary, results };
}

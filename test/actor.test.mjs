import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { PPE_EVENTS, buildDemoHarCapture, runCleanHarActor } from '../src/runner.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

function createMockRuntime(budget = Infinity, prices = {}) {
  const charges = [];
  const dataset = [];
  const kvStore = new Map();
  const operations = [];
  const price = (event) => prices[event] ?? 1;
  const available = (event) => Math.floor(budget / price(event));
  return {
    charges,
    dataset,
    kvStore,
    operations,
    runtime: {
      log: { info: () => {}, warning: () => {}, error: () => {} },
      canCharge: (event) => available(event) >= 1,
      async charge({ eventName, count }) {
        charges.push({ eventName, count });
        operations.push(['charge', eventName]);
        const chargedCount = Math.min(count, available(eventName));
        budget -= chargedCount * price(eventName);
        return {
          chargedCount,
          eventChargeLimitReached: available(eventName) === 0,
          chargeableWithinLimit: Object.fromEntries(Object.values(PPE_EVENTS).map((event) => [event, available(event)])),
        };
      },
      async pushData(item) {
        dataset.push(item);
        operations.push(['dataset', item.target]);
      },
      async setValue(key, val) {
        kvStore.set(key, val);
        operations.push(['kv', key]);
      },
    },
  };
}

test('Apify metadata, input schema, and output schema are valid and <=63 char title', () => {
  const actorJson = JSON.parse(fs.readFileSync(path.join(ROOT, '.actor/actor.json'), 'utf8'));
  const schema = JSON.parse(fs.readFileSync(path.join(ROOT, '.actor/input_schema.json'), 'utf8'));
  const outputSchema = JSON.parse(fs.readFileSync(path.join(ROOT, '.actor/output_schema.json'), 'utf8'));
  assert.equal(actorJson.actorSpecification, 1);
  assert.ok(actorJson.title.length <= 63);
  assert.equal(actorJson.output, './output_schema.json');
  assert.equal(schema.schemaVersion, 1);
  assert.equal(outputSchema.actorOutputSchemaVersion, 1);
  assert.ok(outputSchema.properties.fullDataset?.template);
});

test('Default demo HAR scrubs expired JWT & cookies, preserves correlation, charges PPE, and writes Markdown report', async () => {
  const mock = createMockRuntime();
  const { summary, results } = await runCleanHarActor({}, mock.runtime);
  assert.equal(summary.scrubbedCaptures, 1);
  assert.equal(results[0].detectedKind, 'har');
  assert.equal(results[0].totalEntries, 2);
  assert.ok(results[0].failingCount >= 1);
  assert.ok(results[0].secretsScrubbed >= 2);
  assert.ok(results[0].expiredJwtUses >= 1);
  assert.ok(results[0].sanitizedKey && mock.kvStore.has(results[0].sanitizedKey));
  assert.ok(results[0].reportKey && mock.kvStore.has(results[0].reportKey));
  assert.ok(!String(mock.kvStore.get(results[0].sanitizedKey)).includes('demo_session_cookie_99887766'));
  assert.deepEqual(
    mock.charges.map((c) => c.eventName),
    [PPE_EVENTS.CAPTURE_SCRUBBED, PPE_EVENTS.FORENSIC_REPORT_GENERATED]
  );
  assert.ok(mock.kvStore.has('AUDIT_SUMMARY'));
});

test('Remote HAR URL fetch works against local mock HTTP server and respects PPE budget cap', async () => {
  const sampleHar = buildDemoHarCapture();
  const paths = [];
  const server = http.createServer((req, res) => {
    paths.push(req.url);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(sampleHar);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;

  try {
    for (const [budget, bundlePrice, targetCount, hasReport] of [
      [0, 1, 0, false],
      [1, 1, 1, false],
      [2, 1, 1, true],
      [2, 3, 2, false],
    ]) {
      paths.length = 0;
      const primary = PPE_EVENTS.CAPTURE_SCRUBBED;
      const bundle = PPE_EVENTS.FORENSIC_REPORT_GENERATED;
      const mock = createMockRuntime(budget, { [bundle]: bundlePrice });
      const urls = [1, 2].map((number) => `http://127.0.0.1:${port}/trace${number}.har`);
      const { summary, results } = await runCleanHarActor(
        { captureUrls: urls, generateMarkdownReport: true },
        mock.runtime,
      );
      assert.equal(summary.scrubbedCaptures, targetCount);
      assert.equal(summary.stoppedDueToChargeLimit, true);
      assert.deepEqual(paths, ['/trace1.har', '/trace2.har'].slice(0, targetCount));
      const expected = [];
      for (const row of results) {
        assert.equal(Boolean(row.reportKey), hasReport);
        expected.push(['charge', primary], ['kv', row.sanitizedKey]);
        if (hasReport) expected.push(['charge', bundle], ['kv', row.reportKey]);
        expected.push(['dataset', row.target]);
      }
      assert.deepEqual(mock.operations, [...expected, ['kv', 'AUDIT_SUMMARY']]);
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('A denied charge after preflight leaves the corresponding artifacts unwritten', async () => {
  const deniedAudit = createMockRuntime();
  deniedAudit.runtime.charge = async () => ({ chargedCount: 0, eventChargeLimitReached: true });
  const auditResult = await runCleanHarActor({}, deniedAudit.runtime);
  assert.equal(auditResult.results.length, 0);
  assert.equal(auditResult.summary.stoppedDueToChargeLimit, true);
  assert.deepEqual(deniedAudit.operations, [['kv', 'AUDIT_SUMMARY']]);

  const deniedReport = createMockRuntime();
  const charge = deniedReport.runtime.charge;
  deniedReport.runtime.charge = async (event) => event.eventName === PPE_EVENTS.FORENSIC_REPORT_GENERATED
    ? { chargedCount: 0, eventChargeLimitReached: true }
    : charge(event);
  const reportResult = await runCleanHarActor({}, deniedReport.runtime);
  assert.equal(reportResult.results[0].reportKey, null);
  assert.deepEqual([...deniedReport.kvStore.keys()], [reportResult.results[0].sanitizedKey, 'AUDIT_SUMMARY']);
});

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { PPE_EVENTS, buildDemoHarCapture, runCleanHarActor } from '../src/runner.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

function createMockRuntime(chargeLimit = Infinity) {
  const charges = [];
  const dataset = [];
  const kvStore = new Map();
  let total = 0;
  return {
    charges,
    dataset,
    kvStore,
    runtime: {
      log: { info: () => {}, warning: () => {}, error: () => {} },
      async charge({ eventName, count = 1 }) {
        charges.push({ eventName, count });
        total += count;
        return { chargedCount: count, chargeLimitReached: total >= chargeLimit };
      },
      async pushData(item) {
        dataset.push(item);
      },
      async setValue(key, val) {
        kvStore.set(key, val);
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
  const server = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(sampleHar);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;

  try {
    const mock = createMockRuntime(1);
    const { summary, results } = await runCleanHarActor(
      {
        captureUrls: [`http://127.0.0.1:${port}/trace1.har`, `http://127.0.0.1:${port}/trace2.har`],
        generateMarkdownReport: true,
      },
      mock.runtime
    );
    assert.equal(summary.scrubbedCaptures, 1);
    assert.equal(summary.stoppedDueToChargeLimit, true);
    assert.equal(results[0].target, 'trace1.har');
    assert.equal(mock.charges.length, 1);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

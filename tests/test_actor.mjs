import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { runCraActor } from '../src/main.mjs';
import { handleMcpJsonRpc } from '../src/mcpServer.mjs';
import { createPpeBilling } from '../src/ppeBilling.mjs';

test('audits CycloneDX SBOM vs raw package.json & calculates ENISA 24h/72h/14d deadlines', async () => {
  const tmpStorage = fs.mkdtempSync(path.resolve('.tmp-test-cra-'));
  try {
    const goodSbom = JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      metadata: { timestamp: '2026-12-17T00:00:00Z', supplier: { name: 'Hippo Dev' } },
      components: [{ name: 'express', version: '4.21.0', purl: 'pkg:npm/express@4.21.0', hashes: [{ alg: 'SHA-256', content: 'abc' }] }],
    });
    const outPass = await runCraActor({
      storageDir: tmpStorage,
      input: {
        mode: 'batch_all',
        sbomJson: goodSbom,
        incidentPayload: { productClass: 'important_class_ii', discoveredAtIso: '2026-12-17T09:00:00Z', activelyExploited: true },
      },
    });
    assert.equal(outPass.results[0].verdict, 'PASS');
    assert.equal(outPass.results[0].craReadinessScore, 100);
    assert.equal(outPass.results[0].enisaDeadlines.stage1EarlyWarning24h, '2026-12-18T09:00:00.000Z');
    assert.equal(outPass.results[0].enisaDeadlines.stage2Notification72h, '2026-12-20T09:00:00.000Z');
    assert.equal(outPass.results[0].enisaDeadlines.stage3FinalReport, '2026-12-31T09:00:00.000Z');
    assert.ok(outPass.results[0].conformityAssessment.annex.includes('Class II'));

    const rawPkg = JSON.stringify({ dependencies: { lodash: '^4.17.21' } });
    const outFail = await runCraActor({
      storageDir: tmpStorage,
      input: { mode: 'sbom-cra-audit', sbomJson: rawPkg },
    });
    assert.equal(outFail.results[0].verdict, 'BLOCK');
    const codes = outFail.results[0].findings.map((f) => f.code);
    assert.ok(codes.includes('CRA_NOT_MACHINE_READABLE_SBOM'));
    assert.ok(codes.includes('CRA_MISSING_PURL'));
  } finally {
    fs.rmSync(tmpStorage, { recursive: true, force: true });
  }
});

test('PPE Actor.charge() & eventChargeLimitReached halts run cleanly', async () => {
  const events = [];
  const mockSdk = {
    async init() {},
    async pushData() {},
    async setValue() {},
    async exit() {},
    async charge({ eventName, count }) {
      events.push(eventName);
      if (eventName === 'enisa-24h-dossier') return { eventChargeLimitReached: true, chargedCount: 1 };
      return { eventChargeLimitReached: false, chargedCount: count };
    },
  };
  const tmpStorage = fs.mkdtempSync(path.resolve('.tmp-test-cra-ppe-'));
  try {
    const out = await runCraActor({
      storageDir: tmpStorage,
      actorSdk: mockSdk,
      input: { mode: 'batch_all', sbomJson: JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.5', metadata: { timestamp: '2026-12-17T00:00:00Z', supplier: { name: 'A' } }, components: [] }) },
    });
    assert.deepEqual(events, ['actor-start', 'sbom-cra-audit', 'enisa-24h-dossier']);
    assert.equal(out.ppeSummary.haltedByChargeLimit, true);
    assert.equal(out.ppeSummary.totalEstimatedUsd, 0.0115);
  } finally {
    fs.rmSync(tmpStorage, { recursive: true, force: true });
  }
});

test('MCP JSON-RPC exposes & bills Actor #8 CRA tools cleanly', async () => {
  const billed = [];
  const billing = createPpeBilling({
    actorSdk: {
      async charge({ eventName, count }) {
        billed.push(eventName);
        return { eventChargeLimitReached: false, chargedCount: count };
      },
    },
  });
  const listRes = await handleMcpJsonRpc({ jsonrpc: '2.0', id: 1, method: 'tools/list' }, { ppeBilling: billing });
  assert.deepEqual(listRes.result.tools.map((t) => t.name), ['sbom-cra-audit', 'enisa-24h-dossier']);
  const callRes = await handleMcpJsonRpc({
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/call',
    params: { name: 'enisa-24h-dossier', arguments: { incidentPayload: { discoveredAtIso: '2026-12-17T00:00:00Z', activelyExploited: false } } },
  }, { ppeBilling: billing });
  const parsed = JSON.parse(callRes.result.content[0].text);
  assert.equal(parsed.enisaDeadlines.stage3FinalReport, '2027-01-16T00:00:00.000Z');
  assert.deepEqual(billed, ['enisa-24h-dossier']);
});

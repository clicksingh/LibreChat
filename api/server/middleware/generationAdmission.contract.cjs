'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { acquireGenerationAdmission, withGenerationAdmission } = require('./generationAdmission');
test('close fence rejects fresh admissions and preserves existing lease until settlement', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cbhr-admission-'));
  const leases = path.join(dir, 'leases');
  fs.mkdirSync(leases);
  const previous = process.env.CBHR_GENERATION_ADMISSION_DIR;
  process.env.CBHR_GENERATION_ADMISSION_DIR = dir;
  try {
    let finish;
    const gate = new Promise(resolve => { finish = resolve; });
    const wrapped = withGenerationAdmission(async () => { await gate; return 'settled'; });
    const running = wrapped({}, {}, () => {});
    assert.equal(fs.readdirSync(leases).length, 1);
    fs.mkdirSync(path.join(dir, 'closed'));
    assert.equal(acquireGenerationAdmission(dir), null);
    assert.equal(fs.readdirSync(leases).length, 1);
    let status;
    let body;
    const res = {set() {}, status(s) { status=s; return this; }, json(v) { body=v; }};
    await wrapped({}, res, () => {});
    assert.equal(status, 503);
    assert.equal(body.code, 'GENERATION_MAINTENANCE');
    assert.equal(fs.readdirSync(leases).length, 1);
    finish();
    assert.equal(await running, 'settled');
    assert.equal(fs.readdirSync(leases).length, 0);
    fs.rmdirSync(path.join(dir, 'closed'));
    await assert.rejects(withGenerationAdmission(async () => {throw Error('handler failure')})({}, {}, () => {}), /handler failure/);
    assert.equal(fs.readdirSync(leases).length, 0);
    fs.rmdirSync(leases);
    await wrapped({}, res, () => {});
    assert.equal(status, 503);
  } finally {
    if (previous === undefined) delete process.env.CBHR_GENERATION_ADMISSION_DIR;
    else process.env.CBHR_GENERATION_ADMISSION_DIR = previous;
    fs.rmSync(dir, {recursive: true, force: true});
  }
});
test('unconfigured development environment stays compatible', () => {
  assert.equal(typeof acquireGenerationAdmission(undefined), 'function');
});

'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { randomUUID } = require('node:crypto');

/**
 * Single-host admission fence. The operator atomically creates "closed" in
 * the shared directory BEFORE inspecting leases and the durable job index.
 * Each new generation registers its lease BEFORE testing "closed".
 * A pre-existing admission is therefore visible to the operator until its
 * handler settles, including after an early response or client disconnect.
 * A new admission after closure cannot start a provider or job.
 * Missing/unreadable storage fails closed when configured.
 */
function acquireGenerationAdmission(directory) {
  if (!directory) return () => {};
  const leases = path.join(directory, 'leases');
  const token = path.join(leases, randomUUID());
  fs.writeFileSync(token, '', { flag: 'wx', mode: 0o600 });
  let released = false;
  const release = () => {
    if (!released) {
      fs.unlinkSync(token);
      released = true;
    }
  };
  try {
    try {
      fs.statSync(path.join(directory, 'closed'));
    } catch (error) {
      if (error.code === 'ENOENT') return release;
      throw error;
    }
    release();
    return null;
  } catch (error) {
    release();
    throw error;
  }
}

function withGenerationAdmission(handler) {
  return async function generationAdmission(req, res, next) {
    let release;
    try {
      release = acquireGenerationAdmission(process.env.CBHR_GENERATION_ADMISSION_DIR);
    } catch {
      release = null;
    }
    if (release == null) {
      res.set('Retry-After', '30');
      return res.status(503).json({
        code: 'GENERATION_MAINTENANCE',
        error: 'New generations are temporarily unavailable during maintenance. Please retry shortly.',
      });
    }
    try {
      return await handler(req, res, next);
    } finally {
      release();
    }
  };
}

module.exports = { acquireGenerationAdmission, withGenerationAdmission };

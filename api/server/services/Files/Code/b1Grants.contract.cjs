'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { authorizedFileGrants, resolveAuthorizedFileGrants } = require('./b1Grants');

const owner = 'user-123',
  tenant = 'tenant-one';
const req = () => ({ user: { id: owner, tenantId: tenant } });
const file = (name, id, kind = 'user', rid = owner) => ({
  user: owner,
  tenantId: tenant,
  filename: name,
  bytes: 64,
  metadata: {
    workspaceFileAttachment: kind === 'project',
    codeEnvRef: { kind, id: rid, storage_session_id: 'ul-file-bucket', file_id: id },
  },
});
const ref = (record) => ({
  kind: record.metadata.codeEnvRef.kind,
  resource_id: record.metadata.codeEnvRef.id,
  storage_session_id: record.metadata.codeEnvRef.storage_session_id,
  id: record.metadata.codeEnvRef.file_id,
  name: record.filename,
});
const a = file('proposal.docx', 'f-docx'),
  b = file('agreement.pdf', 'f-pdf'),
  c = file('budget.xlsx', 'f-xlsx');
function grants(files = [a, b, c], request = req()) {
  return authorizedFileGrants({ req: request, sessionFiles: files.map(ref), dbFiles: files });
}
test('Personal DOCX PDF XLSX grants are exact DB provenance matches', () => {
  const got = grants();
  assert.equal(got.length, 3);
  assert.deepEqual(
    got.map((g) => g.name),
    ['proposal.docx', 'agreement.pdf', 'budget.xlsx'],
  );
  assert.equal(Object.isFrozen(got), true);
  assert.deepEqual(Object.keys(got[0]).sort(), [
    'bytes',
    'file_id',
    'kind',
    'name',
    'owner',
    'session_id',
  ]);
});
test('generated CSV register remains available with XLSX across conversation turns', () => {
  const csv1 = file('mapping.csv', 'f-csv-1');
  const csv2 = file('reverse-index.csv', 'f-csv-2');
  const got = grants([csv1, csv2, c]);
  assert.deepEqual(
    got.map((g) => g.name),
    ['mapping.csv', 'reverse-index.csv', 'budget.xlsx'],
  );
  assert.equal(
    got.every((g) => g.kind === 'user' && g.owner === owner),
    true,
  );
  const otherTenant = { ...csv1, tenantId: 'foreign-tenant' };
  assert.throws(
    () =>
      authorizedFileGrants({
        req: req(),
        sessionFiles: [ref(csv1)],
        dbFiles: [otherTenant],
      }),
    /UNVERIFIED/,
  );
});

test('authorized Project attached PDF requires bound project context and attachment marker', () => {
  const reqProject = req();
  reqProject.workspaceContext = { kind: 'project', workspaceId: 'project-ok' };
  const record = file('report.pdf', 'f-project', 'project', 'project-ok');
  assert.equal(grants([record], reqProject)[0].owner, 'project-ok');
  assert.throws(() => grants([record], req()), /UNVERIFIED/);
  assert.throws(
    () =>
      grants(
        [{ ...record, metadata: { ...record.metadata, workspaceFileAttachment: false } }],
        reqProject,
      ),
    /UNVERIFIED/,
  );
});
test('Personal source allowed in authenticated Project conversation when user-owned', () => {
  const pr = req();
  pr.workspaceContext = { kind: 'project', workspaceId: 'project-ok' };
  assert.equal(grants([a], pr)[0].kind, 'user');
});
test('mismatched user/tenant/resource/session and filename all fail closed', () => {
  for (const changed of [
    { ...a, user: 'foreign' },
    { ...a, tenantId: 'other' },
    {
      ...a,
      metadata: {
        codeEnvRef: { ...a.metadata.codeEnvRef, id: 'other' },
        workspaceFileAttachment: false,
      },
    },
    {
      ...a,
      metadata: {
        codeEnvRef: { ...a.metadata.codeEnvRef, storage_session_id: 'ul-other' },
        workspaceFileAttachment: false,
      },
    },
    { ...a, filename: 'other.docx' },
  ])
    assert.throws(
      () => authorizedFileGrants({ req: req(), sessionFiles: [ref(a)], dbFiles: [changed] }),
      /UNVERIFIED/,
    );
});
test('reject model forged ref, missing DB, conflicting records and bad extension', () => {
  assert.throws(
    () =>
      authorizedFileGrants({
        req: req(),
        sessionFiles: [{ ...ref(a), id: 'f-forged' }],
        dbFiles: [a],
      }),
    /UNVERIFIED/,
  );
  assert.throws(
    () => authorizedFileGrants({ req: req(), sessionFiles: [ref(a)], dbFiles: [] }),
    /UNVERIFIED/,
  );
  assert.equal(
    authorizedFileGrants({ req: req(), sessionFiles: [ref(a)], dbFiles: [a, a] }).length,
    1,
  );
  assert.throws(
    () =>
      authorizedFileGrants({
        req: req(),
        sessionFiles: [ref(a)],
        dbFiles: [a, { ...a, bytes: 65 }],
      }),
    /UNVERIFIED/,
  );
  for (const ext of ['js', 'sh', 'exe', 'py', 'xlsm']) {
    const executable = file(`unsafe.${ext}`, `f-${ext}`);
    assert.throws(
      () => grants([executable]),
      (error) => error?.message.includes('UNVERIFIED') && error?.code === 'CODEAPI_FILE_TYPE_UNSUPPORTED',
    );
  }
});
test('office, web and image inputs used by CodeAPI remain grantable', () => {
  const inputs = [
    file('page.html', 'f-html'),
    file('photo.png', 'f-png'),
    file('photo.jpg', 'f-jpg'),
    file('notes.md', 'f-md'),
    file('slides.pptx', 'f-pptx'),
  ];
  assert.deepEqual(grants(inputs).map((g) => g.name), inputs.map((f) => f.filename));
});

test('generated PDFs up to CodeAPI 50 MiB boundary remain grantable', () => {
  const roma = { ...a, filename: 'Combined_Parts_1-4.pdf', bytes: 42925916 };
  roma.metadata = {
    ...a.metadata,
    codeEnvRef: { ...a.metadata.codeEnvRef, file_id: 'f-roma-book' },
  };
  const got = authorizedFileGrants({ req: req(), sessionFiles: [ref(roma)], dbFiles: [roma] });
  assert.equal(got[0].bytes, 42925916);
});

test('oversized, zero-byte and too-many inputs cannot be signed with specific diagnostics', () => {
  assert.throws(
    () => grants([{ ...a, bytes: 0 }]),
    (error) => error?.message.includes('UNVERIFIED') && error?.code === 'CODEAPI_FILE_SIZE_INVALID',
  );
  assert.throws(
    () => grants([{ ...a, bytes: 50 * 1024 * 1024 + 1 }]),
    (error) => error?.message.includes('UNVERIFIED') && error?.code === 'CODEAPI_FILE_INPUT_TOO_LARGE',
  );
  assert.throws(
    () =>
      authorizedFileGrants({
        req: req(),
        sessionFiles: Array.from({ length: 21 }, () => ref(a)),
        dbFiles: [a],
      }),
    /UNVERIFIED/,
  );
});
test('backend helper performs read-only bounded per-ref query and verifies results', async () => {
  const session = { get: () => ({ files: [ref(a)] }) };
  let seen;
  const out = await resolveAuthorizedFileGrants({
    req: req(),
    initialSessions: session,
    getFiles: async (query) => {
      seen = query;
      return [a];
    },
    hashFile: async () => 'a'.repeat(64),
  });
  assert.deepEqual(seen, { user: owner, 'metadata.codeEnvRef.file_id': { $in: ['f-docx'] } });
  assert.equal(out.length, 1);
  assert.equal(out[0].sha256, 'a'.repeat(64));
});
test('CSV output grants verify source bytes and exact DB identity', async () => {
  const csv = file('generated-register.csv', 'f-generated-csv');
  const session = { get: () => ({ files: [ref(csv), ref(c)] }) };
  const queried = [];
  const hashed = [];
  const out = await resolveAuthorizedFileGrants({
    req: req(),
    initialSessions: session,
    getFiles: async (query) => {
      queried.push(query);
      return [csv, c];
    },
    hashFile: async (_request, record) => {
      hashed.push(record.filename);
      return 'c'.repeat(64);
    },
  });
  assert.deepEqual(queried[0], {
    user: owner,
    'metadata.codeEnvRef.file_id': { $in: ['f-generated-csv', 'f-xlsx'] },
  });
  assert.deepEqual(hashed, ['generated-register.csv', 'budget.xlsx']);
  assert.equal(out.length, 2);
  assert.equal(
    out.every((grant) => grant.sha256 === 'c'.repeat(64)),
    true,
  );
});

test('hash source cannot select colliding records from another owner or tenant', async () => {
  const session = { get: () => ({ files: [ref(a)] }) };
  // Deliberately put the colliding but unauthorized storage identities first.
  // Query-level owner filtering is defense in depth, not the only proof.
  const crossTenant = { ...a, tenantId: 'tenant-two', filepath: '/foreign-tenant.docx' };
  const crossOwner = { ...a, user: 'foreign-user', filepath: '/foreign-owner.docx' };
  const authorized = { ...a, filepath: '/owned-file.docx' };
  const hashed = [];
  const out = await resolveAuthorizedFileGrants({
    req: req(),
    initialSessions: session,
    getFiles: async () => [crossTenant, crossOwner, authorized],
    hashFile: async (_request, selected) => {
      hashed.push(selected);
      return 'b'.repeat(64);
    },
  });
  assert.deepEqual(hashed, [authorized]);
  assert.equal(out.length, 1);
  assert.equal(out[0].sha256, 'b'.repeat(64));
});

test('no imported refs does not query DB or manufacture file grants', async () => {
  const out = await resolveAuthorizedFileGrants({
    req: req(),
    initialSessions: new Map(),
    getFiles: async () => {
      throw Error('UNSAFE');
    },
  });
  assert.deepEqual(out, []);
});
test('DB unavailable for actual refs fails closed', async () => {
  await assert.rejects(
    resolveAuthorizedFileGrants({
      req: req(),
      initialSessions: { get: () => ({ files: [ref(a)] }) },
    }),
    /DB_UNAVAILABLE/,
  );
});
test('unhashable, altered, or invalid-digest file source never becomes a signed grant', async () => {
  const session = { get: () => ({ files: [ref(a)] }) };
  for (const badHash of [undefined, 'short', 'G'.repeat(64)]) {
    await assert.rejects(
      resolveAuthorizedFileGrants({
        req: req(),
        initialSessions: session,
        getFiles: async () => [a],
        hashFile: async () => {
          if (badHash === undefined) throw Error('source unavailable');
          return badHash;
        },
      }),
    );
  }
});

test('B1 attests actual streamed CSV bytes and detects source-size changes', async () => {
  const Module = require('node:module');
  const { Readable } = require('node:stream');
  const { createHash } = require('node:crypto');
  const { hashFileWithStorage } = require('./b1Grants');
  const chunks = [Buffer.from('account,code\n'), Buffer.from('Cash,1001\n')];
  const full = Buffer.concat(chunks);
  const file = {
    filename: 'account-index.csv',
    source: 'synthetic',
    filepath: '/isolated/csv',
    bytes: full.length,
  };
  const originalLoad = Module._load;
  Module._load = function (...args) {
    if (args[0] === '~/server/services/Files/strategies') {
      return {
        getStrategyFunctions: () => ({
          getDownloadStream: async () => Readable.from(chunks),
        }),
      };
    }
    return Reflect.apply(originalLoad, this, args);
  };
  try {
    const digest = await hashFileWithStorage(req(), file);
    assert.equal(digest, createHash('sha256').update(full).digest('hex'));
    await assert.rejects(
      hashFileWithStorage(req(), { ...file, bytes: full.length - 1 }),
      /CODEAPI_EXECUTION_INPUT_CHANGED_DURING_GRANT/,
    );
    await assert.rejects(
      hashFileWithStorage(req(), { ...file, bytes: full.length + 1 }),
      /CODEAPI_EXECUTION_INPUT_CHANGED_DURING_GRANT/,
    );
  } finally {
    Module._load = originalLoad;
  }
});

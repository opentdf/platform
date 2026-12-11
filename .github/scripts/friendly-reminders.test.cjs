'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');

const {
  MARKERS,
  evaluateDocsReminder,
  formatDocsReminderBody,
  formatGoModTidyBody,
  upsertStickyComment,
  runDocsReminder,
  runGoModTidyReminder,
} = require('./friendly-reminders.cjs');

test('evaluateDocsReminder triggers for Platform config/auth, SDK, and CLI Go source changes', () => {
  const { missing } = evaluateDocsReminder([
    'service/internal/auth/authz/subject_extractor.go',
    'sdk/options.go',
    'otdfctl/cmd/auth.go',
  ]);

  assert.deepEqual(
    missing.map((m) => m.id),
    ['platform-config-auth', 'sdk', 'cli']
  );
});

test('evaluateDocsReminder ignores test files and internal-only SDK/CLI files', () => {
  const { missing } = evaluateDocsReminder([
    'service/internal/auth/authz/subject_extractor_test.go',
    'service/pkg/config/config_test.go',
    'sdk/sdk_test.go',
    'sdk/internal/zipstream/zip.go',
    'sdk/codegen/gen.go',
    'otdfctl/e2e/auth_test.go',
    'otdfctl/internal/profilestore/store.go',
    'otdfctl/cmd/auth_test.go',
  ]);

  assert.deepEqual(missing, []);
});

test('evaluateDocsReminder clears each rule when its matching doc is updated', () => {
  const { missing: authCleared } = evaluateDocsReminder([
    'service/internal/auth/authz/subject_extractor.go',
    'docs/OIDC.md',
  ]);
  assert.deepEqual(authCleared, []);

  const { missing: configCleared } = evaluateDocsReminder([
    'service/pkg/config/config.go',
    'docs/Configuring.md',
  ]);
  assert.deepEqual(configCleared, []);

  const { missing: sdkCleared } = evaluateDocsReminder([
    'sdk/auth/oauth/oauth.go',
    'sdk/README.md',
  ]);
  assert.deepEqual(sdkCleared, []);

  const { missing: cliCleared } = evaluateDocsReminder([
    'otdfctl/pkg/auth/auth.go',
    'otdfctl/docs/man/auth/login.md',
  ]);
  assert.deepEqual(cliCleared, []);
});

test('evaluateDocsReminder keeps missing rules when only another area doc is updated', () => {
  const { missing } = evaluateDocsReminder([
    'service/pkg/config/config.go',
    'sdk/options.go',
    'docs/Configuring.md',
  ]);

  assert.deepEqual(
    missing.map((m) => m.id),
    ['sdk']
  );
});

test('formatDocsReminderBody includes marker, truncated file list, and AGENTS.md pointer', () => {
  assert.equal(formatDocsReminderBody([]), '');

  const body = formatDocsReminderBody([
    {
      id: 'sdk',
      label: 'Go SDK options, auth flows, or helpers',
      matchedFiles: [
        'sdk/a.go',
        'sdk/b.go',
        'sdk/c.go',
        'sdk/d.go',
        'sdk/e.go',
        'sdk/f.go',
      ],
      suggestion: 'Update `sdk/README.md`.',
    },
  ]);

  assert.ok(body.startsWith(MARKERS.docs));
  assert.match(body, /`sdk\/a\.go`/);
  assert.match(body, /\+1 more/);
  assert.match(body, /AGENTS\.md/);
});

test('formatGoModTidyBody includes marker and returns empty string when clean', () => {
  assert.equal(formatGoModTidyBody(''), '');
  assert.equal(formatGoModTidyBody('   \n'), '');

  const body = formatGoModTidyBody(' M sdk/go.mod\n M sdk/go.sum\n');
  assert.ok(body.startsWith(MARKERS.goModTidy));
  assert.match(body, /M sdk\/go\.mod/);
});

function createFakeGitHub(initialComments = [], prFiles = []) {
  const comments = initialComments.map((c) => ({ ...c }));
  const calls = { created: [], updated: [], deleted: [] };
  let nextId = 100;

  const github = {
    paginate: async (fn) => {
      if (fn === github.rest.issues.listComments) {
        return comments.map((c) => ({ ...c }));
      }
      if (fn === github.rest.pulls.listFiles) {
        return prFiles.map((filename) => ({ filename }));
      }
      throw new Error('unexpected paginate fn');
    },
    rest: {
      issues: {
        listComments: Symbol('listComments'),
        createComment: async ({ body }) => {
          const id = nextId++;
          comments.push({ id, user: { login: 'github-actions[bot]' }, body });
          calls.created.push({ id, body });
          return { data: { id } };
        },
        updateComment: async ({ comment_id, body }) => {
          const idx = comments.findIndex((c) => c.id === comment_id);
          comments[idx].body = body;
          calls.updated.push({ id: comment_id, body });
        },
        deleteComment: async ({ comment_id }) => {
          const idx = comments.findIndex((c) => c.id === comment_id);
          comments.splice(idx, 1);
          calls.deleted.push({ id: comment_id });
        },
      },
      pulls: {
        listFiles: Symbol('listFiles'),
      },
    },
  };

  const context = {
    repo: { owner: 'opentdf', repo: 'platform' },
    issue: { number: 4444 },
  };

  return { github, context, calls, comments };
}

test('upsertStickyComment creates, skips unchanged, updates in place, and deletes when cleared', async () => {
  const { github, context, calls } = createFakeGitHub([
    { id: 1, user: { login: 'someone' }, body: `${MARKERS.docs}\nspoofed` },
  ]);

  const bodyV1 = `${MARKERS.docs}\nfirst version`;
  const r1 = await upsertStickyComment({
    github,
    context,
    marker: MARKERS.docs,
    body: bodyV1,
    canComment: true,
  });
  assert.equal(r1.action, 'created');
  assert.equal(calls.created.length, 1);

  const r2 = await upsertStickyComment({
    github,
    context,
    marker: MARKERS.docs,
    body: bodyV1,
    canComment: true,
  });
  assert.equal(r2.action, 'unchanged');
  assert.equal(calls.updated.length, 0);

  const bodyV2 = `${MARKERS.docs}\nsecond version`;
  const r3 = await upsertStickyComment({
    github,
    context,
    marker: MARKERS.docs,
    body: bodyV2,
    canComment: true,
  });
  assert.equal(r3.action, 'updated');
  assert.equal(r3.commentId, r1.commentId);
  assert.equal(calls.updated.length, 1);

  const r4 = await upsertStickyComment({
    github,
    context,
    marker: MARKERS.docs,
    body: '',
    canComment: true,
  });
  assert.equal(r4.action, 'deleted');
  assert.equal(r4.commentId, r1.commentId);
  assert.equal(calls.deleted.length, 1);

  const r5 = await upsertStickyComment({
    github,
    context,
    marker: MARKERS.docs,
    body: '',
    canComment: true,
  });
  assert.equal(r5.action, 'noop');
});

test('upsertStickyComment skips comment API writes on fork PRs', async () => {
  const { github, context, calls } = createFakeGitHub();
  const warnings = [];
  const core = { warning: (msg, opts) => warnings.push({ msg, opts }) };

  const res = await runGoModTidyReminder({
    github,
    context,
    core,
    changes: ' M sdk/go.mod',
    canComment: false,
  });

  assert.equal(res.action, 'skipped_fork');
  assert.equal(warnings.length, 1);
  assert.equal(calls.created.length, 0);
});

test('runDocsReminder warns and creates sticky comment, then deletes it once docs are added', async () => {
  const { github, context, calls, comments } = createFakeGitHub([], ['sdk/options.go']);
  const warnings = [];
  const core = { warning: (msg, opts) => warnings.push({ msg, opts }) };

  const first = await runDocsReminder({ github, context, core, canComment: true });
  assert.equal(first.action, 'created');
  assert.equal(warnings.length, 1);
  assert.equal(comments.length, 1);

  // Simulate author adding sdk/README.md in the next push
  github.paginate = async (fn) => {
    if (fn === github.rest.issues.listComments) {
      return comments.map((c) => ({ ...c }));
    }
    if (fn === github.rest.pulls.listFiles) {
      return [{ filename: 'sdk/options.go' }, { filename: 'sdk/README.md' }];
    }
    throw new Error('unexpected paginate fn');
  };

  const second = await runDocsReminder({ github, context, core, canComment: true });
  assert.equal(second.action, 'deleted');
  assert.equal(calls.deleted.length, 1);
  assert.equal(comments.length, 0);
});

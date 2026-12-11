'use strict';

const MARKERS = Object.freeze({
  goModTidy: '<!-- friendly-reminder:go-mod-tidy -->',
  docs: '<!-- friendly-reminder:docs -->',
});

const MAX_LISTED_FILES = 5;

function isGoSourceFile(filePath) {
  return filePath.endsWith('.go') && !filePath.endsWith('_test.go');
}

// Keep in sync with the "User-facing Documentation" section of AGENTS.md.
const DOC_RULES = Object.freeze([
  {
    id: 'platform-config-auth',
    label: 'Platform config or auth/OIDC behavior',
    matchesCode: (filePath) =>
      isGoSourceFile(filePath) &&
      (filePath.startsWith('service/pkg/config/') ||
        filePath.startsWith('service/internal/auth/')),
    matchesDoc: (filePath) =>
      filePath === 'docs/Configuring.md' ||
      filePath === 'docs/OIDC.md' ||
      filePath === 'service/internal/auth/README.md',
    suggestion:
      'Update `docs/Configuring.md` (and `docs/OIDC.md` if OIDC discovery, token validation, or claim-handling behavior changed).',
  },
  {
    id: 'sdk',
    label: 'Go SDK options, auth flows, or helpers',
    matchesCode: (filePath) =>
      isGoSourceFile(filePath) &&
      (/^sdk\/[^/]+\.go$/.test(filePath) || filePath.startsWith('sdk/auth/')),
    matchesDoc: (filePath) => filePath === 'sdk/README.md',
    suggestion:
      'Update `sdk/README.md` and run `cd sdk && go test -run TestREADMECodeBlocks`.',
  },
  {
    id: 'cli',
    label: 'CLI commands, flags, or profile behavior',
    matchesCode: (filePath) =>
      isGoSourceFile(filePath) &&
      (filePath.startsWith('otdfctl/cmd/') ||
        filePath.startsWith('otdfctl/pkg/')),
    matchesDoc: (filePath) =>
      filePath === 'otdfctl/README.md' || filePath.startsWith('otdfctl/docs/'),
    suggestion:
      'Update `otdfctl/README.md` (and regenerate `otdfctl/docs/man/` if CLI help changed).',
  },
]);

function evaluateDocsReminder(changedFiles) {
  const files = Array.isArray(changedFiles) ? changedFiles : [];
  const missing = [];

  for (const rule of DOC_RULES) {
    const matchedFiles = files.filter(rule.matchesCode);
    if (matchedFiles.length === 0) {
      continue;
    }
    const hasDocUpdate = files.some(rule.matchesDoc);
    if (!hasDocUpdate) {
      missing.push({
        id: rule.id,
        label: rule.label,
        matchedFiles,
        suggestion: rule.suggestion,
      });
    }
  }

  return { missing };
}

function formatFileList(files) {
  const shown = files.slice(0, MAX_LISTED_FILES).map((file) => `\`${file}\``);
  if (files.length > MAX_LISTED_FILES) {
    shown.push(`+${files.length - MAX_LISTED_FILES} more`);
  }
  return shown.join(', ');
}

function formatDocsReminderBody(missing) {
  if (!Array.isArray(missing) || missing.length === 0) {
    return '';
  }

  const lines = [
    MARKERS.docs,
    '👋 Friendly reminder: this PR changes code in areas that often need user-facing documentation updates, and no matching docs were changed in this PR.',
    '',
  ];

  for (const item of missing) {
    lines.push(`- **${item.label}** (${formatFileList(item.matchedFiles)}): ${item.suggestion}`);
  }

  lines.push(
    '',
    'See the **User-facing Documentation** section of `AGENTS.md` for guidance. If this is an internal refactor with no user-facing behavior change, you can ignore this reminder.'
  );

  return lines.join('\n');
}

function formatGoModTidyBody(changes) {
  const trimmed = typeof changes === 'string' ? changes.trim() : '';
  if (!trimmed) {
    return '';
  }

  return [
    MARKERS.goModTidy,
    '👋 Friendly reminder: `go mod tidy` changed these files. Run it locally and commit the result.',
    '',
    '```',
    trimmed,
    '```',
  ].join('\n');
}

async function upsertStickyComment({ github, context, marker, body, canComment }) {
  if (!canComment) {
    return { action: 'skipped_fork' };
  }

  const { owner, repo } = context.repo;
  const issueNumber = context.issue.number;

  const comments = await github.paginate(github.rest.issues.listComments, {
    owner,
    repo,
    issue_number: issueNumber,
    per_page: 100,
  });

  const existing = comments.find(
    (comment) =>
      comment.user &&
      comment.user.login === 'github-actions[bot]' &&
      typeof comment.body === 'string' &&
      comment.body.includes(marker)
  );

  if (!body) {
    if (!existing) {
      return { action: 'noop' };
    }
    await github.rest.issues.deleteComment({
      owner,
      repo,
      comment_id: existing.id,
    });
    return { action: 'deleted', commentId: existing.id };
  }

  if (existing) {
    if (existing.body === body) {
      return { action: 'unchanged', commentId: existing.id };
    }
    await github.rest.issues.updateComment({
      owner,
      repo,
      comment_id: existing.id,
      body,
    });
    return { action: 'updated', commentId: existing.id };
  }

  const created = await github.rest.issues.createComment({
    owner,
    repo,
    issue_number: issueNumber,
    body,
  });
  return { action: 'created', commentId: created.data.id };
}

async function runDocsReminder({ github, context, core, canComment }) {
  const { owner, repo } = context.repo;
  const pullNumber = context.issue.number;

  const files = await github.paginate(github.rest.pulls.listFiles, {
    owner,
    repo,
    pull_number: pullNumber,
    per_page: 100,
  });

  const changedFiles = files.map((file) => file.filename);
  const { missing } = evaluateDocsReminder(changedFiles);
  const body = formatDocsReminderBody(missing);

  if (missing.length > 0) {
    const summary = missing.map((item) => item.label).join('; ');
    core.warning(
      `Code changed without matching documentation updates (${summary}). See AGENTS.md.`,
      { title: 'Documentation reminder' }
    );
  }

  return upsertStickyComment({
    github,
    context,
    marker: MARKERS.docs,
    body,
    canComment,
  });
}

async function runGoModTidyReminder({ github, context, core, changes, canComment }) {
  const body = formatGoModTidyBody(changes);
  if (body) {
    core.warning('go mod tidy changed files; run it locally and commit the result', {
      title: 'go mod tidy',
    });
  }

  return upsertStickyComment({
    github,
    context,
    marker: MARKERS.goModTidy,
    body,
    canComment,
  });
}

module.exports = {
  MARKERS,
  DOC_RULES,
  evaluateDocsReminder,
  formatDocsReminderBody,
  formatGoModTidyBody,
  upsertStickyComment,
  runDocsReminder,
  runGoModTidyReminder,
};

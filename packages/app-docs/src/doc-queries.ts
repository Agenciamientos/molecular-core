import { type DocViewSpec, parseDocViewBlock } from './doc-database.js';
import { type DocRecord, normalizeDocFolderPath } from './docs-app.js';

export type DocQueryView = 'list' | 'table' | 'checklist';

export interface DocQueryWhereClause {
  key: string;
  op: '=' | '!=';
  value: string;
}

export interface DocQuerySpec {
  view: DocQueryView;
  tag?: string;
  folder?: string;
  /** Field bound to interactive checkbox in checklist view. Default: 'status'. */
  field: string;
  /** Value representing checked state in checklist view. Default: 'done'. */
  checkedValue: string;
  /** Value representing unchecked state in checklist view. Default: 'open'. */
  uncheckedValue: string;
  /** Columns displayed in table view. Default: ['title', 'status']. */
  columns: string[];
  sort?: string;
  where?: DocQueryWhereClause;
}

export type MarkdownOrQuerySegment =
  | { type: 'markdown'; content: string }
  | { type: 'query'; spec: DocQuerySpec }
  | { type: 'view'; spec: DocViewSpec };

/**
 * Parses the body of a declarative ```query fenced block into a safe DocQuerySpec.
 */
export function parseDocQueryBlock(blockText: string): DocQuerySpec {
  let view: DocQueryView = 'list';
  let tag: string | undefined;
  let folder: string | undefined;
  let field = 'status';
  let checkedValue = 'done';
  let uncheckedValue = 'open';
  let columns: string[] = ['title', 'status'];
  let sort: string | undefined;
  let where: DocQueryWhereClause | undefined;

  for (const rawLine of blockText.split('\n')) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) {
      continue;
    }
    const colonIdx = line.indexOf(':');
    if (colonIdx <= 0) {
      continue;
    }
    const key = line.slice(0, colonIdx).trim().toLowerCase();
    const val = line.slice(colonIdx + 1).trim();
    if (!val) {
      continue;
    }

    if (key === 'view') {
      const lower = val.toLowerCase();
      if (lower === 'list' || lower === 'table' || lower === 'checklist') {
        view = lower;
      }
    } else if (key === 'tag') {
      tag = val.replace(/^#+/, '').toLowerCase();
    } else if (key === 'folder') {
      try {
        folder = normalizeDocFolderPath(val);
      } catch {
        // Ignore invalid folder filter
      }
    } else if (key === 'field') {
      field = val.toLowerCase().replace(/[^a-z0-9_-]/g, '-');
    } else if (key === 'checked') {
      checkedValue = val.slice(0, 40);
    } else if (key === 'unchecked') {
      uncheckedValue = val.slice(0, 40);
    } else if (key === 'columns') {
      const parsedCols = val
        .split(',')
        .map((c) => c.trim().toLowerCase())
        .filter((c) => c.length > 0)
        .slice(0, 8);
      if (parsedCols.length > 0) {
        columns = parsedCols;
      }
    } else if (key === 'sort') {
      sort = val.toLowerCase();
    } else if (key === 'where') {
      const neqIdx = val.indexOf('!=');
      if (neqIdx > 0) {
        where = {
          key: val.slice(0, neqIdx).trim().toLowerCase(),
          op: '!=',
          value: val.slice(neqIdx + 2).trim().toLowerCase(),
        };
      } else {
        const eqIdx = val.indexOf('=');
        if (eqIdx > 0) {
          where = {
            key: val.slice(0, eqIdx).trim().toLowerCase(),
            op: '=',
            value: val.slice(eqIdx + 1).trim().toLowerCase(),
          };
        }
      }
    }
  }

  return {
    view,
    ...(tag ? { tag } : {}),
    ...(folder ? { folder } : {}),
    field,
    checkedValue,
    uncheckedValue,
    columns,
    ...(sort ? { sort } : {}),
    ...(where ? { where } : {}),
  };
}

/**
 * Splits a Markdown document into alternating plain Markdown segments and
 * declarative ```query blocks in linear time.
 */
export function splitMarkdownWithQueryBlocks(markdown: string): MarkdownOrQuerySegment[] {
  const lines = markdown.split('\n');
  const segments: MarkdownOrQuerySegment[] = [];
  let mdBuffer: string[] = [];
  let activeFence: 'query' | 'view' | null = null;
  let fenceBuffer: string[] = [];

  const flushMarkdown = () => {
    if (mdBuffer.length > 0) {
      const text = mdBuffer.join('\n');
      if (text.trim().length > 0) {
        segments.push({ type: 'markdown', content: text });
      }
      mdBuffer = [];
    }
  };

  for (const line of lines) {
    const trimmed = line.trim();
    if (!activeFence && (trimmed === '```query' || trimmed === '```molecular-query')) {
      flushMarkdown();
      activeFence = 'query';
      fenceBuffer = [];
      continue;
    }
    if (!activeFence && (trimmed === '```view' || trimmed === '```molecular-view')) {
      flushMarkdown();
      activeFence = 'view';
      fenceBuffer = [];
      continue;
    }
    if (activeFence && trimmed === '```') {
      if (activeFence === 'query') {
        segments.push({
          type: 'query',
          spec: parseDocQueryBlock(fenceBuffer.join('\n')),
        });
      } else {
        segments.push({
          type: 'view',
          spec: parseDocViewBlock(fenceBuffer.join('\n')),
        });
      }
      activeFence = null;
      fenceBuffer = [];
      continue;
    }
    if (activeFence) {
      fenceBuffer.push(line);
    } else {
      mdBuffer.push(line);
    }
  }

  if (activeFence) {
    // Unclosed fence: treat as plain markdown safely
    mdBuffer.push(`\`\`\`${activeFence}`, ...fenceBuffer);
  }
  flushMarkdown();
  return segments;
}

/**
 * Evaluates a declarative DocQuerySpec against the Space's document collection.
 */
export function evaluateDocQuery(
  docs: readonly DocRecord[],
  spec: DocQuerySpec,
  excludeDocId?: string,
): DocRecord[] {
  let results = docs.filter((doc) => {
    if (excludeDocId && doc.id === excludeDocId) {
      return false;
    }
    if (spec.tag && !doc.tags.includes(spec.tag)) {
      return false;
    }
    if (spec.folder) {
      const docFolder = doc.folder ?? '';
      if (docFolder !== spec.folder && !docFolder.startsWith(`${spec.folder}/`)) {
        return false;
      }
    }
    if (spec.where) {
      const actual = (doc.fields[spec.where.key] ?? '').trim().toLowerCase();
      if (spec.where.op === '=' && actual !== spec.where.value) {
        return false;
      }
      if (spec.where.op === '!=' && actual === spec.where.value) {
        return false;
      }
    }
    return true;
  });

  if (spec.sort) {
    const sortKey = spec.sort;
    results = [...results].sort((a, b) => {
      if (sortKey === 'title') {
        return a.title.localeCompare(b.title);
      }
      if (sortKey === 'updated' || sortKey === 'updatedat') {
        return b.updatedAt.localeCompare(a.updatedAt);
      }
      const valA = a.fields[sortKey] ?? '';
      const valB = b.fields[sortKey] ?? '';
      return valA.localeCompare(valB);
    });
  }

  return results;
}

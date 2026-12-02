import { describe, expect, it } from 'vitest';

import {
  type DocRecord,
  encodeInitialYjsBody,
  evaluateDocQuery,
  isReadmeDocTitle,
  normalizeDocFolderPath,
  splitMarkdownWithQueryBlocks,
} from '../src/index.js';

function makeDoc(partial: Partial<DocRecord> & { id: string; title: string }): DocRecord {
  const now = new Date().toISOString();
  return {
    id: partial.id,
    title: partial.title,
    ...(partial.folder ? { folder: partial.folder } : {}),
    body: partial.body ?? '',
    yjsStateBase64: encodeInitialYjsBody(partial.body ?? ''),
    tags: partial.tags ?? [],
    fields: partial.fields ?? {},
    attachedFileIds: [],
    pinned: false,
    authorDid: 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK',
    updatedByDid: 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK',
    createdAt: now,
    updatedAt: now,
  };
}

describe('Declarative Doc Queries (Stage 9b) & Folder helpers', () => {
  it('splits Markdown with ```query blocks and evaluates list, table, and checklist views', () => {
    const md = [
      '# Sprint Board',
      '',
      '```query',
      'view: checklist',
      'tag: todo',
      'field: status',
      'where: status!=archived',
      'sort: due',
      '```',
      '',
      'Footer notes.',
    ].join('\n');

    const segments = splitMarkdownWithQueryBlocks(md);
    expect(segments).toHaveLength(3);
    expect(segments[0]!.type).toBe('markdown');
    expect(segments[1]!.type).toBe('query');
    expect(segments[2]!.type).toBe('markdown');

    const spec = segments[1]!.type === 'query' ? segments[1]!.spec : null;
    expect(spec?.view).toBe('checklist');
    expect(spec?.tag).toBe('todo');
    expect(spec?.field).toBe('status');

    const docs: DocRecord[] = [
      makeDoc({
        id: '1',
        title: 'Write syllabus',
        tags: ['todo'],
        fields: { status: 'open', due: '2026-12-05' },
      }),
      makeDoc({
        id: '2',
        title: 'Book room',
        tags: ['todo'],
        fields: { status: 'done', due: '2026-12-02' },
      }),
      makeDoc({
        id: '3',
        title: 'Old task',
        tags: ['todo'],
        fields: { status: 'archived', due: '2026-11-01' },
      }),
    ];

    const matched = evaluateDocQuery(docs, spec!);
    expect(matched.map((d) => d.id)).toEqual(['2', '1']);
  });

  it('normalizes doc folder paths and identifies README titles', () => {
    expect(normalizeDocFolderPath('/Lectures//Week 1/')).toBe('Lectures/Week 1');
    expect(() => normalizeDocFolderPath('../escape')).toThrow();
    expect(isReadmeDocTitle('README')).toBe(true);
    expect(isReadmeDocTitle('readme.md')).toBe(true);
    expect(isReadmeDocTitle('Notes')).toBe(false);
  });
});

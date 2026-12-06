import { describe, expect, it } from 'vitest';

import {
  createStarterDatabaseBody,
  type DocRecord,
  evaluateDocView,
  parseDocDatabase,
  parseDocViewBlock,
  renderDocTemplate,
  serializeDocDatabase,
  splitMarkdownWithQueryBlocks,
  validateDocDbRecord,
} from '../src/index.js';

function makeDoc(overrides: Partial<DocRecord>): DocRecord {
  return {
    id: overrides.id ?? 'doc-1',
    title: overrides.title ?? 'Untitled',
    folder: overrides.folder ?? 'General',
    body: overrides.body ?? '',
    yjsStateBase64: '',
    tags: overrides.tags ?? [],
    fields: overrides.fields ?? {},
    attachedFileIds: [],
    pinned: false,
    authorDid: 'did:key:z6Mkk11111111111111111111111111111111111111111111',
    updatedByDid: 'did:key:z6Mkk11111111111111111111111111111111111111111111',
    createdAt: '2026-12-05T00:00:00.000Z',
    updatedAt: '2026-12-05T00:00:00.000Z',
    ...overrides,
  };
}

describe('Doc Database & {{ }} View Engine', () => {
  it('parses starter database JSON and ignores plain markdown', () => {
    expect(parseDocDatabase('# Just a normal note')).toBeNull();
    expect(parseDocDatabase('{ invalid json }')).toBeNull();

    const body = createStarterDatabaseBody('Expenses');
    const parsed = parseDocDatabase(body);
    expect(parsed).not.toBeNull();
    expect(parsed?.schema.title).toBe('Expenses');
    expect(parsed?.records).toHaveLength(1);
    expect(parsed?.records[0]?.id).toBe('rec-1');
  });

  it('validates and coerces records against JSON Schema types, enums, and bounds', () => {
    const db = parseDocDatabase(createStarterDatabaseBody('Expenses'))!;

    const bad = validateDocDbRecord(db.schema, { name: '', amount: -5, category: 'Invalid' });
    expect(bad.ok).toBe(false);
    if (!bad.ok) {
      expect(bad.errors.name).toBe('Required');
      expect(bad.errors.amount).toBe('Minimum is 0');
      expect(bad.errors.category).toContain('Must be one of');
    }

    const good = validateDocDbRecord(db.schema, {
      name: 'Compost',
      amount: '42.5',
      category: 'Supplies',
      done: true,
    });
    expect(good.ok).toBe(true);
    if (good.ok) {
      expect(good.record.name).toBe('Compost');
      expect(good.record.amount).toBe(42.5);
      expect(good.record.done).toBe(true);
    }
  });

  it('splits ```view blocks alongside markdown and evaluates filters, sorting, aggregates, and {{ }} templates', () => {
    const dbBody = serializeDocDatabase({
      schema: {
        title: 'Expenses',
        type: 'object',
        required: ['item', 'amount'],
        properties: {
          item: { type: 'string', title: 'Item' },
          amount: { type: 'number', title: 'Amount' },
          category: { type: 'string', enum: ['Food', 'Supplies'] },
          paid: { type: 'boolean' },
        },
      },
      records: [
        { id: 'r1', item: 'Seeds', amount: 20, category: 'Supplies', paid: false },
        { id: 'r2', item: 'Bread', amount: 8.5, category: 'Food', paid: true },
        { id: 'r3', item: 'Hose', amount: 45, category: 'Supplies', paid: false },
      ],
    });

    const docs = [makeDoc({ id: 'db-1', title: 'Expenses', body: dbBody })];

    const reportMd = [
      '# Open Supplies',
      '',
      '```view',
      'source: Expenses',
      'where: paid = false',
      'where: amount >= 20',
      'sort: amount desc',
      'layout: cards',
      'summary: {{count}} open · Total {{sum(amount) | currency}}',
      '---',
      '**{{item | upper}}** — {{amount | currency}}',
      '```',
    ].join('\n');

    const segments = splitMarkdownWithQueryBlocks(reportMd);
    expect(segments.map((s) => s.type)).toEqual(['markdown', 'view']);

    const viewSeg = segments[1];
    expect(viewSeg?.type).toBe('view');
    if (viewSeg?.type === 'view') {
      const evaluated = evaluateDocView(docs, viewSeg.spec);
      expect(evaluated.sourceDoc?.id).toBe('db-1');
      expect(evaluated.records.map((r) => r.item)).toEqual(['Hose', 'Seeds']);
      expect(evaluated.summaryMarkdown).toBe('2 open · Total $65.00');
      expect(renderDocTemplate(viewSeg.spec.template!, evaluated.records[0]!)).toBe(
        '**HOSE** — $45.00',
      );
    }
  });

  it('parses view block with contains operator and handles unclosed {{ safely', () => {
    const spec = parseDocViewBlock('source: Contacts\nwhere: tags contains vip\nlimit: 5');
    expect(spec.where).toEqual([{ field: 'tags', op: 'contains', value: 'vip' }]);
    expect(spec.limit).toBe(5);
    expect(renderDocTemplate('Hello {{name', { name: 'Ana' })).toBe('Hello {{name');
  });
});

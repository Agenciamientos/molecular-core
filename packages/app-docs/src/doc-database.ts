import type { DocRecord } from './docs-app.js';

export type JsonSchemaFieldType = 'string' | 'number' | 'integer' | 'boolean' | 'array';

export interface DocDbFieldSchema {
  type: JsonSchemaFieldType;
  title?: string;
  description?: string;
  format?: string;
  enum?: string[];
  default?: unknown;
  minimum?: number;
  maximum?: number;
  items?: { type: 'string' };
}

export interface DocDbSchema {
  title?: string;
  description?: string;
  type: 'object';
  required?: string[];
  properties: Record<string, DocDbFieldSchema>;
}

export interface DocDbRecord {
  id: string;
  [key: string]: unknown;
}

export interface DocDatabaseDocument {
  schema: DocDbSchema;
  records: DocDbRecord[];
}

export type DocViewLayout = 'table' | 'cards' | 'list';
export type DocViewWhereOp = '=' | '!=' | '>' | '>=' | '<' | '<=' | 'contains';

export interface DocViewWhereClause {
  field: string;
  op: DocViewWhereOp;
  value: string;
}

export interface DocViewSpec {
  source: string;
  layout: DocViewLayout;
  where: DocViewWhereClause[];
  sort?: { field: string; dir: 'asc' | 'desc' };
  columns?: string[];
  limit?: number;
  summary?: string;
  template?: string;
}

export interface EvaluatedDocView {
  sourceDoc: DocRecord | null;
  database: DocDatabaseDocument | null;
  records: DocDbRecord[];
  summaryMarkdown?: string;
}

const VALID_FIELD_TYPES = new Set<string>(['string', 'number', 'integer', 'boolean', 'array']);

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

/**
 * Parses a doc body as a self-contained `{ schema, records }` JSON Database document.
 * Returns `null` if the body is not a valid Database document.
 */
export function parseDocDatabase(body: string): DocDatabaseDocument | null {
  const trimmed = body.trim();
  if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) {
    return null;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return null;
  }

  if (!isPlainObject(parsed)) return null;
  const rawSchema = parsed.schema;
  const rawRecords = parsed.records;
  if (!isPlainObject(rawSchema) || !Array.isArray(rawRecords)) return null;
  if (rawSchema.type !== 'object' || !isPlainObject(rawSchema.properties)) return null;

  const properties: Record<string, DocDbFieldSchema> = {};
  for (const [key, rawField] of Object.entries(rawSchema.properties)) {
    if (!key.trim() || !isPlainObject(rawField)) continue;
    const rawType = typeof rawField.type === 'string' ? rawField.type : 'string';
    const type: JsonSchemaFieldType = VALID_FIELD_TYPES.has(rawType)
      ? (rawType as JsonSchemaFieldType)
      : 'string';
    const field: DocDbFieldSchema = { type };
    if (typeof rawField.title === 'string' && rawField.title.trim()) {
      field.title = rawField.title.trim();
    }
    if (typeof rawField.description === 'string' && rawField.description.trim()) {
      field.description = rawField.description.trim();
    }
    if (typeof rawField.format === 'string' && rawField.format.trim()) {
      field.format = rawField.format.trim();
    }
    if (Array.isArray(rawField.enum)) {
      const enumVals = rawField.enum
        .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
        .slice(0, 50);
      if (enumVals.length > 0) field.enum = enumVals;
    }
    if (rawField.default !== undefined) {
      field.default = rawField.default;
    }
    if (typeof rawField.minimum === 'number' && Number.isFinite(rawField.minimum)) {
      field.minimum = rawField.minimum;
    }
    if (typeof rawField.maximum === 'number' && Number.isFinite(rawField.maximum)) {
      field.maximum = rawField.maximum;
    }
    if (type === 'array') {
      field.items = { type: 'string' };
    }
    properties[key] = field;
  }

  if (Object.keys(properties).length === 0) {
    return null;
  }

  const required = Array.isArray(rawSchema.required)
    ? rawSchema.required.filter((k): k is string => typeof k === 'string' && k in properties)
    : undefined;

  const schema: DocDbSchema = {
    type: 'object',
    ...(typeof rawSchema.title === 'string' && rawSchema.title.trim()
      ? { title: rawSchema.title.trim() }
      : {}),
    ...(typeof rawSchema.description === 'string' && rawSchema.description.trim()
      ? { description: rawSchema.description.trim() }
      : {}),
    ...(required && required.length > 0 ? { required } : {}),
    properties,
  };

  const records: DocDbRecord[] = [];
  for (let i = 0; i < rawRecords.length; i++) {
    const item = rawRecords[i];
    if (!isPlainObject(item)) continue;
    const id =
      typeof item.id === 'string' && item.id.trim().length > 0 ? item.id.trim() : `rec-${i + 1}`;
    records.push({ ...item, id });
  }

  return { schema, records };
}

export function serializeDocDatabase(db: DocDatabaseDocument): string {
  return JSON.stringify(db, null, 2);
}

export function createStarterDatabaseBody(title: string): string {
  const today = new Date().toISOString().slice(0, 10);
  const starter: DocDatabaseDocument = {
    schema: {
      title: title.trim() || 'Database',
      type: 'object',
      required: ['name'],
      properties: {
        name: { type: 'string', title: 'Name' },
        category: {
          type: 'string',
          title: 'Category',
          enum: ['General', 'Operations', 'Supplies'],
          default: 'General',
        },
        amount: { type: 'number', title: 'Amount', minimum: 0 },
        date: { type: 'string', title: 'Date', format: 'date' },
        done: { type: 'boolean', title: 'Done', default: false },
        notes: { type: 'string', title: 'Notes', format: 'textarea' },
      },
    },
    records: [
      {
        id: 'rec-1',
        name: 'Sample item',
        category: 'General',
        amount: 25,
        date: today,
        done: false,
        notes: 'Edit or delete this sample record, or click + Add Record.',
      },
    ],
  };
  return serializeDocDatabase(starter);
}

/**
 * Validates and coerces a form submission against a DocDbSchema.
 */
export function validateDocDbRecord(
  schema: DocDbSchema,
  raw: Record<string, unknown>,
): { ok: true; record: Record<string, unknown> } | { ok: false; errors: Record<string, string> } {
  const requiredSet = new Set(schema.required ?? []);
  const errors: Record<string, string> = {};
  const record: Record<string, unknown> = {};

  for (const [key, field] of Object.entries(schema.properties)) {
    const val = raw[key];

    if (field.type === 'boolean') {
      record[key] = Boolean(val);
      continue;
    }

    if (field.type === 'array') {
      let arr: string[] = [];
      if (Array.isArray(val)) {
        arr = val.map((v) => String(v).trim()).filter((v) => v.length > 0);
      } else if (typeof val === 'string') {
        arr = val
          .split(',')
          .map((s) => s.trim())
          .filter((s) => s.length > 0);
      }
      if (requiredSet.has(key) && arr.length === 0) {
        errors[key] = 'Required';
      } else {
        record[key] = arr;
      }
      continue;
    }

    if (field.type === 'number' || field.type === 'integer') {
      const isEmpty = val === undefined || val === null || val === '';
      if (isEmpty) {
        if (requiredSet.has(key)) {
          errors[key] = 'Required';
        }
        continue;
      }
      const num = typeof val === 'number' ? val : Number(val);
      if (!Number.isFinite(num)) {
        errors[key] = 'Must be a valid number';
        continue;
      }
      if (field.type === 'integer' && !Number.isInteger(num)) {
        errors[key] = 'Must be a whole number';
        continue;
      }
      if (field.minimum !== undefined && num < field.minimum) {
        errors[key] = `Minimum is ${field.minimum}`;
        continue;
      }
      if (field.maximum !== undefined && num > field.maximum) {
        errors[key] = `Maximum is ${field.maximum}`;
        continue;
      }
      record[key] = num;
      continue;
    }

    // Default: string
    const str = val === undefined || val === null ? '' : String(val).trim();
    if (!str) {
      if (requiredSet.has(key)) {
        errors[key] = 'Required';
      }
      continue;
    }
    if (field.enum && field.enum.length > 0 && !field.enum.includes(str)) {
      errors[key] = `Must be one of: ${field.enum.join(', ')}`;
      continue;
    }
    record[key] = str;
  }

  if (Object.keys(errors).length > 0) {
    return { ok: false, errors };
  }
  return { ok: true, record };
}

function parseWhereClause(raw: string): DocViewWhereClause | null {
  const operators: DocViewWhereOp[] = ['!=', '>=', '<=', '=', '>', '<'];
  for (const op of operators) {
    const idx = raw.indexOf(op);
    if (idx > 0) {
      const field = raw.slice(0, idx).trim();
      const value = raw.slice(idx + op.length).trim();
      if (field && value) {
        return { field, op, value };
      }
    }
  }
  const lower = raw.toLowerCase();
  const containsIdx = lower.indexOf(' contains ');
  if (containsIdx > 0) {
    const field = raw.slice(0, containsIdx).trim();
    const value = raw.slice(containsIdx + ' contains '.length).trim();
    if (field && value) {
      return { field, op: 'contains', value };
    }
  }
  return null;
}

/**
 * Parses a fenced ```view block with declarative header lines and optional
 * `---` separated Mustache (`{{field}}`) template body.
 */
export function parseDocViewBlock(blockText: string): DocViewSpec {
  const normalized = blockText.replace(/\r\n?/g, '\n');
  const lines = normalized.split('\n');
  const sepIdx = lines.findIndex((l) => l.trim() === '---');
  const headerLines = sepIdx === -1 ? lines : lines.slice(0, sepIdx);
  const templateBody = sepIdx === -1 ? undefined : lines.slice(sepIdx + 1).join('\n').trim();

  let source = '';
  let layout: DocViewLayout = 'table';
  const where: DocViewWhereClause[] = [];
  let sort: { field: string; dir: 'asc' | 'desc' } | undefined;
  let columns: string[] | undefined;
  let limit: number | undefined;
  let summary: string | undefined;

  for (const rawLine of headerLines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const colonIdx = line.indexOf(':');
    if (colonIdx <= 0) continue;
    const key = line.slice(0, colonIdx).trim().toLowerCase();
    const val = line.slice(colonIdx + 1).trim();
    if (!val) continue;

    if (key === 'source' || key === 'from') {
      source = val;
    } else if (key === 'layout' || key === 'view') {
      const lower = val.toLowerCase();
      if (lower === 'table' || lower === 'cards' || lower === 'list') {
        layout = lower;
      }
    } else if (key === 'where') {
      const clause = parseWhereClause(val);
      if (clause) where.push(clause);
    } else if (key === 'sort') {
      const parts = val.split(/\s+/);
      const field = parts[0]?.trim();
      const dir = parts[1]?.toLowerCase() === 'desc' ? 'desc' : 'asc';
      if (field) sort = { field, dir };
    } else if (key === 'columns') {
      const cols = val
        .split(',')
        .map((c) => c.trim())
        .filter((c) => c.length > 0)
        .slice(0, 12);
      if (cols.length > 0) columns = cols;
    } else if (key === 'limit') {
      const n = Number(val);
      if (Number.isInteger(n) && n > 0 && n <= 500) {
        limit = n;
      }
    } else if (key === 'summary') {
      summary = val;
    }
  }

  return {
    source,
    layout,
    where,
    ...(sort ? { sort } : {}),
    ...(columns ? { columns } : {}),
    ...(limit ? { limit } : {}),
    ...(summary ? { summary } : {}),
    ...(templateBody ? { template: templateBody } : {}),
  };
}

function matchesWhereClause(record: DocDbRecord, clause: DocViewWhereClause): boolean {
  const rawVal = record[clause.field];
  if (clause.op === 'contains') {
    if (Array.isArray(rawVal)) {
      return rawVal.some((v) => String(v).toLowerCase().includes(clause.value.toLowerCase()));
    }
    return String(rawVal ?? '')
      .toLowerCase()
      .includes(clause.value.toLowerCase());
  }

  if (clause.op === '>' || clause.op === '>=' || clause.op === '<' || clause.op === '<=') {
    const leftNum = typeof rawVal === 'number' ? rawVal : Number(rawVal);
    const rightNum = Number(clause.value);
    if (Number.isFinite(leftNum) && Number.isFinite(rightNum) && rawVal !== '' && rawVal !== null) {
      if (clause.op === '>') return leftNum > rightNum;
      if (clause.op === '>=') return leftNum >= rightNum;
      if (clause.op === '<') return leftNum < rightNum;
      return leftNum <= rightNum;
    }
    const leftStr = String(rawVal ?? '');
    if (clause.op === '>') return leftStr > clause.value;
    if (clause.op === '>=') return leftStr >= clause.value;
    if (clause.op === '<') return leftStr < clause.value;
    return leftStr <= clause.value;
  }

  const leftNorm =
    typeof rawVal === 'boolean'
      ? String(rawVal)
      : rawVal === undefined || rawVal === null
        ? ''
        : String(rawVal).trim().toLowerCase();
  const rightNorm = clause.value.trim().toLowerCase();
  return clause.op === '=' ? leftNorm === rightNorm : leftNorm !== rightNorm;
}

function applyTemplateFilter(value: unknown, filterRaw: string): string {
  const trimmed = filterRaw.trim();
  const lower = trimmed.toLowerCase();

  if (lower === 'upper') return String(value ?? '').toUpperCase();
  if (lower === 'lower') return String(value ?? '').toLowerCase();
  if (lower === 'currency') {
    const num = typeof value === 'number' ? value : Number(value);
    return Number.isFinite(num)
      ? `$${num.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`
      : String(value ?? '');
  }
  if (lower.startsWith('fixed(') && lower.endsWith(')')) {
    const digits = Number(lower.slice(6, -1));
    const num = typeof value === 'number' ? value : Number(value);
    if (Number.isFinite(num) && Number.isInteger(digits) && digits >= 0 && digits <= 6) {
      return num.toFixed(digits);
    }
    return String(value ?? '');
  }
  if (lower === 'join') {
    return Array.isArray(value) ? value.map((v) => String(v)).join(', ') : String(value ?? '');
  }
  if (Array.isArray(value)) {
    return value.map((v) => String(v)).join(', ');
  }
  if (value === undefined || value === null) return '';
  return String(value);
}

function resolveAggregate(expr: string, records?: readonly DocDbRecord[]): unknown {
  if (!records) return undefined;
  const trimmed = expr.trim();
  if (trimmed === 'count') return records.length;

  const openIdx = trimmed.indexOf('(');
  const closeIdx = trimmed.endsWith(')') ? trimmed.length - 1 : -1;
  if (openIdx <= 0 || closeIdx <= openIdx + 1) return undefined;

  const fn = trimmed.slice(0, openIdx).trim().toLowerCase();
  const field = trimmed.slice(openIdx + 1, closeIdx).trim();
  if (!field) return undefined;

  const nums: number[] = [];
  for (const rec of records) {
    const v = rec[field];
    const n = typeof v === 'number' ? v : Number(v);
    if (v !== '' && v !== null && v !== undefined && Number.isFinite(n)) {
      nums.push(n);
    }
  }

  if (fn === 'sum') return nums.reduce((acc, n) => acc + n, 0);
  if (fn === 'avg') return nums.length > 0 ? nums.reduce((acc, n) => acc + n, 0) / nums.length : 0;
  if (fn === 'min') return nums.length > 0 ? Math.min(...nums) : 0;
  if (fn === 'max') return nums.length > 0 ? Math.max(...nums) : 0;
  return undefined;
}

/**
 * Logic-less, linear-time `{{ ... }}` Mustache/Handlebars template renderer (zero `eval`).
 * Supports `{{field}}`, `{{field | currency}}`, `{{field | fixed(2)}}`, `{{field | upper}}`,
 * `{{field | lower}}`, `{{field | join}}`, and collection aggregates `{{count}}`, `{{sum(f)}}`,
 * `{{avg(f)}}`, `{{min(f)}}`, `{{max(f)}}`.
 */
export function renderDocTemplate(
  template: string,
  context: Record<string, unknown>,
  recordsForAgg?: readonly DocDbRecord[],
): string {
  let out = '';
  let i = 0;
  const len = template.length;

  while (i < len) {
    if (template[i] === '{' && template[i + 1] === '{') {
      const closeIdx = template.indexOf('}}', i + 2);
      if (closeIdx === -1) {
        out += template.slice(i);
        break;
      }
      const inside = template.slice(i + 2, closeIdx).trim();
      const parts = inside.split('|');
      const expr = parts[0]?.trim() ?? '';
      const filters = parts.slice(1);

      let value: unknown = expr in context ? context[expr] : resolveAggregate(expr, recordsForAgg);
      if (filters.length > 0) {
        for (const f of filters) {
          value = applyTemplateFilter(value, f);
        }
      } else if (Array.isArray(value)) {
        value = value.map((v) => String(v)).join(', ');
      } else if (value === undefined || value === null) {
        value = '';
      }
      out += String(value);
      i = closeIdx + 2;
    } else {
      out += template[i];
      i += 1;
    }
  }

  return out;
}

/**
 * Evaluates a ```view block against all docs in the Space.
 */
export function evaluateDocView(docs: readonly DocRecord[], spec: DocViewSpec): EvaluatedDocView {
  const target = spec.source.trim().toLowerCase();
  if (!target) {
    return { sourceDoc: null, database: null, records: [] };
  }

  const sourceDoc =
    docs.find((d) => d.title.trim().toLowerCase() === target) ??
    docs.find((d) => `${d.folder ?? ''}/${d.title}`.trim().toLowerCase() === target) ??
    null;

  if (!sourceDoc) {
    return { sourceDoc: null, database: null, records: [] };
  }

  const database = parseDocDatabase(sourceDoc.body);
  if (!database) {
    return { sourceDoc, database: null, records: [] };
  }

  let filtered = database.records.filter((rec) =>
    spec.where.every((clause) => matchesWhereClause(rec, clause)),
  );

  if (spec.sort) {
    const { field, dir } = spec.sort;
    const mult = dir === 'desc' ? -1 : 1;
    filtered = [...filtered].sort((a, b) => {
      const av = a[field];
      const bv = b[field];
      const an = typeof av === 'number' ? av : Number(av);
      const bn = typeof bv === 'number' ? bv : Number(bv);
      if (
        av !== '' &&
        bv !== '' &&
        av !== null &&
        bv !== null &&
        av !== undefined &&
        bv !== undefined &&
        Number.isFinite(an) &&
        Number.isFinite(bn)
      ) {
        return (an - bn) * mult;
      }
      return String(av ?? '').localeCompare(String(bv ?? '')) * mult;
    });
  }

  const limited = spec.limit ? filtered.slice(0, spec.limit) : filtered;
  const summaryMarkdown = spec.summary
    ? renderDocTemplate(spec.summary, {}, limited)
    : undefined;

  return {
    sourceDoc,
    database,
    records: limited,
    ...(summaryMarkdown !== undefined ? { summaryMarkdown } : {}),
  };
}

export type SafeMarkdownInline =
  | { type: 'text'; value: string }
  | { type: 'strong'; value: string; children?: SafeMarkdownInline[] }
  | { type: 'em'; value: string; children?: SafeMarkdownInline[] }
  | { type: 'code'; value: string }
  | { type: 'link'; label: string; href: string };

export type SafeMarkdownBlock =
  | { type: 'heading'; level: 2 | 3; inlines: SafeMarkdownInline[] }
  | { type: 'paragraph'; inlines: SafeMarkdownInline[] }
  | { type: 'blockquote'; inlines: SafeMarkdownInline[] }
  | { type: 'list'; ordered: boolean; items: SafeMarkdownInline[][] }
  | { type: 'code_block'; language?: string; value: string }
  | { type: 'hr' };

const HTML_ESCAPE_MAP: Record<string, string> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
};

function escapeMarkdownHtml(input: string): string {
  return input.replace(/[&<>"']/g, (ch) => HTML_ESCAPE_MAP[ch] ?? ch);
}

/**
 * Strict link allowlist for Markdown `[label](href)`.
 * Only permits `https://` and `mailto:` URLs — blocks `javascript:`, `data:`, `vbscript:`, etc.
 */
export function isSafeMarkdownLinkUrl(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 2048) {
    return false;
  }
  // Reject ASCII control chars or whitespace inside URL
  if (/[\u0000-\u0020\u007f]/.test(trimmed)) {
    return false;
  }
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === 'https:' || parsed.protocol === 'mailto:';
  } catch {
    return false;
  }
}

function pushText(nodes: SafeMarkdownInline[], text: string): void {
  if (!text) return;
  const prev = nodes[nodes.length - 1];
  if (prev && prev.type === 'text') {
    prev.value += text;
  } else {
    nodes.push({ type: 'text', value: text });
  }
}

function parseCodeChildren(inner: string): SafeMarkdownInline[] | undefined {
  if (!inner.includes('`')) {
    return undefined;
  }
  const children: SafeMarkdownInline[] = [];
  let i = 0;
  let hasCode = false;
  while (i < inner.length) {
    if (inner[i] === '`') {
      const end = inner.indexOf('`', i + 1);
      if (end > i + 1) {
        children.push({ type: 'code', value: inner.slice(i + 1, end) });
        hasCode = true;
        i = end + 1;
        continue;
      }
    }
    pushText(children, inner[i]!);
    i += 1;
  }
  return hasCode ? children : undefined;
}

/**
 * Linear-time inline Markdown scanner supporting:
 * - `` `inline code` ``
 * - `**bold**` (including nested `` **`code`** ``)
 * - `*italic*` (including nested `` *`code`* ``)
 * - `[label](https://...)` / `[label](mailto:...)`
 *
 * Raw HTML (`<script>`, `<img ...>`) and Markdown images (`![alt](url)`) are NEVER
 * interpreted as HTML or `<img>` tags; they remain inert plain text.
 */
export function parseSafeMarkdownInlines(input: string): SafeMarkdownInline[] {
  const nodes: SafeMarkdownInline[] = [];
  const len = input.length;
  let i = 0;

  while (i < len) {
    const ch = input[i]!;

    // Inline code: `code`
    if (ch === '`') {
      const end = input.indexOf('`', i + 1);
      if (end > i + 1) {
        nodes.push({ type: 'code', value: input.slice(i + 1, end) });
        i = end + 1;
        continue;
      }
    }

    // Bold: **text** (supports nested `code`)
    if (ch === '*' && input[i + 1] === '*') {
      const end = input.indexOf('**', i + 2);
      if (end > i + 2) {
        const inner = input.slice(i + 2, end);
        const children = parseCodeChildren(inner);
        nodes.push(children ? { type: 'strong', value: inner, children } : { type: 'strong', value: inner });
        i = end + 2;
        continue;
      }
    }

    // Italic: *text* (supports nested `code`)
    if (ch === '*' && input[i + 1] !== '*') {
      const end = input.indexOf('*', i + 1);
      if (end > i + 1) {
        const inner = input.slice(i + 1, end);
        const children = parseCodeChildren(inner);
        nodes.push(children ? { type: 'em', value: inner, children } : { type: 'em', value: inner });
        i = end + 1;
        continue;
      }
    }

    // Explicitly do NOT render Markdown images `![alt](url)` (prevent tracking pixels / CSP errors):
    // consume the token and keep only inert alt text.
    if (ch === '!' && input[i + 1] === '[') {
      const closeBracket = input.indexOf(']', i + 2);
      if (closeBracket > i + 1 && input[closeBracket + 1] === '(') {
        const closeParen = input.indexOf(')', closeBracket + 2);
        if (closeParen > closeBracket + 1) {
          const alt = input.slice(i + 2, closeBracket).trim();
          if (alt) {
            pushText(nodes, alt);
          }
          i = closeParen + 1;
          continue;
        }
      }
      pushText(nodes, '!');
      i += 1;
      continue;
    }

    // Safe link: [label](url). If URL fails the strict https:/mailto: allowlist, strip the
    // unsafe href and emit only the inert plain-text label.
    if (ch === '[') {
      const closeBracket = input.indexOf(']', i + 1);
      if (closeBracket > i + 1 && input[closeBracket + 1] === '(') {
        const closeParen = input.indexOf(')', closeBracket + 2);
        if (closeParen > closeBracket + 2) {
          const label = input.slice(i + 1, closeBracket);
          const href = input.slice(closeBracket + 2, closeParen).trim();
          if (label.trim().length > 0) {
            if (isSafeMarkdownLinkUrl(href)) {
              nodes.push({ type: 'link', label, href });
            } else {
              pushText(nodes, label);
            }
            i = closeParen + 1;
            continue;
          }
        }
      }
    }

    pushText(nodes, ch);
    i += 1;
  }

  return nodes;
}

function isHorizontalRule(trimmed: string): boolean {
  return trimmed === '---' || trimmed === '***' || trimmed === '___';
}

function matchHeading(trimmed: string): { level: 2 | 3; text: string } | null {
  if (trimmed.startsWith('### ')) {
    const text = trimmed.slice(4).trim();
    return text ? { level: 3, text } : null;
  }
  if (trimmed.startsWith('## ')) {
    const text = trimmed.slice(3).trim();
    return text ? { level: 2, text } : null;
  }
  if (trimmed.startsWith('# ')) {
    // Cap headings at h2 to preserve page h1 semantics
    const text = trimmed.slice(2).trim();
    return text ? { level: 2, text } : null;
  }
  return null;
}

function matchUnorderedListItem(trimmed: string): string | null {
  if ((trimmed.startsWith('- ') || trimmed.startsWith('* ')) && trimmed.length > 2) {
    return trimmed.slice(2).trim();
  }
  return null;
}

function matchOrderedListItem(trimmed: string): string | null {
  const dotIdx = trimmed.indexOf('. ');
  if (dotIdx <= 0 || dotIdx > 4) {
    return null;
  }
  const numPart = trimmed.slice(0, dotIdx);
  for (let i = 0; i < numPart.length; i++) {
    const code = numPart.charCodeAt(i);
    if (code < 48 || code > 57) {
      return null;
    }
  }
  const text = trimmed.slice(dotIdx + 2).trim();
  return text.length > 0 ? text : null;
}

function matchBlockquoteLine(trimmed: string): string | null {
  if (trimmed === '>') return '';
  if (trimmed.startsWith('> ')) return trimmed.slice(2);
  return null;
}

/**
 * Parses a strict, XSS-proof Markdown subset into an AST that can be rendered
 * safely as escaped HTML on the server or as pure React elements (no dangerouslySetInnerHTML).
 */
export function parseSafeMarkdown(input: string): SafeMarkdownBlock[] {
  const normalized = input.replace(/\r\n?/g, '\n');
  const lines = normalized.split('\n');
  const blocks: SafeMarkdownBlock[] = [];

  let i = 0;
  while (i < lines.length) {
    const trimmed = lines[i]!.trim();

    if (trimmed.length === 0) {
      i += 1;
      continue;
    }

    if (trimmed.startsWith('```')) {
      const lang = trimmed.slice(3).trim();
      const safeLang = /^[a-zA-Z0-9_+-]{1,24}$/.test(lang) ? lang : undefined;
      const codeLines: string[] = [];
      i += 1;
      while (i < lines.length && !lines[i]!.trim().startsWith('```')) {
        codeLines.push(lines[i]!);
        i += 1;
      }
      if (i < lines.length) {
        i += 1; // consume closing fence
      }
      blocks.push({
        type: 'code_block',
        ...(safeLang ? { language: safeLang } : {}),
        value: codeLines.join('\n'),
      });
      continue;
    }

    if (isHorizontalRule(trimmed)) {
      blocks.push({ type: 'hr' });
      i += 1;
      continue;
    }

    const heading = matchHeading(trimmed);
    if (heading) {
      blocks.push({
        type: 'heading',
        level: heading.level,
        inlines: parseSafeMarkdownInlines(heading.text),
      });
      i += 1;
      continue;
    }

    const quoteFirst = matchBlockquoteLine(trimmed);
    if (quoteFirst !== null) {
      const quoteLines: string[] = [quoteFirst];
      i += 1;
      while (i < lines.length) {
        const nextQuote = matchBlockquoteLine(lines[i]!.trim());
        if (nextQuote === null) break;
        quoteLines.push(nextQuote);
        i += 1;
      }
      const joined = quoteLines.join(' ').trim();
      if (joined.length > 0) {
        blocks.push({
          type: 'blockquote',
          inlines: parseSafeMarkdownInlines(joined),
        });
      }
      continue;
    }

    const ulFirst = matchUnorderedListItem(trimmed);
    if (ulFirst !== null) {
      const items: SafeMarkdownInline[][] = [parseSafeMarkdownInlines(ulFirst)];
      i += 1;
      while (i < lines.length) {
        const nextItem = matchUnorderedListItem(lines[i]!.trim());
        if (nextItem === null) break;
        items.push(parseSafeMarkdownInlines(nextItem));
        i += 1;
      }
      blocks.push({ type: 'list', ordered: false, items });
      continue;
    }

    const olFirst = matchOrderedListItem(trimmed);
    if (olFirst !== null) {
      const items: SafeMarkdownInline[][] = [parseSafeMarkdownInlines(olFirst)];
      i += 1;
      while (i < lines.length) {
        const nextItem = matchOrderedListItem(lines[i]!.trim());
        if (nextItem === null) break;
        items.push(parseSafeMarkdownInlines(nextItem));
        i += 1;
      }
      blocks.push({ type: 'list', ordered: true, items });
      continue;
    }

    // Paragraph: collect contiguous regular lines until blank line or another block opener
    const paraLines: string[] = [trimmed];
    i += 1;
    while (i < lines.length) {
      const nextTrimmed = lines[i]!.trim();
      if (
        nextTrimmed.length === 0 ||
        nextTrimmed.startsWith('```') ||
        isHorizontalRule(nextTrimmed) ||
        matchHeading(nextTrimmed) !== null ||
        matchBlockquoteLine(nextTrimmed) !== null ||
        matchUnorderedListItem(nextTrimmed) !== null ||
        matchOrderedListItem(nextTrimmed) !== null
      ) {
        break;
      }
      paraLines.push(nextTrimmed);
      i += 1;
    }

    blocks.push({
      type: 'paragraph',
      inlines: parseSafeMarkdownInlines(paraLines.join('\n')),
    });
  }

  return blocks;
}

function renderInlinesHtml(inlines: SafeMarkdownInline[]): string {
  return inlines
    .map((node) => {
      switch (node.type) {
        case 'text':
          return escapeMarkdownHtml(node.value).replace(/\n/g, '<br />');
        case 'strong':
          return `<strong>${node.children ? renderInlinesHtml(node.children) : escapeMarkdownHtml(node.value)}</strong>`;
        case 'em':
          return `<em>${node.children ? renderInlinesHtml(node.children) : escapeMarkdownHtml(node.value)}</em>`;
        case 'code':
          return `<code>${escapeMarkdownHtml(node.value)}</code>`;
        case 'link':
          return `<a href="${escapeMarkdownHtml(node.href)}" target="_blank" rel="noopener noreferrer nofollow">${escapeMarkdownHtml(node.label)}</a>`;
      }
    })
    .join('');
}

/**
 * Renders Safe Markdown directly to strictly HTML-escaped markup (zero raw HTML,
 * zero inline scripts, zero arbitrary image URLs).
 */
export function renderSafeMarkdownHtml(input: string): string {
  const blocks = parseSafeMarkdown(input);
  return blocks
    .map((block) => {
      switch (block.type) {
        case 'heading': {
          const tag = block.level === 2 ? 'h3' : 'h4';
          return `<${tag} class="md-h${block.level}">${renderInlinesHtml(block.inlines)}</${tag}>`;
        }
        case 'paragraph':
          return `<p>${renderInlinesHtml(block.inlines)}</p>`;
        case 'blockquote':
          return `<blockquote><p>${renderInlinesHtml(block.inlines)}</p></blockquote>`;
        case 'list': {
          const tag = block.ordered ? 'ol' : 'ul';
          const itemsHtml = block.items
            .map((inlines) => `<li>${renderInlinesHtml(inlines)}</li>`)
            .join('');
          return `<${tag}>${itemsHtml}</${tag}>`;
        }
        case 'code_block': {
          const langAttr = block.language
            ? ` class="language-${escapeMarkdownHtml(block.language)}"`
            : '';
          return `<pre><code${langAttr}>${escapeMarkdownHtml(block.value)}</code></pre>`;
        }
        case 'hr':
          return '<hr />';
      }
    })
    .join('\n');
}

function inlinesToPlainText(inlines: SafeMarkdownInline[]): string {
  return inlines
    .map((node) => {
      if (node.type === 'link') return node.label;
      if ((node.type === 'strong' || node.type === 'em') && node.children) {
        return inlinesToPlainText(node.children);
      }
      return node.value;
    })
    .join('')
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * Extracts a clean plain-text excerpt from Markdown for previews and metadata.
 */
export function markdownToPlainExcerpt(input: string, maxLength = 220): string {
  const blocks = parseSafeMarkdown(input);
  const parts: string[] = [];
  for (const block of blocks) {
    if (block.type === 'hr') continue;
    if (block.type === 'code_block') {
      parts.push(block.value.replace(/\s+/g, ' ').trim());
    } else if (block.type === 'list') {
      for (const item of block.items) {
        parts.push(inlinesToPlainText(item));
      }
    } else {
      parts.push(inlinesToPlainText(block.inlines));
    }
  }
  const plain = parts.join(' ').replace(/\s+/g, ' ').trim();
  if (plain.length <= maxLength) {
    return plain;
  }
  return `${plain.slice(0, Math.max(0, maxLength - 1)).trimEnd()}…`;
}

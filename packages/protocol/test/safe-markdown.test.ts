import { describe, expect, it } from 'vitest';

import {
  generateEd25519KeyPair,
  generateX25519KeyPair,
  isSafeMarkdownLinkUrl,
  markdownToPlainExcerpt,
  parseSafeMarkdown,
  renderSafeMarkdownHtml,
  SiteDocumentSchema,
  toBase64Url,
} from '../src/index.js';

describe('Safe Markdown AST & HTML renderer', () => {
  it('renders headings, bold, italic, inline code, lists, blockquotes, hr, and safe https/mailto links', () => {
    const md = [
      '# Welcome to Our Studio',
      '',
      'Enjoy **20% off** your *first visit* using code `SPRING20`.',
      '',
      '## What is included',
      '- Full consultation',
      '- Tailored finish',
      '',
      '1. Pick a slot',
      '2. Confirm privately',
      '',
      '> Zero trackers, always private.',
      '',
      '---',
      '',
      'Visit [our guide](https://example.org/guide) or email [us](mailto:hello@example.org).',
    ].join('\n');

    const blocks = parseSafeMarkdown(md);
    expect(blocks.map((b) => b.type)).toEqual([
      'heading',
      'paragraph',
      'heading',
      'list',
      'list',
      'blockquote',
      'hr',
      'paragraph',
    ]);

    const html = renderSafeMarkdownHtml(md);
    expect(html).toContain('<h3 class="md-h2">Welcome to Our Studio</h3>');
    expect(html).toContain('<strong>20% off</strong>');
    expect(html).toContain('<em>first visit</em>');
    expect(html).toContain('<code>SPRING20</code>');
    expect(html).toContain('<ul><li>Full consultation</li><li>Tailored finish</li></ul>');
    expect(html).toContain('<ol><li>Pick a slot</li><li>Confirm privately</li></ol>');
    expect(html).toContain('<blockquote><p>Zero trackers, always private.</p></blockquote>');
    expect(html).toContain('<hr />');
    expect(html).toContain(
      '<a href="https://example.org/guide" target="_blank" rel="noopener noreferrer nofollow">our guide</a>',
    );
    expect(html).toContain(
      '<a href="mailto:hello@example.org" target="_blank" rel="noopener noreferrer nofollow">us</a>',
    );

    const excerpt = markdownToPlainExcerpt(md, 80);
    expect(excerpt).toContain('Welcome to Our Studio');
    expect(excerpt.length).toBeLessThanOrEqual(80);
  });

  it('neutralizes XSS payloads, raw HTML, javascript:/data: links, and remote tracking images', () => {
    const hostile = [
      '<script>alert("xss")</script>',
      '<img src=x onerror=alert(1)>',
      '[click me](javascript:alert(1))',
      '[data link](data:text/html,<script>alert(1)</script>)',
      '[vb](vbscript:msgbox(1))',
      '[quote escape](https://evil.example/" onclick="alert(1))',
      '![tracking pixel](https://tracker.evil/pixel.gif)',
    ].join('\n\n');

    const html = renderSafeMarkdownHtml(hostile);
    expect(html).not.toContain('<script>');
    expect(html).not.toContain('<img');
    expect(html).not.toContain('javascript:');
    expect(html).not.toContain('vbscript:');
    expect(html).not.toContain('onclick="alert');
    expect(html).not.toContain('tracker.evil');
    expect(html).not.toContain('<a ');
    expect(html).toContain('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;');
    expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;');

    expect(isSafeMarkdownLinkUrl('https://example.org/ok')).toBe(true);
    expect(isSafeMarkdownLinkUrl('mailto:team@example.org')).toBe(true);
    expect(isSafeMarkdownLinkUrl('http://insecure.example')).toBe(false);
    expect(isSafeMarkdownLinkUrl('javascript:alert(1)')).toBe(false);
    expect(isSafeMarkdownLinkUrl('data:text/html,hi')).toBe(false);
    expect(isSafeMarkdownLinkUrl('https://example.org/\nnewline')).toBe(false);
  });

  it('handles pathological repeated delimiter inputs in linear time (ReDoS safe)', () => {
    const pathological = `${'*'.repeat(4000)} ${'['.repeat(2000)} ${'`'.repeat(2000)}`;
    const start = performance.now();
    const html = renderSafeMarkdownHtml(pathological);
    const elapsedMs = performance.now() - start;
    expect(html.length).toBeGreaterThan(0);
    expect(elapsedMs).toBeLessThan(100);
  });

  it('renders fenced code blocks and nested inline code inside bold/italic safely', () => {
    const md = [
      'Use **`molecular-core`** with *`npm test`*.',
      '',
      '```bash',
      'npm install',
      'echo "<script>nope</script>"',
      '```',
    ].join('\n');

    const blocks = parseSafeMarkdown(md);
    expect(blocks.some((b) => b.type === 'code_block' && b.language === 'bash')).toBe(true);

    const html = renderSafeMarkdownHtml(md);
    expect(html).toContain('<strong><code>molecular-core</code></strong>');
    expect(html).toContain('<em><code>npm test</code></em>');
    expect(html).toContain('<pre><code class="language-bash">');
    expect(html).toContain('&lt;script&gt;nope&lt;/script&gt;');
    expect(html).not.toContain('<script>');
  });

  it('parses and renders task lists (- [ ] / - [x]) and aligned pipe tables safely', () => {
    const md = [
      '- [ ] Buy **seeds**',
      '- [x] Water `beds`',
      '',
      '| Item | Qty | Notes |',
      '| :--- | :---: | ---: |',
      '| Tomatoes | 12 | **Organic** |',
      '| <script>x</script> | 3 | A \\| B |',
    ].join('\n');

    const blocks = parseSafeMarkdown(md);
    expect(blocks.map((b) => b.type)).toEqual(['task_list', 'table']);

    const taskBlock = blocks[0];
    if (taskBlock?.type === 'task_list') {
      expect(taskBlock.items).toHaveLength(2);
      expect(taskBlock.items[0]?.checked).toBe(false);
      expect(taskBlock.items[0]?.lineIndex).toBe(0);
      expect(taskBlock.items[1]?.checked).toBe(true);
      expect(taskBlock.items[1]?.lineIndex).toBe(1);
    }

    const tableBlock = blocks[1];
    if (tableBlock?.type === 'table') {
      expect(tableBlock.headers).toHaveLength(3);
      expect(tableBlock.alignments).toEqual(['left', 'center', 'right']);
      expect(tableBlock.rows).toHaveLength(2);
    }

    const html = renderSafeMarkdownHtml(md);
    expect(html).toContain('<ul class="md-task-list">');
    expect(html).toContain('<input type="checkbox" disabled /> Buy <strong>seeds</strong>');
    expect(html).toContain('<input type="checkbox" disabled checked /> Water <code>beds</code>');
    expect(html).toContain('<table><thead><tr>');
    expect(html).toContain('<th style="text-align:center">Qty</th>');
    expect(html).toContain('<td style="text-align:right"><strong>Organic</strong></td>');
    expect(html).toContain('&lt;script&gt;x&lt;/script&gt;');
    expect(html).toContain('A | B');
    expect(html).not.toContain('<script>');

    const excerpt = markdownToPlainExcerpt(md, 120);
    expect(excerpt).toContain('Buy seeds');
    expect(excerpt).toContain('Tomatoes');
  });
});

describe('SiteDocumentSchema gallery & custom sections', () => {
  it('validates gallery photos and custom offer/notice/text sections while staying backwards-compatible', () => {
    const spaceKey = generateEd25519KeyPair();
    const dropboxKey = generateX25519KeyPair();

    const parsed = SiteDocumentSchema.parse({
      version: 1,
      spaceDid: spaceKey.did,
      dropboxPubKey: toBase64Url(dropboxKey.publicKey),
      profile: {
        name: 'Cedar & Shears',
        description: '**Independent** studio.',
        locale: 'en',
        timezone: 'UTC',
      },
      services: [],
      openingHours: [],
      busySlots: [],
      gallery: [
        {
          id: 'gal-1',
          url: 'https://cdn.example/space/photo1.webp',
          caption: 'Morning light in the studio',
        },
      ],
      sections: [
        {
          id: 'sec-offer-1',
          kind: 'offer',
          title: 'First-Visit Welcome Offer',
          badge: '20% OFF',
          body: 'Use code **HELLO20** when booking this month.',
          ctaLabel: 'Claim Offer',
          ctaTarget: 'booking',
        },
      ],
      contactEnabled: true,
    });

    expect(parsed.gallery).toHaveLength(1);
    expect(parsed.sections).toHaveLength(1);
    expect(parsed.sections?.[0]?.kind).toBe('offer');
  });
});

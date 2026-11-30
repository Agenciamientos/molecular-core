import { getServerTranslator } from '@molecular/i18n/server';

import type { MagicLinkMessage, Mailer } from './service.js';

export interface ResendMailerOptions {
  apiKey: string;
  from: string;
  /** Public URL of the PWA (e.g. https://app.molpub.online) used to construct clickable magic links. */
  appBaseUrl: string;
  fetchImpl?: typeof fetch;
}

function escapeEmailHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * HTTP-based Resend mailer (zero SMTP port issues on VPS providers like DigitalOcean).
 */
export class ResendMailer implements Mailer {
  private readonly apiKey: string;
  private readonly from: string;
  private readonly appBaseUrl: string;
  private readonly fetchImpl: typeof fetch;

  constructor(options: ResendMailerOptions) {
    this.apiKey = options.apiKey;
    this.from = options.from;
    this.appBaseUrl = options.appBaseUrl.replace(/\/+$/, '');
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  public async sendMagicLink(message: MagicLinkMessage): Promise<void> {
    const tr = getServerTranslator(message.locale);
    const link = `${this.appBaseUrl}/onboarding?email=${encodeURIComponent(message.email)}&token=${encodeURIComponent(message.magicToken)}`;

    const subject = tr.t('notifications.magicLinkEmail.subject');
    const heading = tr.t('notifications.magicLinkEmail.heading');
    const introText = tr.t('notifications.magicLinkEmail.introText');
    const introHtml = tr.t('notifications.magicLinkEmail.introHtml', {
      expiresAt: message.expiresAt,
    });
    const ctaButton = tr.t('notifications.magicLinkEmail.ctaButton');
    const manualTokenLabel = tr.t('notifications.magicLinkEmail.manualTokenLabel');
    const manualTokenText = tr.t('notifications.magicLinkEmail.manualTokenText', {
      token: message.magicToken,
    });
    const expiryFooterText = tr.t('notifications.magicLinkEmail.expiryFooterText', {
      expiresAt: message.expiresAt,
    });

    const text = [introText, '', link, '', manualTokenText, '', expiryFooterText].join('\n');

    const html = `<!doctype html>
<html lang="${escapeEmailHtml(tr.locale)}">
<body style="font-family:system-ui,-apple-system,sans-serif;background:#f8f8f5;color:#18181b;padding:24px;">
  <div style="max-width:480px;margin:0 auto;background:#ffffff;border:1px solid #e4e4de;border-radius:12px;padding:24px;">
    <h1 style="margin:0 0 12px;font-size:20px;">${escapeEmailHtml(heading)}</h1>
    <p style="margin:0 0 18px;font-size:14px;color:#52525b;line-height:1.5;">
      ${escapeEmailHtml(introHtml)}
    </p>
    <p style="margin:0 0 18px;">
      <a href="${escapeEmailHtml(link)}" style="display:inline-block;background:#22543d;color:#ffffff;text-decoration:none;font-weight:600;font-size:14px;padding:10px 18px;border-radius:8px;">
        ${escapeEmailHtml(ctaButton)}
      </a>
    </p>
    <p style="margin:0 0 6px;font-size:12px;color:#52525b;">${escapeEmailHtml(manualTokenLabel)}</p>
    <p style="margin:0;padding:10px;background:#f2f2ed;border:1px solid #e4e4de;border-radius:8px;font-family:ui-monospace,monospace;font-size:12px;word-break:break-all;">
      ${escapeEmailHtml(message.magicToken)}
    </p>
  </div>
</body>
</html>`;

    const res = await this.fetchImpl('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${this.apiKey}`,
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({
        from: this.from,
        to: [message.email],
        subject,
        text,
        html,
      }),
    });

    if (!res.ok) {
      const detail = await res.text().catch(() => '');
      throw new Error(`Resend API returned HTTP ${res.status}: ${detail.slice(0, 200)}`);
    }
  }
}

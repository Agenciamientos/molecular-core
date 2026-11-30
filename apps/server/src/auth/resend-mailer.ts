import type { MagicLinkMessage, Mailer } from './service.js';

export interface ResendMailerOptions {
  apiKey: string;
  from: string;
  /** Public URL of the PWA (e.g. https://app.pubmol.online) used to construct clickable magic links. */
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
    const link = `${this.appBaseUrl}/onboarding?email=${encodeURIComponent(message.email)}&token=${encodeURIComponent(message.magicToken)}`;

    const text = [
      'Your Molecular Homestead sign-in link:',
      '',
      link,
      '',
      `Or paste this one-time token manually: ${message.magicToken}`,
      '',
      `This link expires at ${message.expiresAt}. If you did not request it, you can ignore this email.`,
    ].join('\n');

    const html = `<!doctype html>
<html>
<body style="font-family:system-ui,-apple-system,sans-serif;background:#f8f8f5;color:#18181b;padding:24px;">
  <div style="max-width:480px;margin:0 auto;background:#ffffff;border:1px solid #e4e4de;border-radius:12px;padding:24px;">
    <h1 style="margin:0 0 12px;font-size:20px;">Sign in to Molecular Homestead</h1>
    <p style="margin:0 0 18px;font-size:14px;color:#52525b;line-height:1.5;">
      Click the button below to unlock your local-first workspace. This one-time link expires at ${escapeEmailHtml(message.expiresAt)}.
    </p>
    <p style="margin:0 0 18px;">
      <a href="${escapeEmailHtml(link)}" style="display:inline-block;background:#22543d;color:#ffffff;text-decoration:none;font-weight:600;font-size:14px;padding:10px 18px;border-radius:8px;">
        Unlock Homestead
      </a>
    </p>
    <p style="margin:0 0 6px;font-size:12px;color:#52525b;">Or paste this one-time token:</p>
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
        subject: 'Your Molecular Homestead sign-in link',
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

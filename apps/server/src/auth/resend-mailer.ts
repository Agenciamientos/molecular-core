import type { MagicLinkMessage, Mailer } from './service.js';

type MailLocale = 'en' | 'es';

function resolveMailLocale(input?: string): MailLocale {
  return input?.trim().toLowerCase().startsWith('es') ? 'es' : 'en';
}

const MAGIC_LINK_STRINGS = {
  en: {
    subject: 'Your Molecular Habitat sign-in link',
    heading: 'Sign in to Molecular Habitat',
    introText: 'Your Molecular Habitat sign-in link:',
    introHtml: (expiresAt: string) =>
      `Click the button below to unlock your local-first workspace. This one-time link expires at ${expiresAt}.`,
    ctaButton: 'Unlock Habitat',
    manualTokenLabel: 'Or paste this one-time token:',
    manualTokenText: (token: string) => `Or paste this one-time token manually: ${token}`,
    expiryFooterText: (expiresAt: string) =>
      `This link expires at ${expiresAt}. If you did not request it, you can ignore this email.`,
  },
  es: {
    subject: 'Tu enlace de acceso a Molecular Habitat',
    heading: 'Inicia sesión en Molecular Habitat',
    introText: 'Tu enlace de acceso a Molecular Habitat:',
    introHtml: (expiresAt: string) =>
      `Haz clic en el botón de abajo para abrir tu espacio local-first. Este enlace de un solo uso vence a las ${expiresAt}.`,
    ctaButton: 'Abrir Espacio',
    manualTokenLabel: 'O pega este código de un solo uso:',
    manualTokenText: (token: string) => `O pega manualmente este código de un solo uso: ${token}`,
    expiryFooterText: (expiresAt: string) =>
      `Este enlace vence a las ${expiresAt}. Si no lo solicitaste, puedes ignorar este correo.`,
  },
} as const;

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
    const locale = resolveMailLocale(message.locale);
    const copy = MAGIC_LINK_STRINGS[locale];
    const link = `${this.appBaseUrl}/onboarding?email=${encodeURIComponent(message.email)}&token=${encodeURIComponent(message.magicToken)}`;

    const subject = copy.subject;
    const heading = copy.heading;
    const introText = copy.introText;
    const introHtml = copy.introHtml(message.expiresAt);
    const ctaButton = copy.ctaButton;
    const manualTokenLabel = copy.manualTokenLabel;
    const manualTokenText = copy.manualTokenText(message.magicToken);
    const expiryFooterText = copy.expiryFooterText(message.expiresAt);

    const text = [introText, '', link, '', manualTokenText, '', expiryFooterText].join('\n');

    const html = `<!doctype html>
<html lang="${escapeEmailHtml(locale)}">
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

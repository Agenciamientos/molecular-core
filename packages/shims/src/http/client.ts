import type { z } from 'zod';

export type FetchLike = typeof fetch;

export class ShimHttpError extends Error {
  public readonly status: number;
  public readonly code: string;
  public readonly details?: unknown;

  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message);
    this.name = 'ShimHttpError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export interface ShimHttpClientOptions {
  baseUrl: string;
  fetchImpl?: FetchLike;
  getToken?: () => string | null | Promise<string | null>;
}

/**
 * Minimal, runtime-agnostic HTTP client shared by Web 2 helper shims.
 */
export class ShimHttpClient {
  public readonly baseUrl: string;
  private readonly fetchImpl: FetchLike;
  private token: string | null = null;
  private readonly externalGetToken?: () => string | null | Promise<string | null>;

  constructor(options: ShimHttpClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, '');
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.externalGetToken = options.getToken;
  }

  public setToken(token: string | null): void {
    this.token = token;
  }

  public async resolveToken(): Promise<string | null> {
    if (this.externalGetToken) {
      return await this.externalGetToken();
    }
    return this.token;
  }

  public async requestJson<T>(
    method: 'GET' | 'POST' | 'PUT' | 'DELETE',
    path: string,
    schema: z.ZodType<T>,
    options?: {
      body?: unknown;
      authenticated?: boolean;
      headers?: Record<string, string>;
    },
  ): Promise<T> {
    const headers: Record<string, string> = {
      Accept: 'application/json',
      ...(options?.headers ?? {}),
    };

    if (options?.authenticated !== false) {
      const token = await this.resolveToken();
      if (token) {
        headers.Authorization = `Bearer ${token}`;
      }
    }

    let bodyStr: string | undefined;
    if (options?.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      bodyStr = JSON.stringify(options.body);
    }

    const url = path.startsWith('http://') || path.startsWith('https://')
      ? path
      : `${this.baseUrl}${path.startsWith('/') ? path : `/${path}`}`;

    const response = await this.fetchImpl(url, {
      method,
      headers,
      ...(bodyStr !== undefined ? { body: bodyStr } : {}),
    });

    const text = await response.text();
    let parsed: unknown = null;
    if (text.length > 0) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = { message: text };
      }
    }

    if (!response.ok) {
      const errObj = (parsed && typeof parsed === 'object' ? parsed : {}) as {
        code?: string;
        message?: string;
        error?: string;
        details?: unknown;
      };
      throw new ShimHttpError(
        response.status,
        errObj.code ?? errObj.error ?? `HTTP_${response.status}`,
        errObj.message ?? `Request failed with status ${response.status}`,
        errObj.details ?? parsed,
      );
    }

    return schema.parse(parsed);
  }

  public async requestBinary<T>(
    method: 'PUT' | 'POST',
    url: string,
    bytes: Uint8Array,
    contentType: string,
    schema: z.ZodType<T>,
  ): Promise<T> {
    const targetUrl = url.startsWith('http://') || url.startsWith('https://')
      ? url
      : `${this.baseUrl}${url.startsWith('/') ? url : `/${url}`}`;

    const response = await this.fetchImpl(targetUrl, {
      method,
      headers: {
        'Content-Type': contentType,
        Accept: 'application/json',
      },
      body: bytes as BodyInit,
    });

    const text = await response.text();
    let parsed: unknown = null;
    if (text.length > 0) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = { message: text };
      }
    }

    if (!response.ok) {
      const errObj = (parsed && typeof parsed === 'object' ? parsed : {}) as {
        code?: string;
        message?: string;
        error?: string;
        details?: unknown;
      };
      throw new ShimHttpError(
        response.status,
        errObj.code ?? errObj.error ?? `HTTP_${response.status}`,
        errObj.message ?? `Upload failed with status ${response.status}`,
        errObj.details ?? parsed,
      );
    }

    return schema.parse(parsed);
  }
}

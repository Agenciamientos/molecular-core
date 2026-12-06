import type { SpaceClient } from '@molecular/core';
import {
  type DropBoxInnerPayload,
  isValidEd25519DidKey,
  type SiteDocument,
  SiteDocumentSchema,
} from '@molecular/protocol';
import { z } from 'zod';

export const BOOKING_REQUEST_SCHEMA_URI =
  'https://molecular.spec/apps/appointments/booking-request/v1';
export const CONTACT_MESSAGE_SCHEMA_URI =
  'https://molecular.spec/apps/contact/message/v1';

export const AppointmentStatusSchema = z.enum(['pending', 'approved', 'declined', 'completed']);
export type AppointmentStatus = z.infer<typeof AppointmentStatusSchema>;

export const LiveChatRequestSchema = z.object({
  guestDid: z.string().refine(isValidEd25519DidKey, { message: 'Invalid guest did:key.' }),
  guestX25519PubKey: z.string().min(32).max(128),
  replyToken: z.string().min(16).max(128),
});
export type LiveChatRequest = z.infer<typeof LiveChatRequestSchema>;

export const BookingRequestBodySchema = z.object({
  serviceId: z.string().min(1).max(64),
  requestedStart: z.string().datetime(),
  durationMinutes: z.number().int().min(5).max(1440),
  customerName: z.string().trim().min(1).max(120),
  contact: z.string().trim().min(1).max(160),
  notes: z.string().trim().max(1000).optional(),
  liveChat: LiveChatRequestSchema.optional(),
});
export type BookingRequestBody = z.infer<typeof BookingRequestBodySchema>;

export const AppointmentRecordSchema = z.object({
  id: z.string().min(1),
  status: AppointmentStatusSchema,
  serviceId: z.string().min(1),
  start: z.string().datetime(),
  durationMinutes: z.number().int().min(5).max(1440),
  customerName: z.string().min(1),
  contact: z.string().min(1),
  notes: z.string().optional(),
  liveChat: LiveChatRequestSchema.optional(),
  chatSpaceDid: z.string().min(1).optional(),
  createdAt: z.string().datetime(),
  updatedAt: z.string().datetime(),
});
export type AppointmentRecord = z.infer<typeof AppointmentRecordSchema>;

export const ContactMessageBodySchema = z.object({
  fromName: z.string().trim().min(1).max(120),
  contact: z.string().trim().min(1).max(160),
  message: z.string().trim().min(1).max(2000),
  liveChat: LiveChatRequestSchema.optional(),
});
export type ContactMessageBody = z.infer<typeof ContactMessageBodySchema>;

export const ContactMessageRecordSchema = z.object({
  id: z.string().min(1),
  fromName: z.string().min(1),
  contact: z.string().min(1),
  message: z.string().min(1),
  read: z.boolean(),
  liveChat: LiveChatRequestSchema.optional(),
  chatSpaceDid: z.string().min(1).optional(),
  createdAt: z.string().datetime(),
});
export type ContactMessageRecord = z.infer<typeof ContactMessageRecordSchema>;

export interface ExportAndClearResult {
  clearedCount: number;
  exportJson: string;
  exportCsv: string;
  logicalBytesBefore: number;
  logicalBytesAfter: number;
}

function escapeCsvCell(value: string): string {
  const escaped = value.replace(/"/g, '""');
  return `"${escaped}"`;
}

function appointmentsToCsv(records: AppointmentRecord[]): string {
  const header = [
    'id',
    'status',
    'serviceId',
    'start',
    'durationMinutes',
    'customerName',
    'contact',
    'notes',
    'createdAt',
  ].join(',');

  const rows = records.map((r) =>
    [
      r.id,
      r.status,
      r.serviceId,
      r.start,
      String(r.durationMinutes),
      r.customerName,
      r.contact,
      r.notes ?? '',
      r.createdAt,
    ]
      .map(escapeCsvCell)
      .join(','),
  );

  return [header, ...rows].join('\n');
}

function createRecordId(prefix: string): string {
  return `${prefix}-${Date.now()}-${globalThis.crypto.randomUUID().slice(0, 8)}`;
}

/**
 * Phase 1 Commercial App: Public Storefront (site.json) + Encrypted Appointments & Contact Inbox.
 * Consumes @molecular/core purely through SpaceClient with zero server-side business logic.
 */
export class AppointmentsApp {
  private readonly space: SpaceClient;

  constructor(space: SpaceClient) {
    this.space = space;
  }

  public async getStorefront(): Promise<SiteDocument | null> {
    const raw = await this.space.getAppJson<unknown>('storefront', 'site.json', 'public-read');
    if (!raw) {
      return null;
    }
    const parsed = SiteDocumentSchema.safeParse(raw);
    return parsed.success ? parsed.data : null;
  }

  public async saveStorefront(site: SiteDocument): Promise<SiteDocument> {
    const validated = SiteDocumentSchema.parse(site);
    if (validated.spaceDid !== this.space.spaceDid) {
      throw new Error('site.json spaceDid must match active Space.');
    }
    await this.space.putAppJson('storefront', 'site.json', validated, 'public-read');
    return validated;
  }

  public async ingestDropBoxPayload(
    payload: DropBoxInnerPayload,
    nowIso: string = new Date().toISOString(),
  ): Promise<
    | { kind: 'appointment'; record: AppointmentRecord }
    | { kind: 'contact'; record: ContactMessageRecord }
  > {
    if (payload.appId === 'appointments') {
      const body = BookingRequestBodySchema.parse(payload.body);
      const record: AppointmentRecord = AppointmentRecordSchema.parse({
        id: createRecordId('apt'),
        status: 'pending',
        serviceId: body.serviceId,
        start: body.requestedStart,
        durationMinutes: body.durationMinutes,
        customerName: body.customerName,
        contact: body.contact,
        ...(body.notes ? { notes: body.notes } : {}),
        ...(body.liveChat ? { liveChat: body.liveChat } : {}),
        createdAt: nowIso,
        updatedAt: nowIso,
      });
      await this.space.putAppJson('appointments', record.id, record, 'private');
      return { kind: 'appointment', record };
    }

    if (payload.appId === 'contact') {
      const body = ContactMessageBodySchema.parse(payload.body);
      const record: ContactMessageRecord = ContactMessageRecordSchema.parse({
        id: createRecordId('msg'),
        fromName: body.fromName,
        contact: body.contact,
        message: body.message,
        read: false,
        ...(body.liveChat ? { liveChat: body.liveChat } : {}),
        createdAt: nowIso,
      });
      await this.space.putAppJson('contact', record.id, record, 'private');
      return { kind: 'contact', record };
    }

    throw new Error(`Unsupported Drop-Box appId for AppointmentsApp: "${payload.appId}".`);
  }

  public async listAppointments(): Promise<AppointmentRecord[]> {
    const items = await this.space.listAppJson<unknown>('appointments', 'private');
    const records: AppointmentRecord[] = [];
    for (const item of items) {
      const parsed = AppointmentRecordSchema.safeParse(item.data);
      if (parsed.success) {
        records.push(parsed.data);
      }
    }
    return records.sort((a, b) => a.start.localeCompare(b.start));
  }

  public async listMessages(): Promise<ContactMessageRecord[]> {
    const items = await this.space.listAppJson<unknown>('contact', 'private');
    const records: ContactMessageRecord[] = [];
    for (const item of items) {
      const parsed = ContactMessageRecordSchema.safeParse(item.data);
      if (parsed.success) {
        records.push(parsed.data);
      }
    }
    return records.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  public async markMessageRead(messageId: string): Promise<ContactMessageRecord> {
    const existingRaw = await this.space.getAppJson<unknown>('contact', messageId, 'private');
    if (!existingRaw) {
      throw new Error(`Contact message "${messageId}" not found.`);
    }
    const existing = ContactMessageRecordSchema.parse(existingRaw);
    if (existing.read) {
      return existing;
    }
    const updated: ContactMessageRecord = ContactMessageRecordSchema.parse({
      ...existing,
      read: true,
    });
    await this.space.putAppJson('contact', messageId, updated, 'private');
    return updated;
  }

  public async attachChatSpaceToMessage(
    messageId: string,
    chatSpaceDid: string,
  ): Promise<ContactMessageRecord> {
    const existingRaw = await this.space.getAppJson<unknown>('contact', messageId, 'private');
    if (!existingRaw) {
      throw new Error(`Contact message "${messageId}" not found.`);
    }
    const existing = ContactMessageRecordSchema.parse(existingRaw);
    const updated: ContactMessageRecord = ContactMessageRecordSchema.parse({
      ...existing,
      read: true,
      chatSpaceDid,
    });
    await this.space.putAppJson('contact', messageId, updated, 'private');
    return updated;
  }

  public async attachChatSpaceToAppointment(
    appointmentId: string,
    chatSpaceDid: string,
    nowIso: string = new Date().toISOString(),
  ): Promise<AppointmentRecord> {
    const existingRaw = await this.space.getAppJson<unknown>(
      'appointments',
      appointmentId,
      'private',
    );
    if (!existingRaw) {
      throw new Error(`Appointment "${appointmentId}" not found.`);
    }
    const existing = AppointmentRecordSchema.parse(existingRaw);
    const updated: AppointmentRecord = AppointmentRecordSchema.parse({
      ...existing,
      chatSpaceDid,
      updatedAt: nowIso,
    });
    await this.space.putAppJson('appointments', appointmentId, updated, 'private');
    return updated;
  }

  public async updateAppointmentStatus(
    appointmentId: string,
    status: AppointmentStatus,
    nowIso: string = new Date().toISOString(),
  ): Promise<AppointmentRecord> {
    const existingRaw = await this.space.getAppJson<unknown>('appointments', appointmentId, 'private');
    if (!existingRaw) {
      throw new Error(`Appointment "${appointmentId}" not found.`);
    }

    const updated: AppointmentRecord = AppointmentRecordSchema.parse({
      ...AppointmentRecordSchema.parse(existingRaw),
      status,
      updatedAt: nowIso,
    });

    await this.space.putAppJson('appointments', appointmentId, updated, 'private');
    await this.syncPublicBusySlots();
    return updated;
  }

  public async syncPublicBusySlots(): Promise<void> {
    const storefront = await this.getStorefront();
    if (!storefront) {
      return;
    }

    const appointments = await this.listAppointments();
    const busySlots = appointments
      .filter((a) => a.status === 'approved')
      .map((a) => ({
        start: a.start,
        durationMinutes: a.durationMinutes,
      }));

    await this.saveStorefront({
      ...storefront,
      busySlots,
    });
  }

  public async exportAndClearCompleted(beforeIso?: string): Promise<ExportAndClearResult> {
    const metricsBefore = await this.space.store.getStorageMetrics();
    const all = await this.listAppointments();

    const toClear = all.filter((record) => {
      if (record.status !== 'completed' && record.status !== 'declined') {
        return false;
      }
      if (beforeIso && record.start > beforeIso) {
        return false;
      }
      return true;
    });

    for (const record of toClear) {
      await this.space.deleteAppRecord('appointments', record.id);
    }

    await this.syncPublicBusySlots();
    const metricsAfter = await this.space.store.getStorageMetrics();

    return {
      clearedCount: toClear.length,
      exportJson: JSON.stringify(toClear, null, 2),
      exportCsv: appointmentsToCsv(toClear),
      logicalBytesBefore: metricsBefore.logicalBytes,
      logicalBytesAfter: metricsAfter.logicalBytes,
    };
  }

  public async exportAndClearReadMessages(): Promise<ExportAndClearResult> {
    const metricsBefore = await this.space.store.getStorageMetrics();
    const all = await this.listMessages();
    const toClear = all.filter((msg) => msg.read);

    for (const msg of toClear) {
      await this.space.deleteAppRecord('contact', msg.id);
    }

    const metricsAfter = await this.space.store.getStorageMetrics();
    const header = ['id', 'fromName', 'contact', 'message', 'createdAt'].join(',');
    const rows = toClear.map((m) =>
      [m.id, m.fromName, m.contact, m.message, m.createdAt].map(escapeCsvCell).join(','),
    );

    return {
      clearedCount: toClear.length,
      exportJson: JSON.stringify(toClear, null, 2),
      exportCsv: [header, ...rows].join('\n'),
      logicalBytesBefore: metricsBefore.logicalBytes,
      logicalBytesAfter: metricsAfter.logicalBytes,
    };
  }
}

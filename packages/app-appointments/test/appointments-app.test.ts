import {
  createMemoryTransportPair,
  SpaceClient,
  WillowSpaceStore,
} from '@molecular/core';
import {
  bytesToUtf8,
  generateEd25519KeyPair,
  generateX25519KeyPair,
  sealDropBoxEnvelope,
  toBase64Url,
} from '@molecular/protocol';
import { describe, expect, it } from 'vitest';

import {
  AppointmentsApp,
  BOOKING_REQUEST_SCHEMA_URI,
  CONTACT_MESSAGE_SCHEMA_URI,
} from '../src/appointments-app.js';

describe('@molecular/app-appointments — Phase 1 Storefront & Booking E2E', () => {
  it('runs the complete sovereign storefront, HPKE drop-box, blind sync, and export-and-clear loop', async () => {
    const spaceKey = generateEd25519KeyPair();
    const ownerSign = generateEd25519KeyPair();
    const ownerX25519 = generateX25519KeyPair();
    const dropboxKey = generateX25519KeyPair();

    const ownerStore = new WillowSpaceStore({ spaceDid: spaceKey.did, defaultSigner: ownerSign });
    const ownerSpace = await SpaceClient.createSpace({
      store: ownerStore,
      spaceKeyPair: spaceKey,
      initialSteward: ownerSign,
      initialStewardX25519: ownerX25519,
      dropboxKeyPair: dropboxKey,
      initialApps: [
        {
          appId: 'storefront',
          schemaUri: 'https://molecular.spec/apps/storefront/site.v1.schema.json',
          visibility: ['public-read'],
          allowedRoles: ['steward'],
        },
        {
          appId: 'appointments',
          schemaUri: BOOKING_REQUEST_SCHEMA_URI,
          visibility: ['private', 'public-dropbox'],
          allowedRoles: ['steward', 'member'],
        },
      ],
    });

    const app = new AppointmentsApp(ownerSpace);

    await app.saveStorefront({
      version: 1,
      spaceDid: spaceKey.did,
      dropboxPubKey: toBase64Url(dropboxKey.publicKey),
      profile: {
        name: 'Clínica Dental Pérez',
        tagline: 'Odontología preventiva',
        locale: 'es-GT',
        timezone: 'America/Guatemala',
      },
      services: [
        {
          id: 'svc-checkup',
          name: 'Consulta General',
          durationMinutes: 30,
          price: { amount: 25, currency: 'USD' },
        },
      ],
      openingHours: [{ dayOfWeek: ['Mon', 'Tue', 'Wed'], opens: '09:00', closes: '17:00' }],
      busySlots: [],
      contactEnabled: true,
    });

    const bookingEnvelope = await sealDropBoxEnvelope({
      spaceDid: spaceKey.did,
      recipientX25519PublicKey: dropboxKey.publicKey,
      payload: {
        appId: 'appointments',
        schema: BOOKING_REQUEST_SCHEMA_URI,
        senderDid: null,
        body: {
          serviceId: 'svc-checkup',
          requestedStart: '2026-12-05T15:00:00.000Z',
          durationMinutes: 30,
          customerName: 'Ana López',
          contact: 'ana@example.com',
          notes: 'Primera consulta',
        },
      },
    });

    const contactEnvelope = await sealDropBoxEnvelope({
      spaceDid: spaceKey.did,
      recipientX25519PublicKey: dropboxKey.publicKey,
      payload: {
        appId: 'contact',
        schema: CONTACT_MESSAGE_SCHEMA_URI,
        senderDid: null,
        body: {
          fromName: 'Carlos Ruiz',
          contact: '+502 5555-1234',
          message: '¿Atienden sábados?',
        },
      },
    });

    const bookingIngested = await app.ingestDropBoxPayload(
      await ownerSpace.openDropBox(bookingEnvelope),
    );
    expect(bookingIngested.kind).toBe('appointment');

    const contactIngested = await app.ingestDropBoxPayload(
      await ownerSpace.openDropBox(contactEnvelope),
    );
    expect(contactIngested.kind).toBe('contact');

    const rawAptEntries = await ownerStore.list({ prefix: '/apps/appointments' });
    expect(rawAptEntries).toHaveLength(1);
    expect(bytesToUtf8(rawAptEntries[0]!.bytes)).not.toContain('Ana López');

    await app.updateAppointmentStatus(bookingIngested.record.id, 'approved');
    const updatedSite = await app.getStorefront();
    expect(updatedSite?.busySlots).toEqual([
      { start: '2026-12-05T15:00:00.000Z', durationMinutes: 30 },
    ]);
    expect(JSON.stringify(updatedSite)).not.toContain('Ana López');

    const blindSeeder = new WillowSpaceStore({ spaceDid: spaceKey.did });
    const [t1, t2] = createMemoryTransportPair();
    await Promise.all([ownerStore.sync(t1), blindSeeder.sync(t2)]);

    const freshDeviceStore = new WillowSpaceStore({
      spaceDid: spaceKey.did,
      defaultSigner: ownerSign,
    });
    const [t3, t4] = createMemoryTransportPair();
    await Promise.all([freshDeviceStore.sync(t3), blindSeeder.sync(t4)]);

    const recoveredApp = new AppointmentsApp(
      new SpaceClient({
        store: freshDeviceStore,
        actor: ownerSign,
        actorX25519: ownerX25519,
        dropboxKeyPair: dropboxKey,
      }),
    );

    const recoveredApts = await recoveredApp.listAppointments();
    expect(recoveredApts).toHaveLength(1);
    expect(recoveredApts[0]!.customerName).toBe('Ana López');

    await recoveredApp.updateAppointmentStatus(bookingIngested.record.id, 'completed');
    const cleared = await recoveredApp.exportAndClearCompleted();
    expect(cleared.clearedCount).toBe(1);
    expect(cleared.exportCsv).toContain('Ana López');
    expect(cleared.logicalBytesAfter).toBeLessThan(cleared.logicalBytesBefore);
  });
});

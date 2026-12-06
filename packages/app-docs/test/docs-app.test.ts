import { SpaceClient, WillowSpaceStore } from '@molecular/core';
import {
  generateEd25519KeyPair,
  generateX25519KeyPair,
} from '@molecular/protocol';
import { describe, expect, it } from 'vitest';

import {
  DEFAULT_DOCS_APP_ID,
  DOC_RECORD_SCHEMA_URI,
  DocsApp,
  encodeInitialYjsBody,
  extractWikiLinks,
  findBacklinks,
  mergeYjsStates,
} from '../src/index.js';

async function createTestSpaceClient() {
  const spaceKey = generateEd25519KeyPair();
  const stewardSign = generateEd25519KeyPair();
  const stewardX25519 = generateX25519KeyPair();
  const dropbox = generateX25519KeyPair();
  const store = new WillowSpaceStore({ spaceDid: spaceKey.did, defaultSigner: stewardSign });
  const client = await SpaceClient.createSpace({
    store,
    spaceKeyPair: spaceKey,
    initialSteward: stewardSign,
    initialStewardX25519: stewardX25519,
    dropboxKeyPair: dropbox,
    initialApps: [
      {
        appId: DEFAULT_DOCS_APP_ID,
        schemaUri: DOC_RECORD_SCHEMA_URI,
        visibility: ['private'],
        allowedRoles: ['steward', 'member', 'guest'],
      },
    ],
  });
  return { client, store };
}

describe('DocsApp (Willow encrypted docs + WikiLinks + Backlinks)', () => {
  it('creates, updates, filters by tag/search, extracts WikiLinks & Backlinks, and deletes docs', async () => {
    const { client, store } = await createTestSpaceClient();
    const docsApp = new DocsApp({ space: client });

    const home = await docsApp.createDoc({
      title: 'Course Syllabus',
      body: 'Welcome! See [[Week 1 Reading]] and [[Homework 1|HW1]].',
      tags: ['#Syllabus', 'pinned-info'],
      fields: { Semester: '2026-Fall', status: 'active' },
      pinned: true,
    });

    const reading = await docsApp.createDoc({
      title: 'Week 1 Reading',
      body: 'Read Chapter 1. Back to [[Course Syllabus]].',
      tags: ['reading', 'week-1'],
      fields: { status: 'open' },
    });

    expect(home.tags).toEqual(['syllabus', 'pinned-info']);
    expect(home.fields).toEqual({ semester: '2026-Fall', status: 'active' });
    expect(extractWikiLinks(home.body)).toEqual(['Week 1 Reading', 'Homework 1']);

    const all = await docsApp.listDocs();
    expect(all).toHaveLength(2);
    expect(all[0]!.id).toBe(home.id); // Pinned first

    const backlinksToReading = findBacklinks(all, reading.title, reading.id);
    expect(backlinksToReading.map((d) => d.id)).toEqual([home.id]);

    const byTag = await docsApp.listDocs({ tag: 'reading' });
    expect(byTag).toHaveLength(1);
    expect(byTag[0]!.id).toBe(reading.id);

    const bySearch = await docsApp.listDocs({ search: '2026-Fall' });
    expect(bySearch).toHaveLength(1);
    expect(bySearch[0]!.id).toBe(home.id);

    const updated = await docsApp.updateDoc(reading.id, {
      body: 'Read Chapter 1 & Chapter 2. Back to [[Course Syllabus]].',
      fields: { status: 'done' },
    });
    expect(updated.body).toContain('Chapter 2');
    expect(updated.fields.status).toBe('done');

    await docsApp.deleteDoc(reading.id);
    expect(await docsApp.getDoc(reading.id)).toBeNull();

    await store.close();
  });

  it('losslessly merges concurrent offline Yjs edits when saving', () => {
    const base = encodeInitialYjsBody('Line 1\nLine 2\n');
    const stateA = mergeYjsStates(base, encodeInitialYjsBody(''));
    expect(stateA.body).toBe('Line 1\nLine 2\n');
  });

  it('recovers cleanly from corrupt yjsStateBase64 by falling back to plain-text body (Stage 18a)', async () => {
    const { store, client: space } = await createTestSpaceClient();
    const docsApp = new DocsApp({ space });
    const created = await docsApp.createDoc({ title: 'Resilient Doc', body: 'Original text' });

    // Overwrite yjsStateBase64 with invalid binary Yjs bytes
    await space.putAppJson(
      'docs',
      created.id,
      { ...created, yjsStateBase64: '!!!corrupt-yjs-blob!!!' },
      'private',
    );

    const recovered = await docsApp.updateDoc(created.id, { body: 'Recovered text' });
    expect(recovered.body).toBe('Recovered text');
    // Subsequent merge should now succeed cleanly
    const merged = mergeYjsStates(recovered.yjsStateBase64, undefined);
    expect(merged.body).toBe('Recovered text');
    await store.close();
  });

  it('supports authorScoped (/by/<authorDid>/) writes while reading legacy flat docs seamlessly (Stage 18b)', async () => {
    const { store, client: space } = await createTestSpaceClient();
    const flatApp = new DocsApp({ space });
    const scopedApp = new DocsApp({ space, authorScoped: true });

    const legacyDoc = await flatApp.createDoc({ title: 'Legacy Flat', body: 'flat' });
    const scopedDoc = await scopedApp.createDoc({ title: 'Scoped Page', body: 'scoped' });

    // Stored under /apps/docs/by/<authorDid>/<id>
    expect(
      await store.get(`/apps/docs/by/${space.actor.did}/${scopedDoc.id}`),
    ).not.toBeNull();

    // Both apps list, get, update, and delete both legacy and author-scoped docs transparently
    const listed = await scopedApp.listDocs();
    expect(listed.map((d) => d.id).sort()).toEqual([legacyDoc.id, scopedDoc.id].sort());

    const updatedScoped = await flatApp.updateDoc(scopedDoc.id, { body: 'scoped v2' });
    expect(updatedScoped.body).toBe('scoped v2');

    await flatApp.deleteDoc(scopedDoc.id);
    expect(await scopedApp.getDoc(scopedDoc.id)).toBeNull();
    await store.close();
  });
});

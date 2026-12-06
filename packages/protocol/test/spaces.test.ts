import { describe, expect, it } from 'vitest';

import { generateEd25519KeyPair, generateX25519KeyPair } from '../src/identity/derivation.js';
import {
  buildGroupMemberCapabilities,
  isPathCoveredByCapabilities,
  issueCapabilityToken,
  roleToCapabilities,
  verifyCapabilityChain,
} from '../src/spaces/capabilities.js';
import {
  checkSpaceDataWrite,
  hashControlEvent,
  isWriteBlockedByLock,
  replayControlLog,
  signControlEvent,
} from '../src/spaces/control-log.js';
import {
  decryptAppRecord,
  encryptAppRecord,
  generateEpochKey,
  unwrapEpochKey,
  wrapEpochKeyForRecipient,
} from '../src/spaces/epoch-crypto.js';
import { toBase64Url, utf8ToBytes } from '../src/utils/bytes.js';

describe('Spec 02 — Spaces, Roles & Capabilities', () => {
  it('verifies attenuated UCAN delegation chains and rejects escalation or expiration', () => {
    const spaceKey = generateEd25519KeyPair();
    const steward = generateEd25519KeyPair();
    const receptionist = generateEd25519KeyPair();
    const now = Date.now();

    const stewardToken = issueCapabilityToken({
      issuer: spaceKey,
      audienceDid: steward.did,
      spaceDid: spaceKey.did,
      caps: roleToCapabilities('steward'),
      exp: now + 60_000,
    });

    // Steward delegates narrower appointments read/write to receptionist
    const receptionistToken = issueCapabilityToken({
      issuer: steward,
      audienceDid: receptionist.did,
      spaceDid: spaceKey.did,
      caps: roleToCapabilities('member', { appIds: ['appointments'] }),
      exp: now + 30_000,
      prf: [stewardToken],
    });

    expect(
      verifyCapabilityChain(receptionistToken, {
        expectedSpaceDid: spaceKey.did,
        nowMs: now + 1_000,
      }),
    ).toEqual({ valid: true });

    // Expired token must fail immediately
    expect(
      verifyCapabilityChain(receptionistToken, {
        expectedSpaceDid: spaceKey.did,
        nowMs: now + 31_000,
      }).valid,
    ).toBe(false);

    // Revoked steward invalidates delegated child token
    expect(
      verifyCapabilityChain(receptionistToken, {
        expectedSpaceDid: spaceKey.did,
        revokedDids: new Set([steward.did]),
        nowMs: now + 1_000,
      }).valid,
    ).toBe(false);

    // Escalation attempt by receptionist (granting space/govern) must fail
    const rogue = generateEd25519KeyPair();
    const escalated = issueCapabilityToken({
      issuer: receptionist,
      audienceDid: rogue.did,
      spaceDid: spaceKey.did,
      caps: [{ with: 'space', can: 'space/govern' }],
      exp: now + 10_000,
      prf: [receptionistToken],
    });

    expect(
      verifyCapabilityChain(escalated, {
        expectedSpaceDid: spaceKey.did,
        nowMs: now + 1_000,
      }).valid,
    ).toBe(false);
  });

  it('replays a Space Control Log across custodial revocation and 2-of-2 quorum governance', async () => {
    const spaceKey = generateEd25519KeyPair();
    const owner = generateEd25519KeyPair();
    const coSteward = generateEd25519KeyPair();
    const custodial = generateEd25519KeyPair();
    const dropboxKey = generateX25519KeyPair();

    const ev0 = signControlEvent(
      {
        type: 'molecular/control/space.genesis/v1',
        spaceDid: spaceKey.did,
        seq: 0,
        prev: [],
        timestamp: '2026-11-28T19:00:00.000Z',
        payload: {
          stewards: [owner.did],
          dropboxPubKey: toBase64Url(dropboxKey.publicKey),
          quorumThreshold: 1,
        },
      },
      [spaceKey],
    );

    const ev1 = signControlEvent(
      {
        type: 'molecular/control/member.add/v1',
        spaceDid: spaceKey.did,
        seq: 1,
        prev: [await hashControlEvent(ev0)],
        timestamp: '2026-11-28T19:01:00.000Z',
        payload: {
          targetDid: custodial.did,
          role: 'member',
          kind: 'custodial',
          allowedApps: ['storefront', 'appointments'],
        },
      },
      [owner],
    );

    // Progressive self-custody: revoke custodial shim and rotate epoch key
    const ev2 = signControlEvent(
      {
        type: 'molecular/control/member.revoke/v1',
        spaceDid: spaceKey.did,
        seq: 2,
        prev: [await hashControlEvent(ev1)],
        timestamp: '2026-11-28T19:02:00.000Z',
        payload: {
          targetDid: custodial.did,
          reason: 'self-custody-upgrade',
        },
      },
      [owner],
    );

    const ev3 = signControlEvent(
      {
        type: 'molecular/control/member.add/v1',
        spaceDid: spaceKey.did,
        seq: 3,
        prev: [await hashControlEvent(ev2)],
        timestamp: '2026-11-28T19:03:00.000Z',
        payload: {
          targetDid: coSteward.did,
          role: 'steward',
          kind: 'persona',
        },
      },
      [owner],
    );

    // Upgrade quorum to 2-of-2 stewards
    const ev4 = signControlEvent(
      {
        type: 'molecular/control/policy.update/v1',
        spaceDid: spaceKey.did,
        seq: 4,
        prev: [await hashControlEvent(ev3)],
        timestamp: '2026-11-28T19:04:00.000Z',
        payload: { quorumThreshold: 2 },
      },
      [owner],
    );

    const ev4Hash = await hashControlEvent(ev4);

    // Single-steward app install must now fail under 2-of-2 quorum
    const ev5SingleSig = signControlEvent(
      {
        type: 'molecular/control/app.install/v1',
        spaceDid: spaceKey.did,
        seq: 5,
        prev: [ev4Hash],
        timestamp: '2026-11-28T19:05:00.000Z',
        payload: {
          appId: 'appointments',
          schemaUri: 'https://molecular.spec/apps/appointments/v1',
          visibility: ['private', 'public-dropbox'],
          allowedRoles: ['steward', 'member'],
        },
      },
      [owner],
    );

    await expect(replayControlLog([ev0, ev1, ev2, ev3, ev4, ev5SingleSig])).rejects.toThrow(
      /Insufficient valid steward signatures/,
    );

    // Co-signed by both stewards succeeds
    const ev5Quorum = signControlEvent(
      {
        type: 'molecular/control/app.install/v1',
        spaceDid: spaceKey.did,
        seq: 5,
        prev: [ev4Hash],
        timestamp: '2026-11-28T19:05:00.000Z',
        payload: {
          appId: 'appointments',
          schemaUri: 'https://molecular.spec/apps/appointments/v1',
          visibility: ['private', 'public-dropbox'],
          allowedRoles: ['steward', 'member'],
        },
      },
      [owner, coSteward],
    );

    const state = await replayControlLog([ev0, ev1, ev2, ev3, ev4, ev5Quorum]);
    expect(state.quorumThreshold).toBe(2);
    expect(state.revokedDids.has(custodial.did)).toBe(true);
    expect(state.members.has(custodial.did)).toBe(false);
    expect(state.apps.has('appointments')).toBe(true);
  });

  it('wraps epoch keys via X25519 and encrypts/decrypts private app records', async () => {
    const spaceKey = generateEd25519KeyPair();
    const memberX25519 = generateX25519KeyPair();
    const epochKey = generateEpochKey();

    const wrapped = await wrapEpochKeyForRecipient(epochKey, memberX25519.publicKey, spaceKey.did, 1);
    const unwrapped = await unwrapEpochKey(wrapped, memberX25519.privateKey, spaceKey.did, 1);
    expect(unwrapped).toEqual(epochKey);

    const ctx = { spaceDid: spaceKey.did, appId: 'appointments', epochId: 1 };
    const plaintext = utf8ToBytes(JSON.stringify({ customer: 'Ana', slot: '2026-12-01T15:00Z' }));
    const encrypted = await encryptAppRecord(plaintext, unwrapped, ctx);
    const decrypted = await decryptAppRecord(encrypted, unwrapped, ctx);
    expect(decrypted).toEqual(plaintext);
  });

  it('builds narrowed readApps and publishApps capabilities for scoped collaborators (Stage 17a)', () => {
    const member = generateEd25519KeyPair();

    // Default behavior (readApps omitted) preserves app:* read
    const defaultCaps = buildGroupMemberCapabilities({
      role: 'member',
      memberDid: member.did,
      writeApps: ['group-feed'],
    });
    expect(isPathCoveredByCapabilities('/apps/files/item-1', defaultCaps, 'app/read')).toBe(true);
    expect(isPathCoveredByCapabilities('/apps/group-feed/post-1', defaultCaps, 'app/write')).toBe(
      true,
    );
    expect(isPathCoveredByCapabilities('/apps/storefront/site.json', defaultCaps, 'app/publish')).toBe(
      false,
    );

    // Narrowed Site Editor collaborator: storefront + feed only (no inbox/files/discussion)
    const siteEditorCaps = buildGroupMemberCapabilities({
      role: 'member',
      memberDid: member.did,
      readApps: ['storefront', 'feed'],
      publishApps: ['storefront', 'feed'],
    });
    expect(isPathCoveredByCapabilities('/apps/storefront/site.json', siteEditorCaps, 'app/read')).toBe(
      true,
    );
    expect(
      isPathCoveredByCapabilities('/apps/storefront/site.json', siteEditorCaps, 'app/write'),
    ).toBe(true);
    expect(
      isPathCoveredByCapabilities('/apps/storefront/site.json', siteEditorCaps, 'app/publish'),
    ).toBe(true);
    expect(isPathCoveredByCapabilities('/apps/feed/post-1', siteEditorCaps, 'app/publish')).toBe(
      true,
    );
    expect(isPathCoveredByCapabilities('/apps/catalog/enabled-apps', siteEditorCaps, 'app/read')).toBe(
      true,
    );
    expect(isPathCoveredByCapabilities('/apps/inbox/msg-1', siteEditorCaps, 'app/read')).toBe(
      false,
    );
    expect(isPathCoveredByCapabilities('/apps/files/doc.pdf', siteEditorCaps, 'app/read')).toBe(
      false,
    );
    expect(isPathCoveredByCapabilities('/apps/group-feed/msg-1', siteEditorCaps, 'app/write')).toBe(
      false,
    );
  });

  it('enforces asymmetric 1-of-N emergency freeze and M-of-N unfreeze via space.lock (Stage 18c)', async () => {
    const spaceKey = generateEd25519KeyPair();
    const stewardA = generateEd25519KeyPair();
    const stewardB = generateEd25519KeyPair();
    const member = generateEd25519KeyPair();
    const dropbox = generateX25519KeyPair();

    const ev0 = signControlEvent(
      {
        type: 'molecular/control/space.genesis/v1',
        spaceDid: spaceKey.did,
        seq: 0,
        prev: [],
        timestamp: '2026-12-04T10:00:00.000Z',
        payload: {
          stewards: [stewardA.did, stewardB.did],
          dropboxPubKey: toBase64Url(dropbox.publicKey),
          quorumThreshold: 2,
        },
      },
      [spaceKey],
    );
    const ev0Hash = await hashControlEvent(ev0);

    const ev1 = signControlEvent(
      {
        type: 'molecular/control/member.add/v1',
        spaceDid: spaceKey.did,
        seq: 1,
        prev: [ev0Hash],
        timestamp: '2026-12-04T10:01:00.000Z',
        payload: { targetDid: member.did, role: 'member', kind: 'persona' },
      },
      [stewardA, stewardB],
    );
    const ev1Hash = await hashControlEvent(ev1);

    // 1-of-2 Steward can immediately freeze the Space in an emergency
    const ev2Lock = signControlEvent(
      {
        type: 'molecular/control/space.lock/v1',
        spaceDid: spaceKey.did,
        seq: 2,
        prev: [ev1Hash],
        timestamp: '2026-12-04T10:02:00.000Z',
        payload: {
          mode: 'steward-only',
          lockedApps: ['storefront', 'docs'],
          reason: 'Suspected compromised contributor',
        },
      },
      [stewardA],
    );
    const ev2Hash = await hashControlEvent(ev2Lock);

    const lockedState = await replayControlLog([ev0, ev1, ev2Lock]);
    expect(lockedState.lock.mode).toBe('steward-only');
    expect(lockedState.lock.lockedApps).toEqual(['storefront', 'docs']);
    expect(lockedState.lock.lockedBy).toBe(stewardA.did);

    // Member blocked on locked apps, allowed on unlocked apps; Steward still allowed in steward-only mode
    expect(isWriteBlockedByLock(lockedState, member.did, '/apps/storefront/site.json')).toBe(true);
    expect(isWriteBlockedByLock(lockedState, member.did, '/apps/docs/page-1')).toBe(true);
    expect(isWriteBlockedByLock(lockedState, member.did, '/apps/group-feed/msg-1')).toBe(false);
    expect(isWriteBlockedByLock(lockedState, stewardA.did, '/apps/storefront/site.json')).toBe(false);
    expect(isWriteBlockedByLock(lockedState, member.did, '/_meta/control/00000003')).toBe(false);

    // Non-steward cannot lock
    const ev2RogueLock = signControlEvent(
      {
        type: 'molecular/control/space.lock/v1',
        spaceDid: spaceKey.did,
        seq: 2,
        prev: [ev1Hash],
        timestamp: '2026-12-04T10:02:00.000Z',
        payload: { mode: 'frozen' },
      },
      [member],
    );
    await expect(replayControlLog([ev0, ev1, ev2RogueLock])).rejects.toThrow(
      /Insufficient valid steward signatures/,
    );

    // Unlocking with only 1-of-2 Stewards fails (requires M-of-N quorumThreshold = 2)
    const ev3SingleUnlock = signControlEvent(
      {
        type: 'molecular/control/space.lock/v1',
        spaceDid: spaceKey.did,
        seq: 3,
        prev: [ev2Hash],
        timestamp: '2026-12-04T10:03:00.000Z',
        payload: { mode: 'unlocked' },
      },
      [stewardA],
    );
    await expect(replayControlLog([ev0, ev1, ev2Lock, ev3SingleUnlock])).rejects.toThrow(
      /Insufficient valid steward signatures/,
    );

    // Unlocking with 2-of-2 Stewards succeeds
    const ev3QuorumUnlock = signControlEvent(
      {
        type: 'molecular/control/space.lock/v1',
        spaceDid: spaceKey.did,
        seq: 3,
        prev: [ev2Hash],
        timestamp: '2026-12-04T10:03:00.000Z',
        payload: { mode: 'unlocked' },
      },
      [stewardA, stewardB],
    );
    const unlockedState = await replayControlLog([ev0, ev1, ev2Lock, ev3QuorumUnlock]);
    expect(unlockedState.lock.mode).toBe('unlocked');
    expect(isWriteBlockedByLock(unlockedState, member.did, '/apps/storefront/site.json')).toBe(
      false,
    );
  });

  it('prevents 1-of-N lock downgrade (frozen -> steward-only or narrowing lockedApps) and enforces guest/proposals rules (Stage 18e)', async () => {
    const spaceKey = generateEd25519KeyPair();
    const stewardA = generateEd25519KeyPair();
    const stewardB = generateEd25519KeyPair();
    const guest = generateEd25519KeyPair();
    const scopedMember = generateEd25519KeyPair();
    const dropbox = generateX25519KeyPair();

    const ev0 = signControlEvent(
      {
        type: 'molecular/control/space.genesis/v1',
        spaceDid: spaceKey.did,
        seq: 0,
        prev: [],
        timestamp: '2026-12-06T10:00:00.000Z',
        payload: {
          stewards: [stewardA.did, stewardB.did],
          dropboxPubKey: toBase64Url(dropbox.publicKey),
          quorumThreshold: 2,
        },
      },
      [spaceKey],
    );
    const ev0Hash = await hashControlEvent(ev0);

    const ev1 = signControlEvent(
      {
        type: 'molecular/control/member.add/v1',
        spaceDid: spaceKey.did,
        seq: 1,
        prev: [ev0Hash],
        timestamp: '2026-12-06T10:01:00.000Z',
        payload: { targetDid: guest.did, role: 'guest', kind: 'persona' },
      },
      [stewardA, stewardB],
    );
    const ev1Hash = await hashControlEvent(ev1);

    const ev2 = signControlEvent(
      {
        type: 'molecular/control/member.add/v1',
        spaceDid: spaceKey.did,
        seq: 2,
        prev: [ev1Hash],
        timestamp: '2026-12-06T10:02:00.000Z',
        payload: {
          targetDid: scopedMember.did,
          role: 'member',
          kind: 'persona',
          allowedApps: ['group-feed', 'proposals'],
        },
      },
      [stewardA, stewardB],
    );
    const ev2Hash = await hashControlEvent(ev2);

    const baseState = await replayControlLog([ev0, ev1, ev2]);
    // Guest cannot write anywhere
    expect(checkSpaceDataWrite(baseState, guest.did, '/apps/group-feed/p1').allowed).toBe(false);
    // Scoped member can write to allowedApp, blocked from disallowed app, blocked from flat governance proposals
    expect(checkSpaceDataWrite(baseState, scopedMember.did, '/apps/group-feed/p1').allowed).toBe(true);
    expect(checkSpaceDataWrite(baseState, scopedMember.did, '/apps/docs/d1').allowed).toBe(false);
    expect(checkSpaceDataWrite(baseState, scopedMember.did, '/apps/proposals/prop-1').allowed).toBe(false);
    expect(
      checkSpaceDataWrite(baseState, scopedMember.did, `/apps/proposals/by/${scopedMember.did}/draft-1`).allowed,
    ).toBe(true);
    expect(checkSpaceDataWrite(baseState, stewardA.did, '/apps/proposals/prop-1').allowed).toBe(true);

    // 1-of-2 Steward freezes Space-wide
    const ev3Freeze = signControlEvent(
      {
        type: 'molecular/control/space.lock/v1',
        spaceDid: spaceKey.did,
        seq: 3,
        prev: [ev2Hash],
        timestamp: '2026-12-06T10:03:00.000Z',
        payload: { mode: 'frozen' },
      },
      [stewardA],
    );
    const ev3Hash = await hashControlEvent(ev3Freeze);

    // 1-of-2 compromised Steward B tries to downgrade frozen -> steward-only: MUST FAIL
    const ev4DowngradeMode = signControlEvent(
      {
        type: 'molecular/control/space.lock/v1',
        spaceDid: spaceKey.did,
        seq: 4,
        prev: [ev3Hash],
        timestamp: '2026-12-06T10:04:00.000Z',
        payload: { mode: 'steward-only' },
      },
      [stewardB],
    );
    await expect(replayControlLog([ev0, ev1, ev2, ev3Freeze, ev4DowngradeMode])).rejects.toThrow(
      /Insufficient valid steward signatures/,
    );

    // 1-of-2 compromised Steward B tries to narrow Space-wide frozen lock to lockedApps:['chess']: MUST FAIL
    const ev4NarrowScope = signControlEvent(
      {
        type: 'molecular/control/space.lock/v1',
        spaceDid: spaceKey.did,
        seq: 4,
        prev: [ev3Hash],
        timestamp: '2026-12-06T10:04:00.000Z',
        payload: { mode: 'frozen', lockedApps: ['chess'] },
      },
      [stewardB],
    );
    await expect(replayControlLog([ev0, ev1, ev2, ev3Freeze, ev4NarrowScope])).rejects.toThrow(
      /Insufficient valid steward signatures/,
    );
  });
});

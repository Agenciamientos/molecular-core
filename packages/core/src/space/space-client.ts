import {
  type AppVisibility,
  bytesToUtf8,
  type ControlEvent,
  ControlEventSchema,
  countValidStorefrontDraftApprovals,
  decryptAppRecord,
  type DropBoxEnvelope,
  type DropBoxInnerPayload,
  type Ed25519KeyPair,
  encryptAppRecord,
  type EncryptedAppRecord,
  EncryptedAppRecordSchema,
  generateEpochKey,
  type GovernanceProposal,
  GovernanceProposalSchema,
  isAuthorScopedPathViolation,
  isWriteBlockedByLock,
  type MaterializedSpaceState,
  openDropBoxEnvelope,
  PROPOSALS_APP_ID,
  type ProposalStatus,
  replayControlLog,
  signControlEvent,
  signStorefrontDraftApproval,
  type SiteDocument,
  SiteDocumentSchema,
  type SpaceProposal,
  SpaceProposalSchema,
  type SpaceRole,
  type SpaceStore,
  type StorefrontDraftProposal,
  StorefrontDraftProposalSchema,
  toBase64Url,
  type UnsignedControlEvent,
  type UnsignedGovernanceControlEvent,
  unwrapEpochKey,
  utf8ToBytes,
  wrapEpochKeyForRecipient,
  WrappedEpochKeySchema,
  type X25519KeyPair,
} from '@molecular/protocol';

const CONTROL_LOG_PREFIX = '/_meta/control';

function controlEventPath(seq: number): string {
  return `${CONTROL_LOG_PREFIX}/${String(seq).padStart(8, '0')}`;
}

function appRecordPath(appId: string, recordId: string): string {
  return `/apps/${appId}/${recordId}`;
}

export class EpochKeyUnavailableError extends Error {
  public readonly epochId: number;

  constructor(message: string, epochId: number) {
    super(message);
    this.name = 'EpochKeyUnavailableError';
    this.epochId = epochId;
  }
}

export interface CorruptAppEntryInfo {
  appId: string;
  recordId: string;
  error: unknown;
}

export interface SpaceClientOptions {
  store: SpaceStore;
  /** Active local actor (Persona or Device) signing entries and reading wrapped epoch keys. */
  actor: Ed25519KeyPair;
  actorX25519?: X25519KeyPair;
  /** Optional Space Drop-Box private key (held by roles with `dropbox/decrypt`). */
  dropboxKeyPair?: X25519KeyPair;
  /** Optional pre-unlocked historical epoch keys (e.g., handed off when authorizing a device). */
  preloadedEpochKeys?: Record<number, Uint8Array>;
  /**
   * Optional diagnostic callback invoked when `listAppJson()` skips a corrupt, malformed,
   * or undecryptable entry (isolating poison-pill records instead of crashing the entire list).
   */
  onCorruptEntry?: (info: CorruptAppEntryInfo) => void;
}

export interface EpochKeyRecipient {
  did: string;
  x25519PublicKey: Uint8Array;
}

export interface AuthorizeDeviceOptions {
  deviceDid: string;
  deviceX25519PublicKey: Uint8Array;
  role?: SpaceRole;
  /** All active recipients (including steward & authorized devices) who should receive the new epoch key. */
  recipients: EpochKeyRecipient[];
  signers?: Ed25519KeyPair[];
  nowIso?: string;
}

export interface RevokeDeviceOptions {
  targetDid: string;
  reason?: string;
  /** Remaining active recipients (excluding targetDid) who should receive the rotated epoch key. */
  remainingRecipients: EpochKeyRecipient[];
  signers?: Ed25519KeyPair[];
  nowIso?: string;
}

export interface AddMemberOptions {
  targetDid: string;
  targetX25519PublicKey: Uint8Array;
  role: SpaceRole;
  kind?: 'persona' | 'device' | 'custodial' | 'app';
  allowedApps?: string[];
  appLabel?: string;
  appOrigin?: string;
  /** Existing active recipients who should also receive the rotated epoch key. */
  recipients: EpochKeyRecipient[];
  signers?: Ed25519KeyPair[];
  nowIso?: string;
}

export interface BatchMemberEntry {
  targetDid: string;
  targetX25519PublicKey: Uint8Array;
  role: SpaceRole;
  kind?: 'persona' | 'device' | 'app';
  allowedApps?: string[];
  appLabel?: string;
  appOrigin?: string;
}

export interface AddMembersBatchOptions {
  members: BatchMemberEntry[];
  /** Existing active recipients who should also receive the single rotated epoch key. */
  recipients: EpochKeyRecipient[];
  signers?: Ed25519KeyPair[];
  nowIso?: string;
}

export interface RevokeMemberOptions {
  targetDid: string;
  reason?: string;
  /** Remaining active recipients (excluding targetDid) who should receive the rotated epoch key. */
  remainingRecipients: EpochKeyRecipient[];
  signers?: Ed25519KeyPair[];
  nowIso?: string;
}

export interface InitialAppSpec {
  appId: string;
  schemaUri: string;
  visibility: AppVisibility[];
  allowedRoles: SpaceRole[];
}

export interface CreateSpaceOptions {
  store: SpaceStore;
  spaceKeyPair: Ed25519KeyPair;
  initialSteward: Ed25519KeyPair;
  initialStewardX25519: X25519KeyPair;
  dropboxKeyPair: X25519KeyPair;
  initialApps?: InitialAppSpec[];
  nowIso?: string;
}

/**
 * Engine-agnostic Space controller orchestrating Control Log governance,
 * epoch symmetric encryption for private apps, and HPKE Drop-Box decryption.
 */
export class SpaceClient {
  public readonly store: SpaceStore;
  public readonly actor: Ed25519KeyPair;

  private readonly actorX25519?: X25519KeyPair;
  private readonly dropboxKeyPair?: X25519KeyPair;
  private readonly onCorruptEntry?: (info: CorruptAppEntryInfo) => void;
  private readonly epochKeyCache = new Map<number, Uint8Array>();

  constructor(options: SpaceClientOptions) {
    this.store = options.store;
    this.actor = options.actor;
    this.actorX25519 = options.actorX25519;
    this.dropboxKeyPair = options.dropboxKeyPair;
    this.onCorruptEntry = options.onCorruptEntry;
    if (options.preloadedEpochKeys) {
      for (const [epochKeyId, rawKey] of Object.entries(options.preloadedEpochKeys)) {
        const parsedId = Number(epochKeyId);
        if (Number.isInteger(parsedId) && parsedId >= 1 && rawKey.length === 32) {
          this.epochKeyCache.set(parsedId, rawKey);
        }
      }
    }
  }

  public get spaceDid(): string {
    return this.store.spaceDid;
  }

  /**
   * Initializes a brand-new Space with genesis, initial apps, and Epoch 1 encryption key.
   */
  public static async createSpace(options: CreateSpaceOptions): Promise<SpaceClient> {
    if (options.store.spaceDid !== options.spaceKeyPair.did) {
      throw new Error('store.spaceDid must match spaceKeyPair.did.');
    }

    const timestamp = options.nowIso ?? new Date().toISOString();
    const client = new SpaceClient({
      store: options.store,
      actor: options.initialSteward,
      actorX25519: options.initialStewardX25519,
      dropboxKeyPair: options.dropboxKeyPair,
    });

    // 1. Write space.genesis (seq 0) signed by spaceKeyPair
    const genesis = signControlEvent(
      {
        type: 'molecular/control/space.genesis/v1',
        spaceDid: options.spaceKeyPair.did,
        seq: 0,
        prev: [],
        timestamp,
        payload: {
          stewards: [options.initialSteward.did],
          dropboxPubKey: toBase64Url(options.dropboxKeyPair.publicKey),
          quorumThreshold: 1,
        },
      },
      [options.spaceKeyPair],
    );

    // Temporarily write genesis under spaceKeyPair if store supports setDefaultSigner,
    // otherwise under initialSteward (cryptographic proof lives inside genesis.signatures).
    await options.store.put(controlEventPath(0), utf8ToBytes(JSON.stringify(genesis)), {
      authorDid: options.initialSteward.did,
    });

    // 2. Install requested apps
    for (const app of options.initialApps ?? []) {
      await client.appendControlEvent(
        {
          type: 'molecular/control/app.install/v1',
          payload: app,
          timestamp,
        },
        [options.initialSteward],
      );
    }

    // 3. Initialize Epoch 1 private encryption key wrapped to initial steward
    const epoch1Key = generateEpochKey();
    const wrapped = await wrapEpochKeyForRecipient(
      epoch1Key,
      options.initialStewardX25519.publicKey,
      options.spaceKeyPair.did,
      1,
    );

    await client.appendControlEvent(
      {
        type: 'molecular/control/key.rotate/v1',
        payload: {
          epochId: 1,
          wrappedKeys: {
            [options.initialSteward.did]: JSON.stringify(wrapped),
          },
        },
        timestamp,
      },
      [options.initialSteward],
    );

    client.epochKeyCache.set(1, epoch1Key);
    return client;
  }

  public async loadControlEvents(): Promise<ControlEvent[]> {
    const entries = await this.store.list({ prefix: CONTROL_LOG_PREFIX });
    return entries
      .map((entry) => ControlEventSchema.parse(JSON.parse(bytesToUtf8(entry.bytes))))
      .sort((a, b) => a.seq - b.seq);
  }

  public async loadState(): Promise<MaterializedSpaceState> {
    const events = await this.loadControlEvents();
    return replayControlLog(events);
  }

  public async appendControlEvent(
    eventDraft: {
      type: Exclude<ControlEvent['type'], 'molecular/control/space.genesis/v1'>;
      payload: unknown;
      timestamp?: string;
    },
    signers: Ed25519KeyPair[] = [this.actor],
  ): Promise<MaterializedSpaceState> {
    const existingEvents = await this.loadControlEvents();
    const currentState = await replayControlLog(existingEvents);
    const nextSeq = currentState.lastSeq + 1;

    const unsigned = {
      type: eventDraft.type,
      spaceDid: this.spaceDid,
      seq: nextSeq,
      prev: [currentState.lastHash],
      timestamp: eventDraft.timestamp ?? new Date().toISOString(),
      payload: eventDraft.payload,
    } as UnsignedControlEvent;

    const signed = signControlEvent(unsigned, signers);

    // Verify full replay BEFORE committing to the store
    const nextState = await replayControlLog([...existingEvents, signed]);

    await this.store.put(controlEventPath(nextSeq), utf8ToBytes(JSON.stringify(signed)), {
      authorDid: this.actor.did,
    });

    return nextState;
  }

  /**
   * Resolves (and caches) the symmetric encryption key for the given epochId by unwrapping
   * the actor's entry from the corresponding key.rotate control event.
   */
  public async getEpochKey(epochId: number): Promise<Uint8Array> {
    const cached = this.epochKeyCache.get(epochId);
    if (cached) {
      return cached;
    }
    if (!this.actorX25519) {
      throw new Error('actorX25519 private key is required to unwrap private epoch keys.');
    }

    const events = await this.loadControlEvents();
    for (const event of events) {
      if (event.type === 'molecular/control/key.rotate/v1' && event.payload.epochId === epochId) {
        const wrappedJson = event.payload.wrappedKeys[this.actor.did];
        if (!wrappedJson) {
          throw new EpochKeyUnavailableError(
            `No wrapped key for actor ${this.actor.did} in epoch ${epochId}.`,
            epochId,
          );
        }
        const wrapped = WrappedEpochKeySchema.parse(JSON.parse(wrappedJson));
        const unwrapped = await unwrapEpochKey(
          wrapped,
          this.actorX25519.privateKey,
          this.spaceDid,
          epochId,
        );
        this.epochKeyCache.set(epochId, unwrapped);
        return unwrapped;
      }
    }

    throw new EpochKeyUnavailableError(
      `Epoch ${epochId} not found in Space Control Log.`,
      epochId,
    );
  }

  /**
   * Unwraps and returns all historical & current epoch keys accessible to this actor.
   * Used when onboarding/authorizing a new device so it can read prior private records
   * without holding the user's root mnemonic or persona private key.
   */
  public async exportUnlockedEpochKeys(): Promise<Record<number, Uint8Array>> {
    const state = await this.loadState();
    const out: Record<number, Uint8Array> = {};
    for (let epochId = 1; epochId <= state.currentEpochId; epochId += 1) {
      try {
        out[epochId] = await this.getEpochKey(epochId);
      } catch {
        // Actor may not have been a member during older epochs; skip unavailable epochs.
      }
    }
    return out;
  }

  /**
   * Rotates the Space's private encryption key to `currentEpochId + 1`, wrapping the
   * fresh 32-byte key to every unique recipient in `recipients`.
   */
  public async rotateEpochKey(
    recipients: EpochKeyRecipient[],
    signers: Ed25519KeyPair[] = [this.actor],
    nowIso?: string,
  ): Promise<{ state: MaterializedSpaceState; epochId: number; epochKey: Uint8Array }> {
    if (recipients.length === 0) {
      throw new Error('At least one recipient is required to rotate epoch keys.');
    }

    const currentState = await this.loadState();
    const nextEpochId = currentState.currentEpochId + 1;
    const nextEpochKey = generateEpochKey();
    const wrappedKeys: Record<string, string> = {};

    const seen = new Set<string>();
    for (const recipient of recipients) {
      if (seen.has(recipient.did)) {
        continue;
      }
      seen.add(recipient.did);
      const wrapped = await wrapEpochKeyForRecipient(
        nextEpochKey,
        recipient.x25519PublicKey,
        this.spaceDid,
        nextEpochId,
      );
      wrappedKeys[recipient.did] = JSON.stringify(wrapped);
    }

    const nextState = await this.appendControlEvent(
      {
        type: 'molecular/control/key.rotate/v1',
        payload: {
          epochId: nextEpochId,
          wrappedKeys,
        },
        timestamp: nowIso,
      },
      signers,
    );

    this.epochKeyCache.set(nextEpochId, nextEpochKey);
    return { state: nextState, epochId: nextEpochId, epochKey: nextEpochKey };
  }

  /**
   * Authorizes a per-browser/per-device `device_did` in `/_meta/control`, rotates the
   * encryption epoch so the device receives its own wrapped key, and returns any unlocked
   * historical epoch keys so the device can decrypt prior records without root seed access.
   */
  public async authorizeDevice(options: AuthorizeDeviceOptions): Promise<{
    state: MaterializedSpaceState;
    epochId: number;
    historicalEpochKeys: Record<number, Uint8Array>;
  }> {
    const signers = options.signers ?? [this.actor];
    const timestamp = options.nowIso ?? new Date().toISOString();
    const historicalEpochKeys = await this.exportUnlockedEpochKeys();

    let state = await this.loadState();
    const existing = state.members.get(options.deviceDid);
    const targetRole: SpaceRole = options.role ?? 'steward';

    if (!existing || existing.role !== targetRole || existing.kind !== 'device') {
      state = await this.appendControlEvent(
        {
          type: 'molecular/control/member.add/v1',
          payload: {
            targetDid: options.deviceDid,
            role: targetRole,
            kind: 'device',
          },
          timestamp,
        },
        signers,
      );
    }

    const mergedRecipients: EpochKeyRecipient[] = [
      ...options.recipients,
      { did: options.deviceDid, x25519PublicKey: options.deviceX25519PublicKey },
    ];

    const rotated = await this.rotateEpochKey(mergedRecipients, signers, timestamp);
    historicalEpochKeys[rotated.epochId] = rotated.epochKey;

    return {
      state: rotated.state,
      epochId: rotated.epochId,
      historicalEpochKeys,
    };
  }

  /**
   * Revokes a lost or compromised device/member in `/_meta/control` and immediately
   * rotates the Space encryption epoch so future private writes are unreadable to it.
   */
  public async revokeDevice(options: RevokeDeviceOptions): Promise<{
    state: MaterializedSpaceState;
    epochId: number;
  }> {
    const signers = options.signers ?? [this.actor];
    const timestamp = options.nowIso ?? new Date().toISOString();

    await this.appendControlEvent(
      {
        type: 'molecular/control/member.revoke/v1',
        payload: {
          targetDid: options.targetDid,
          reason: options.reason ?? 'device-revoked',
        },
        timestamp,
      },
      signers,
    );

    const filteredRecipients = options.remainingRecipients.filter(
      (r) => r.did !== options.targetDid,
    );
    const rotated = await this.rotateEpochKey(filteredRecipients, signers, timestamp);
    return {
      state: rotated.state,
      epochId: rotated.epochId,
    };
  }

  /**
   * Adds or updates a Steward, Member, or Guest in `/_meta/control` and rotates the
   * Space encryption epoch so the member receives a wrapped key for future private writes.
   */
  public async addMember(options: AddMemberOptions): Promise<{
    state: MaterializedSpaceState;
    epochId: number;
  }> {
    const signers = options.signers ?? [this.actor];
    const timestamp = options.nowIso ?? new Date().toISOString();

    await this.appendControlEvent(
      {
        type: 'molecular/control/member.add/v1',
        payload: {
          targetDid: options.targetDid,
          role: options.role,
          kind: options.kind ?? 'persona',
          ...(options.allowedApps && options.allowedApps.length > 0
            ? { allowedApps: options.allowedApps }
            : {}),
          ...(options.appLabel ? { appLabel: options.appLabel } : {}),
          ...(options.appOrigin ? { appOrigin: options.appOrigin } : {}),
        },
        timestamp,
      },
      signers,
    );

    const mergedRecipients: EpochKeyRecipient[] = [
      ...options.recipients,
      { did: options.targetDid, x25519PublicKey: options.targetX25519PublicKey },
    ];
    const rotated = await this.rotateEpochKey(mergedRecipients, signers, timestamp);
    return {
      state: rotated.state,
      epochId: rotated.epochId,
    };
  }

  /**
   * Adds multiple members to `/_meta/control` and performs a single epoch key rotation
   * for the entire batch (Stage 10b — prevents O(N^2) control-log growth on bulk joins).
   */
  public async addMembersBatch(options: AddMembersBatchOptions): Promise<{
    state: MaterializedSpaceState;
    epochId: number;
  }> {
    if (options.members.length === 0) {
      const state = await this.loadState();
      return { state, epochId: state.currentEpochId };
    }
    const signers = options.signers ?? [this.actor];
    const timestamp = options.nowIso ?? new Date().toISOString();

    for (const member of options.members) {
      await this.appendControlEvent(
        {
          type: 'molecular/control/member.add/v1',
          payload: {
            targetDid: member.targetDid,
            role: member.role,
            kind: member.kind ?? 'persona',
            ...(member.allowedApps && member.allowedApps.length > 0
              ? { allowedApps: member.allowedApps }
              : {}),
            ...(member.appLabel ? { appLabel: member.appLabel } : {}),
            ...(member.appOrigin ? { appOrigin: member.appOrigin } : {}),
          },
          timestamp,
        },
        signers,
      );
    }

    const mergedRecipients: EpochKeyRecipient[] = [
      ...options.recipients,
      ...options.members.map((m) => ({
        did: m.targetDid,
        x25519PublicKey: m.targetX25519PublicKey,
      })),
    ];
    const rotated = await this.rotateEpochKey(mergedRecipients, signers, timestamp);
    return {
      state: rotated.state,
      epochId: rotated.epochId,
    };
  }

  /**
   * Revokes a member in `/_meta/control` and immediately rotates the Space encryption
   * epoch so future private writes are unreadable to the revoked member.
   */
  public async revokeMember(options: RevokeMemberOptions): Promise<{
    state: MaterializedSpaceState;
    epochId: number;
  }> {
    return this.revokeDevice({
      ...options,
      reason: options.reason ?? 'member-revoked',
    });
  }

  /**
   * Freezes or locks data-plane writes for the Space or specific apps (ADR-014 Stage 18c).
   * Requires only 1-of-N active Steward signatures for immediate emergency response.
   */
  public async lockSpace(options: {
    mode: 'steward-only' | 'frozen';
    lockedApps?: string[];
    reason?: string;
    signers?: Ed25519KeyPair[];
    nowIso?: string;
  }): Promise<MaterializedSpaceState> {
    return this.appendControlEvent(
      {
        type: 'molecular/control/space.lock/v1',
        payload: {
          mode: options.mode,
          ...(options.lockedApps && options.lockedApps.length > 0
            ? { lockedApps: options.lockedApps }
            : {}),
          ...(options.reason ? { reason: options.reason } : {}),
        },
        timestamp: options.nowIso,
      },
      options.signers ?? [this.actor],
    );
  }

  /**
   * Unlocks a frozen/locked Space. Requires M-of-N Steward quorum (`quorumThreshold`).
   */
  public async unlockSpace(options?: {
    reason?: string;
    signers?: Ed25519KeyPair[];
    nowIso?: string;
  }): Promise<MaterializedSpaceState> {
    return this.appendControlEvent(
      {
        type: 'molecular/control/space.lock/v1',
        payload: {
          mode: 'unlocked',
          ...(options?.reason ? { reason: options.reason } : {}),
        },
        timestamp: options?.nowIso,
      },
      options?.signers ?? [this.actor],
    );
  }

  /**
   * Updates the Space's M-of-N Steward quorum threshold (`policy.update`).
   */
  public async updateQuorumThreshold(
    quorumThreshold: number,
    signers: Ed25519KeyPair[] = [this.actor],
    nowIso?: string,
  ): Promise<MaterializedSpaceState> {
    return this.appendControlEvent(
      {
        type: 'molecular/control/policy.update/v1',
        payload: { quorumThreshold },
        timestamp: nowIso,
      },
      signers,
    );
  }

  private getActiveStewardDids(state: MaterializedSpaceState): Set<string> {
    const stewards = new Set<string>();
    for (const [did, member] of state.members.entries()) {
      if (member.role === 'steward' && !state.revokedDids.has(did)) {
        stewards.add(did);
      }
    }
    return stewards;
  }

  private assertActiveSteward(state: MaterializedSpaceState): Set<string> {
    const stewards = this.getActiveStewardDids(state);
    if (!stewards.has(this.actor.did)) {
      throw new Error(
        `UNAUTHORIZED_WRITER: Actor ${this.actor.did} must be an active Steward of ${this.spaceDid}.`,
      );
    }
    return stewards;
  }

  private async resolveProposalEntry(
    proposalId: string,
  ): Promise<{ storageKey: string; proposal: SpaceProposal } | null> {
    const items = await this.listAppJson<unknown>(PROPOSALS_APP_ID, 'private');
    for (const item of items) {
      const parsed = SpaceProposalSchema.safeParse(item.data);
      if (parsed.success && parsed.data.id === proposalId) {
        return { storageKey: item.id, proposal: parsed.data };
      }
    }
    return null;
  }

  public async listProposals(options?: { status?: ProposalStatus }): Promise<SpaceProposal[]> {
    const items = await this.listAppJson<unknown>(PROPOSALS_APP_ID, 'private');
    const proposals: SpaceProposal[] = [];
    for (const item of items) {
      const parsed = SpaceProposalSchema.safeParse(item.data);
      if (parsed.success) {
        if (!options?.status || parsed.data.status === options.status) {
          proposals.push(parsed.data);
        }
      }
    }
    return proposals.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  /**
   * Creates a Steward governance proposal for M-of-N co-signing (ADR-014 Stage 18d).
   * If `quorumThreshold <= 1` (or 1-of-N emergency freeze), commits immediately.
   */
  public async createGovernanceProposal(
    eventDraft: {
      type: Exclude<ControlEvent['type'], 'molecular/control/space.genesis/v1'>;
      payload: unknown;
      timestamp?: string;
    },
    options?: { summary?: string; nowIso?: string },
  ): Promise<{ proposal: GovernanceProposal; committed: boolean; state: MaterializedSpaceState }> {
    const existingEvents = await this.loadControlEvents();
    const currentState = await replayControlLog(existingEvents);
    this.assertActiveSteward(currentState);

    const nowIso = options?.nowIso ?? new Date().toISOString();
    const nextSeq = currentState.lastSeq + 1;
    const unsignedEvent = {
      type: eventDraft.type,
      spaceDid: this.spaceDid,
      seq: nextSeq,
      prev: [currentState.lastHash],
      timestamp: eventDraft.timestamp ?? nowIso,
      payload: eventDraft.payload,
    } as UnsignedGovernanceControlEvent;

    const firstSigned = signControlEvent(unsignedEvent as UnsignedControlEvent, [this.actor]);
    const id = `prop-${Date.now()}-${globalThis.crypto.randomUUID().slice(0, 8)}`;

    const isEmergencyLock =
      eventDraft.type === 'molecular/control/space.lock/v1' &&
      (eventDraft.payload as { mode?: string } | null)?.mode !== 'unlocked';
    const required = isEmergencyLock ? 1 : currentState.quorumThreshold;

    if (required <= 1) {
      const nextState = await replayControlLog([...existingEvents, firstSigned]);
      await this.store.put(controlEventPath(nextSeq), utf8ToBytes(JSON.stringify(firstSigned)), {
        authorDid: this.actor.did,
      });
      const proposal = GovernanceProposalSchema.parse({
        id,
        kind: 'governance',
        spaceDid: this.spaceDid,
        proposedByDid: this.actor.did,
        createdAt: nowIso,
        updatedAt: nowIso,
        ...(options?.summary ? { summary: options.summary } : {}),
        status: 'committed',
        unsignedEvent,
        signatures: firstSigned.signatures,
      });
      return { proposal, committed: true, state: nextState };
    }

    const proposal = GovernanceProposalSchema.parse({
      id,
      kind: 'governance',
      spaceDid: this.spaceDid,
      proposedByDid: this.actor.did,
      createdAt: nowIso,
      updatedAt: nowIso,
      ...(options?.summary ? { summary: options.summary } : {}),
      status: 'pending',
      unsignedEvent,
      signatures: firstSigned.signatures,
    });
    await this.putAppJson(PROPOSALS_APP_ID, proposal.id, proposal, 'private');
    return { proposal, committed: false, state: currentState };
  }

  /**
   * Co-signs a pending governance proposal as an active Steward; automatically commits
   * to `/_meta/control` once valid unique Steward signatures reach `quorumThreshold`.
   */
  public async approveGovernanceProposal(
    proposalId: string,
    nowIso: string = new Date().toISOString(),
  ): Promise<{ proposal: GovernanceProposal; committed: boolean; state: MaterializedSpaceState }> {
    const resolved = await this.resolveProposalEntry(proposalId);
    if (!resolved || resolved.proposal.kind !== 'governance') {
      throw new Error(`Governance proposal "${proposalId}" not found.`);
    }
    const existing = resolved.proposal;
    if (existing.status !== 'pending') {
      throw new Error(`Proposal "${proposalId}" is already ${existing.status}.`);
    }

    const existingEvents = await this.loadControlEvents();
    const currentState = await replayControlLog(existingEvents);
    const activeStewards = this.assertActiveSteward(currentState);

    const newSig = signControlEvent(existing.unsignedEvent as UnsignedControlEvent, [this.actor])
      .signatures[0]!;
    const mergedSigs = [
      ...existing.signatures.filter((s) => s.signerDid !== this.actor.did),
      newSig,
    ];

    const candidateEvent = ControlEventSchema.parse({
      ...existing.unsignedEvent,
      signatures: mergedSigs,
    });

    const uniqueActiveSigners = new Set(
      mergedSigs.filter((s) => activeStewards.has(s.signerDid)).map((s) => s.signerDid),
    );
    const isEmergencyLock =
      existing.unsignedEvent.type === 'molecular/control/space.lock/v1' &&
      existing.unsignedEvent.payload.mode !== 'unlocked';
    const required = isEmergencyLock ? 1 : currentState.quorumThreshold;

    if (uniqueActiveSigners.size >= required) {
      const nextState = await replayControlLog([...existingEvents, candidateEvent]);
      await this.store.put(
        controlEventPath(candidateEvent.seq),
        utf8ToBytes(JSON.stringify(candidateEvent)),
        { authorDid: this.actor.did },
      );
      const committedProposal = GovernanceProposalSchema.parse({
        ...existing,
        status: 'committed',
        signatures: mergedSigs,
        updatedAt: nowIso,
      });
      await this.putAppJson(PROPOSALS_APP_ID, resolved.storageKey, committedProposal, 'private');
      return { proposal: committedProposal, committed: true, state: nextState };
    }

    const updatedProposal = GovernanceProposalSchema.parse({
      ...existing,
      signatures: mergedSigs,
      updatedAt: nowIso,
    });
    await this.putAppJson(PROPOSALS_APP_ID, resolved.storageKey, updatedProposal, 'private');
    return { proposal: updatedProposal, committed: false, state: currentState };
  }

  /**
   * Submits a staged public storefront draft under `/apps/proposals/by/<authorDid>/<id>`
   * for Steward review & M-of-N approval before publishing to `/apps/storefront/site.json`.
   */
  public async submitStorefrontDraft(
    siteDocument: SiteDocument,
    options?: { summary?: string; nowIso?: string },
  ): Promise<StorefrontDraftProposal> {
    const validatedSite = SiteDocumentSchema.parse(siteDocument);
    if (validatedSite.spaceDid !== this.spaceDid) {
      throw new Error('Storefront draft spaceDid must match active Space.');
    }
    const nowIso = options?.nowIso ?? new Date().toISOString();
    const id = `draft-${Date.now()}-${globalThis.crypto.randomUUID().slice(0, 8)}`;
    const proposal = StorefrontDraftProposalSchema.parse({
      id,
      kind: 'storefront-draft',
      spaceDid: this.spaceDid,
      proposedByDid: this.actor.did,
      createdAt: nowIso,
      updatedAt: nowIso,
      ...(options?.summary ? { summary: options.summary } : {}),
      status: 'pending',
      siteDocument: validatedSite,
      approvals: [],
    });
    await this.putAppJson(PROPOSALS_APP_ID, `by/${this.actor.did}/${id}`, proposal, 'private');
    return proposal;
  }

  /**
   * Approves a pending storefront draft as an active Steward; once valid Steward approvals
   * reach `quorumThreshold`, publishes `siteDocument` to `/apps/storefront/site.json`.
   */
  public async approveStorefrontDraft(
    proposalId: string,
    nowIso: string = new Date().toISOString(),
  ): Promise<{ proposal: StorefrontDraftProposal; committed: boolean }> {
    const resolved = await this.resolveProposalEntry(proposalId);
    if (!resolved || resolved.proposal.kind !== 'storefront-draft') {
      throw new Error(`Storefront draft proposal "${proposalId}" not found.`);
    }
    const existing = resolved.proposal;
    if (existing.status !== 'pending') {
      throw new Error(`Proposal "${proposalId}" is already ${existing.status}.`);
    }

    const currentState = await this.loadState();
    const activeStewards = this.assertActiveSteward(currentState);
    const sig = signStorefrontDraftApproval(
      existing.id,
      this.spaceDid,
      existing.siteDocument,
      this.actor,
    );
    const mergedApprovals = [
      ...existing.approvals.filter((a) => a.signerDid !== this.actor.did),
      sig,
    ];

    const draftWithApproval = StorefrontDraftProposalSchema.parse({
      ...existing,
      approvals: mergedApprovals,
      updatedAt: nowIso,
    });
    const validCount = countValidStorefrontDraftApprovals(draftWithApproval, activeStewards);

    if (validCount >= currentState.quorumThreshold) {
      await this.putAppJson('storefront', 'site.json', existing.siteDocument, 'public-read');
      const committed = StorefrontDraftProposalSchema.parse({
        ...draftWithApproval,
        status: 'committed',
      });
      await this.putAppJson(PROPOSALS_APP_ID, resolved.storageKey, committed, 'private');
      return { proposal: committed, committed: true };
    }

    await this.putAppJson(PROPOSALS_APP_ID, resolved.storageKey, draftWithApproval, 'private');
    return { proposal: draftWithApproval, committed: false };
  }

  /**
   * Rejects a pending proposal as an active Steward.
   */
  public async rejectProposal(
    proposalId: string,
    nowIso: string = new Date().toISOString(),
  ): Promise<SpaceProposal> {
    const resolved = await this.resolveProposalEntry(proposalId);
    if (!resolved) {
      throw new Error(`Proposal "${proposalId}" not found.`);
    }
    const currentState = await this.loadState();
    this.assertActiveSteward(currentState);
    if (resolved.proposal.status !== 'pending') {
      throw new Error(`Proposal "${proposalId}" is already ${resolved.proposal.status}.`);
    }

    const rejected = SpaceProposalSchema.parse({
      ...resolved.proposal,
      status: 'rejected',
      rejectedByDid: this.actor.did,
      updatedAt: nowIso,
    });
    await this.putAppJson(PROPOSALS_APP_ID, resolved.storageKey, rejected, 'private');
    return rejected;
  }

  private async assertActiveWriter(entryPath?: string): Promise<MaterializedSpaceState> {
    const state = await this.loadState();
    if (state.revokedDids.has(this.actor.did) || !state.members.has(this.actor.did)) {
      throw new Error(
        `UNAUTHORIZED_WRITER: Local actor ${this.actor.did} is not an active authorized member of ${this.spaceDid}.`,
      );
    }
    if (entryPath && isWriteBlockedByLock(state, this.actor.did, entryPath)) {
      throw new Error(
        `SPACE_LOCKED: Writes to "${entryPath}" are currently blocked (${state.lock.mode}).`,
      );
    }
    if (entryPath && isAuthorScopedPathViolation(state, this.actor.did, entryPath)) {
      throw new Error(
        `UNAUTHORIZED_WRITER: Actor ${this.actor.did} cannot modify author-scoped path "${entryPath}".`,
      );
    }
    return state;
  }

  public async putAppJson(
    appId: string,
    recordId: string,
    data: unknown,
    mode: 'public-read' | 'private',
  ): Promise<void> {
    const path = appRecordPath(appId, recordId);
    const state = await this.assertActiveWriter(path);
    const jsonBytes = utf8ToBytes(JSON.stringify(data));

    if (mode === 'public-read') {
      await this.store.put(path, jsonBytes, { authorDid: this.actor.did });
      return;
    }

    if (state.currentEpochId < 1) {
      throw new Error('Space has no active encryption epoch; run key.rotate first.');
    }
    const epochKey = await this.getEpochKey(state.currentEpochId);
    const encrypted = await encryptAppRecord(jsonBytes, epochKey, {
      spaceDid: this.spaceDid,
      appId,
      epochId: state.currentEpochId,
    });

    await this.store.put(path, utf8ToBytes(JSON.stringify(encrypted)), {
      authorDid: this.actor.did,
    });
  }

  private async decodeEntryBytes<T>(
    appId: string,
    bytes: Uint8Array,
    mode: 'public-read' | 'private',
  ): Promise<T> {
    if (mode === 'public-read') {
      return JSON.parse(bytesToUtf8(bytes)) as T;
    }

    const encrypted: EncryptedAppRecord = EncryptedAppRecordSchema.parse(
      JSON.parse(bytesToUtf8(bytes)),
    );
    const epochKey = await this.getEpochKey(encrypted.epochId);
    const plaintext = await decryptAppRecord(encrypted, epochKey, {
      spaceDid: this.spaceDid,
      appId,
      epochId: encrypted.epochId,
    });
    return JSON.parse(bytesToUtf8(plaintext)) as T;
  }

  public async getAppJson<T>(
    appId: string,
    recordId: string,
    mode: 'public-read' | 'private',
  ): Promise<T | null> {
    const entry = await this.store.get(appRecordPath(appId, recordId));
    if (!entry) {
      return null;
    }
    return this.decodeEntryBytes<T>(appId, entry.bytes, mode);
  }

  public async listAppJson<T>(
    appId: string,
    mode: 'public-read' | 'private',
  ): Promise<Array<{ id: string; data: T }>> {
    const prefix = `/apps/${appId}`;
    const entries = await this.store.list({ prefix });
    const results: Array<{ id: string; data: T }> = [];

    for (const entry of entries) {
      const id = entry.path.slice(prefix.length + 1);
      try {
        const data = await this.decodeEntryBytes<T>(appId, entry.bytes, mode);
        results.push({ id, data });
      } catch (err) {
        if (err instanceof EpochKeyUnavailableError) {
          // Skip entries encrypted under epochs unavailable to this actor (e.g. pre-join or post-revocation).
          continue;
        }
        // Isolate poison-pill / corrupt JSON or ciphertext entries so one bad record never bricks the app.
        this.onCorruptEntry?.({ appId, recordId: id, error: err });
      }
    }
    return results;
  }

  public async deleteAppRecord(appId: string, recordId: string): Promise<void> {
    const path = appRecordPath(appId, recordId);
    await this.assertActiveWriter(path);
    await this.store.delete(path);
  }

  public async pruneApp(appId: string): Promise<{ reclaimedBytes: number }> {
    const prefix = `/apps/${appId}`;
    await this.assertActiveWriter(prefix);
    return this.store.prune(prefix);
  }

  /**
   * Decrypts an incoming blind HPKE Drop-Box envelope bound to this Space.
   */
  public async openDropBox(envelope: DropBoxEnvelope): Promise<DropBoxInnerPayload> {
    if (!this.dropboxKeyPair) {
      throw new Error('SpaceClient does not hold the Space Drop-Box private key.');
    }
    return openDropBoxEnvelope({
      envelope,
      expectedSpaceDid: this.spaceDid,
      recipientX25519PrivateKey: this.dropboxKeyPair.privateKey,
    });
  }
}

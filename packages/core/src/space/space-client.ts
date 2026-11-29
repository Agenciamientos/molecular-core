import {
  type AppVisibility,
  bytesToUtf8,
  type ControlEvent,
  ControlEventSchema,
  decryptAppRecord,
  type DropBoxEnvelope,
  type DropBoxInnerPayload,
  type Ed25519KeyPair,
  encryptAppRecord,
  type EncryptedAppRecord,
  EncryptedAppRecordSchema,
  generateEpochKey,
  type MaterializedSpaceState,
  openDropBoxEnvelope,
  replayControlLog,
  signControlEvent,
  type SpaceRole,
  type SpaceStore,
  toBase64Url,
  type UnsignedControlEvent,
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

export interface SpaceClientOptions {
  store: SpaceStore;
  /** Active local actor (Persona or Device) signing entries and reading wrapped epoch keys. */
  actor: Ed25519KeyPair;
  actorX25519?: X25519KeyPair;
  /** Optional Space Drop-Box private key (held by roles with `dropbox/decrypt`). */
  dropboxKeyPair?: X25519KeyPair;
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
  private readonly epochKeyCache = new Map<number, Uint8Array>();

  constructor(options: SpaceClientOptions) {
    this.store = options.store;
    this.actor = options.actor;
    this.actorX25519 = options.actorX25519;
    this.dropboxKeyPair = options.dropboxKeyPair;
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
    return entries.map((entry) => ControlEventSchema.parse(JSON.parse(bytesToUtf8(entry.bytes))));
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
          throw new Error(`No wrapped key for actor ${this.actor.did} in epoch ${epochId}.`);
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

    throw new Error(`Epoch ${epochId} not found in Space Control Log.`);
  }

  public async putAppJson(
    appId: string,
    recordId: string,
    data: unknown,
    mode: 'public-read' | 'private',
  ): Promise<void> {
    const path = appRecordPath(appId, recordId);
    const jsonBytes = utf8ToBytes(JSON.stringify(data));

    if (mode === 'public-read') {
      await this.store.put(path, jsonBytes, { authorDid: this.actor.did });
      return;
    }

    const state = await this.loadState();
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
      const data = await this.decodeEntryBytes<T>(appId, entry.bytes, mode);
      results.push({ id, data });
    }
    return results;
  }

  public async deleteAppRecord(appId: string, recordId: string): Promise<void> {
    await this.store.delete(appRecordPath(appId, recordId));
  }

  public async pruneApp(appId: string): Promise<{ reclaimedBytes: number }> {
    return this.store.prune(`/apps/${appId}`);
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

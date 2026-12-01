import { SpaceClient, WillowSpaceStore } from '@molecular/core';
import { createBrowserWillowSpaceStore } from '@molecular/core/browser';
import {
  type Ed25519KeyPair,
  encodeEd25519DidKey,
  fromBase64Url,
  generateEd25519KeyPair,
  generateX25519KeyPair,
  randomBytes,
  type SyncTransport,
  toBase64Url,
  type X25519KeyPair,
} from '@molecular/protocol';
import {
  type AppAuthorizationGrant,
  buildVaultAuthorizeUrl,
  parseVaultGrantFragment,
  ShimHttpClient,
  WebSocketRelaySyncShim,
} from '@molecular/shims';
import { ed25519, x25519 } from '@noble/curves/ed25519';

interface TaskItem {
  id: string;
  title: string;
  done: boolean;
  createdAt: string;
}

interface StoredAppKeys {
  signPriv: string;
  x25519Priv: string;
}

const APP_ID = 'tasks';
const KEYS_STORAGE_KEY = 'mol_starter_app_keys_v1';
const GRANT_STORAGE_KEY = 'mol_starter_app_grant_v1';
const STATE_STORAGE_KEY = 'mol_starter_app_state_v1';

function loadOrCreateAppKeys(): { sign: Ed25519KeyPair; x25519: X25519KeyPair } {
  const raw = window.localStorage.getItem(KEYS_STORAGE_KEY);
  if (raw) {
    try {
      const parsed = JSON.parse(raw) as StoredAppKeys;
      const signPriv = fromBase64Url(parsed.signPriv);
      const signPub = ed25519.getPublicKey(signPriv);
      const xPriv = fromBase64Url(parsed.x25519Priv);
      return {
        sign: { did: encodeEd25519DidKey(signPub), publicKey: signPub, privateKey: signPriv },
        x25519: { privateKey: xPriv, publicKey: x25519.getPublicKey(xPriv) },
      };
    } catch {
      // Regenerate below
    }
  }
  const sign = generateEd25519KeyPair();
  const xKey = generateX25519KeyPair();
  window.localStorage.setItem(
    KEYS_STORAGE_KEY,
    JSON.stringify({
      signPriv: toBase64Url(sign.privateKey),
      x25519Priv: toBase64Url(xKey.privateKey),
    }),
  );
  return { sign, x25519: xKey };
}

const connectPanel = document.getElementById('connect-panel')!;
const appPanel = document.getElementById('app-panel')!;
const vaultUrlInput = document.getElementById('vault-url') as HTMLInputElement;
const connectBtn = document.getElementById('connect-btn') as HTMLButtonElement;
const syncBtn = document.getElementById('sync-btn') as HTMLButtonElement;
const disconnectBtn = document.getElementById('disconnect-btn') as HTMLButtonElement;
const statusBadge = document.getElementById('status-badge')!;
const taskForm = document.getElementById('task-form') as HTMLFormElement;
const taskInput = document.getElementById('task-input') as HTMLInputElement;
const taskListEl = document.getElementById('task-list')!;
const errorBox = document.getElementById('error-box')!;

function showError(msg: string | null) {
  if (!msg) {
    errorBox.classList.add('hidden');
    errorBox.textContent = '';
  } else {
    errorBox.textContent = msg;
    errorBox.classList.remove('hidden');
  }
}

const appKeys = loadOrCreateAppKeys();
let activeStore: WillowSpaceStore | null = null;
let activeClient: SpaceClient | null = null;
let activeRelay: WebSocketRelaySyncShim | null = null;
let activeTransport: SyncTransport | null = null;
let unsubLiveFrame: (() => void) | null = null;
let unsubLiveError: (() => void) | null = null;
let activeGrant: AppAuthorizationGrant | null = null;
let syncInFlight: Promise<void> | null = null;

function detachLiveTransport() {
  unsubLiveFrame?.();
  unsubLiveFrame = null;
  unsubLiveError?.();
  unsubLiveError = null;
  activeTransport = null;
}

async function renderTasks() {
  if (!activeClient) return;
  try {
    const records = await activeClient.listAppJson<TaskItem>(APP_ID, 'private');
    records.sort((a, b) => b.data.createdAt.localeCompare(a.data.createdAt));

    taskListEl.innerHTML = '';
    for (const rec of records) {
      const item = rec.data;
      const li = document.createElement('li');
      const label = document.createElement('label');
      label.className = 'row';
      label.style.cursor = 'pointer';

      const checkbox = document.createElement('input');
      checkbox.type = 'checkbox';
      checkbox.checked = item.done;
      checkbox.addEventListener('change', () => {
        void toggleTask(item);
      });

      const span = document.createElement('span');
      span.textContent = item.title;
      if (item.done) span.className = 'done';

      label.append(checkbox, span);
      li.append(label);
      taskListEl.append(li);
    }
  } catch {
    // Wait until initial sync populates the Space control log & epoch key
  }
}

async function ensureLiveSync(): Promise<void> {
  if (!activeStore || !activeRelay || !activeGrant) return;
  if (syncInFlight) {
    return syncInFlight;
  }

  const task = (async () => {
    showError(null);
    syncBtn.disabled = true;
    try {
      if (activeTransport) {
        const archive = await activeStore!.exportArchive();
        try {
          await activeTransport.send(archive);
          await renderTasks();
          return;
        } catch {
          detachLiveTransport();
        }
      }

      const transport = await activeRelay!.connectWithCapability({
        spaceDid: activeGrant!.spaceDid,
        capability: activeGrant!.capability,
        actor: appKeys.sign,
      });
      activeTransport = transport;
      await activeStore!.sync(transport);

      unsubLiveFrame = transport.onFrame((frame) => {
        void activeStore
          ?.importArchive(frame, 'remote')
          .then(() => renderTasks())
          .catch(() => {});
      });
      unsubLiveError =
        transport.onError?.((err) => {
          if (activeTransport === transport) {
            detachLiveTransport();
            showError(err.message);
          }
        }) ?? null;

      await renderTasks();
    } catch (err) {
      detachLiveTransport();
      showError(err instanceof Error ? err.message : 'Sync failed.');
    } finally {
      syncBtn.disabled = false;
    }
  })();

  syncInFlight = task;
  try {
    await task;
  } finally {
    if (syncInFlight === task) {
      syncInFlight = null;
    }
  }
}

async function toggleTask(item: TaskItem) {
  if (!activeClient) return;
  await activeClient.putAppJson(APP_ID, item.id, { ...item, done: !item.done }, 'private');
  await renderTasks();
  await ensureLiveSync();
}

async function activateGrant(grant: AppAuthorizationGrant) {
  activeGrant = grant;
  const store =
    typeof globalThis.indexedDB !== 'undefined'
      ? createBrowserWillowSpaceStore({ spaceDid: grant.spaceDid, defaultSigner: appKeys.sign })
      : new WillowSpaceStore({ spaceDid: grant.spaceDid, defaultSigner: appKeys.sign });
  const client = new SpaceClient({
    store,
    actor: appKeys.sign,
    actorX25519: appKeys.x25519,
  });
  const http = new ShimHttpClient({ baseUrl: grant.serverBaseUrl });
  const relay = new WebSocketRelaySyncShim({ httpClient: http });

  activeStore = store;
  activeClient = client;
  activeRelay = relay;

  connectPanel.classList.add('hidden');
  appPanel.classList.remove('hidden');
  statusBadge.textContent = `${grant.spaceLabel ?? grant.spaceDid.slice(0, 18)} · app:${APP_ID} (Live)`;

  await renderTasks();
  await ensureLiveSync();
}

window.addEventListener('online', () => {
  if (activeGrant) {
    void ensureLiveSync();
  }
});
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible' && activeGrant && !activeTransport) {
    void ensureLiveSync();
  }
});

connectBtn.addEventListener('click', () => {
  showError(null);
  const vaultUrl = vaultUrlInput.value.trim();
  const state = toBase64Url(randomBytes(16));
  window.sessionStorage.setItem(STATE_STORAGE_KEY, state);

  const authUrl = buildVaultAuthorizeUrl(vaultUrl, {
    appName: 'Scoped Encrypted Tasks',
    appOrigin: window.location.origin,
    appDid: appKeys.sign.did,
    appX25519Pub: toBase64Url(appKeys.x25519.publicKey),
    requestedCaps: [
      { with: `app:${APP_ID}`, can: 'app/read' },
      { with: `app:${APP_ID}`, can: 'app/write' },
    ],
    redirectUri: `${window.location.origin}${window.location.pathname}`,
    state,
  });
  window.location.assign(authUrl);
});

syncBtn.addEventListener('click', () => {
  void ensureLiveSync();
});

disconnectBtn.addEventListener('click', () => {
  window.localStorage.removeItem(GRANT_STORAGE_KEY);
  detachLiveTransport();
  activeGrant = null;
  activeClient = null;
  void activeRelay?.disconnect();
  void activeStore?.close();
  activeRelay = null;
  activeStore = null;
  appPanel.classList.add('hidden');
  connectPanel.classList.remove('hidden');
  showError(null);
});

taskForm.addEventListener('submit', (e) => {
  e.preventDefault();
  const title = taskInput.value.trim();
  if (!title || !activeClient) return;
  const item: TaskItem = {
    id: `task-${Date.now()}-${toBase64Url(randomBytes(4))}`,
    title,
    done: false,
    createdAt: new Date().toISOString(),
  };
  taskInput.value = '';
  void activeClient
    .putAppJson(APP_ID, item.id, item, 'private')
    .then(() => renderTasks())
    .then(() => ensureLiveSync())
    .catch((err) => showError(err instanceof Error ? err.message : 'Failed to add task.'));
});

// Handle Vault #fragment callback or restore saved grant
const fragmentResult = parseVaultGrantFragment(window.location.hash);
if (fragmentResult) {
  window.history.replaceState(null, '', window.location.pathname + window.location.search);
  const expectedState = window.sessionStorage.getItem(STATE_STORAGE_KEY);
  window.sessionStorage.removeItem(STATE_STORAGE_KEY);

  if (!fragmentResult.ok) {
    showError(`Authorization denied or failed: ${fragmentResult.error}`);
  } else if (expectedState && fragmentResult.grant.state !== expectedState) {
    showError('CSRF state mismatch on Vault callback.');
  } else {
    window.localStorage.setItem(GRANT_STORAGE_KEY, JSON.stringify(fragmentResult.grant));
    void activateGrant(fragmentResult.grant);
  }
} else {
  const saved = window.localStorage.getItem(GRANT_STORAGE_KEY);
  if (saved) {
    try {
      const grant = JSON.parse(saved) as AppAuthorizationGrant;
      void activateGrant(grant);
    } catch {
      window.localStorage.removeItem(GRANT_STORAGE_KEY);
    }
  }
}

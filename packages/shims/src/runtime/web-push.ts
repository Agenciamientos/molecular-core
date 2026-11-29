import { fromBase64Url } from '@molecular/protocol';

import type { HttpDropBoxShim } from '../dropbox/http-dropbox-shim.js';

export interface WebPushRegistrationResult {
  supported: boolean;
  registered: boolean;
  reason?: string;
}

/**
 * Registers the browser's active Service Worker for content-free VAPID Web Push wake
 * notifications on the helper server (Spec 03 §2.4).
 */
export async function registerBrowserWebPush(
  dropBoxShim: HttpDropBoxShim,
  spaceDid: string,
): Promise<WebPushRegistrationResult> {
  if (
    typeof globalThis.navigator === 'undefined' ||
    !('serviceWorker' in globalThis.navigator) ||
    typeof globalThis.PushManager === 'undefined' ||
    typeof globalThis.Notification === 'undefined'
  ) {
    return {
      supported: false,
      registered: false,
      reason: 'Web Push is not supported in this browser environment.',
    };
  }

  const vapid = await dropBoxShim.getVapidPublicKey();
  if (!vapid.enabled || !vapid.publicKey) {
    return {
      supported: true,
      registered: false,
      reason: 'Server has not configured VAPID Web Push keys.',
    };
  }

  const permission = await globalThis.Notification.requestPermission();
  if (permission !== 'granted') {
    return {
      supported: true,
      registered: false,
      reason: 'Notification permission was not granted.',
    };
  }

  const registration = await globalThis.navigator.serviceWorker.ready;
  let subscription = await registration.pushManager.getSubscription();
  if (!subscription) {
    const applicationServerKey = fromBase64Url(vapid.publicKey);
    subscription = await registration.pushManager.subscribe({
      userVisibleOnly: true,
      applicationServerKey: applicationServerKey as BufferSource,
    });
  }

  const json = subscription.toJSON();
  if (!json.endpoint || !json.keys?.p256dh || !json.keys?.auth) {
    return {
      supported: true,
      registered: false,
      reason: 'Browser returned an incomplete PushSubscription.',
    };
  }

  await dropBoxShim.registerWebPush(spaceDid, {
    endpoint: json.endpoint,
    expirationTime: json.expirationTime ?? null,
    keys: {
      p256dh: json.keys.p256dh,
      auth: json.keys.auth,
    },
  });

  return { supported: true, registered: true };
}

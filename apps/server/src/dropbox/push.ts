import webpush from 'web-push';

import type { VapidConfig } from '../config.js';
import type { ControlPlaneDb, PushSubscriptionRow } from '../db/control-plane.js';

export interface WakePushNotification {
  type: 'molecular/dropbox-wake/v1';
  spaceDid: string;
}

export interface PushSender {
  readonly enabled: boolean;
  readonly publicKey: string | null;
  sendWakeAlert(
    subscription: PushSubscriptionRow,
    payload: WakePushNotification,
  ): Promise<{ ok: boolean; statusCode?: number }>;
}

/**
 * RFC 8291 VAPID Web Push sender for content-free Drop-Box wake alerts (Spec 03 §2.4).
 */
export class WebPushSender implements PushSender {
  public readonly enabled: boolean;
  public readonly publicKey: string | null;

  constructor(vapid?: VapidConfig) {
    if (vapid) {
      webpush.setVapidDetails(vapid.subject, vapid.publicKey, vapid.privateKey);
      this.enabled = true;
      this.publicKey = vapid.publicKey;
    } else {
      this.enabled = false;
      this.publicKey = null;
    }
  }

  public async sendWakeAlert(
    subscription: PushSubscriptionRow,
    payload: WakePushNotification,
  ): Promise<{ ok: boolean; statusCode?: number }> {
    if (!this.enabled) {
      return { ok: false };
    }

    try {
      await webpush.sendNotification(
        {
          endpoint: subscription.endpoint,
          keys: {
            p256dh: subscription.p256dh,
            auth: subscription.auth,
          },
        },
        JSON.stringify(payload),
        { TTL: 60 * 60 * 12 },
      );
      return { ok: true, statusCode: 201 };
    } catch (err) {
      const statusCode = (err as { statusCode?: number }).statusCode;
      return { ok: false, statusCode };
    }
  }
}

/**
 * In-memory push recorder for automated tests.
 */
export class MemoryPushSender implements PushSender {
  public readonly enabled = true;
  public readonly publicKey: string;
  public readonly delivered: Array<{
    subscription: PushSubscriptionRow;
    payload: WakePushNotification;
  }> = [];
  public staleEndpoints = new Set<string>();

  constructor(publicKey = 'test-vapid-public-key') {
    this.publicKey = publicKey;
  }

  public async sendWakeAlert(
    subscription: PushSubscriptionRow,
    payload: WakePushNotification,
  ): Promise<{ ok: boolean; statusCode?: number }> {
    if (this.staleEndpoints.has(subscription.endpoint)) {
      return { ok: false, statusCode: 410 };
    }
    this.delivered.push({ subscription, payload });
    return { ok: true, statusCode: 201 };
  }
}

/**
 * Dispatches content-free wake alerts to all subscriptions for a Space and prunes
 * stale subscriptions returning HTTP 404 or 410.
 */
export async function dispatchDropBoxWakeAlerts(
  db: ControlPlaneDb,
  pushSender: PushSender,
  spaceDid: string,
): Promise<void> {
  if (!pushSender.enabled) {
    return;
  }

  const subscriptions = db.listPushSubscriptions(spaceDid);
  const payload: WakePushNotification = {
    type: 'molecular/dropbox-wake/v1',
    spaceDid,
  };

  await Promise.all(
    subscriptions.map(async (sub) => {
      const res = await pushSender.sendWakeAlert(sub, payload);
      if (!res.ok && (res.statusCode === 404 || res.statusCode === 410)) {
        db.deletePushSubscriptionById(sub.id);
      }
    }),
  );
}

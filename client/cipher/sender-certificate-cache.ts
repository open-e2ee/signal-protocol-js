/**
 * SenderCertificateCache - Fetches, validates, and caches sealed-sender
 * certificates for one SignalProtocolClient device.
 *
 * Extracted from client/client.ts so certificate caching, client-binding
 * verification, and expiry-margin refresh live in one owner.
 */

import { base64ToBytes, bytesToBase64, constantTimeEqual } from '../../internal/crypto';
import {
  deserializeSenderCertificate,
  validateSenderCertificate,
} from '../../internal/protocol/sealed-sender';
import type { SignalProtocolRelayServer } from '../../remote/signal-relay/types';
import { estimateServerTimestamp } from '../../internal/server-clock';
import {
  EncryptionError,
  EncryptionErrorCode,
  type Base64,
  type SignalProtocolLocalStore,
} from '../../types';
import {
  SEALED_SENDER_CERTIFICATE_JITTER_MS,
  SEALED_SENDER_CERTIFICATE_MARGIN_MS,
  SEALED_SENDER_RESEAL_SKEW_MS,
  type SealedSenderConfig,
} from '../config';
import { sealedSenderSignalProtocolRelayScopeId } from './sealed-sender';

export interface SenderCertificateCacheHost {
  readonly userId: string;
  readonly deviceId: number;
  readonly storage: SignalProtocolLocalStore;
  readonly sealedSender?: SealedSenderConfig;
  readonly signalProtocolRelay?: SignalProtocolRelayServer;
}

export class SenderCertificateCache {
  private cachedSenderCertificate: string | null = null;
  private cachedCertificateExpiry = 0;
  private senderCertificateFetch: Promise<string> | undefined;

  constructor(private readonly host: SenderCertificateCacheHost) {}

  async fetch(): Promise<string> {
    if (this.cachedSenderCertificate && estimateServerTimestamp() < this.cachedCertificateExpiry) {
      return this.cachedSenderCertificate;
    }
    this.senderCertificateFetch ??= this.fetchUsable().finally(() => {
      this.senderCertificateFetch = undefined;
    });
    return this.senderCertificateFetch;
  }

  private async fetchUsable(): Promise<string> {
    this.cachedSenderCertificate = null;
    this.cachedCertificateExpiry = 0;
    for (let attempt = 0; ; attempt += 1) {
      const certBase64 = await this.request();
      const signalRelayNow = estimateServerTimestamp();
      const expires = await this.validatedExpiry(certBase64, signalRelayNow);
      const shortUseUntil = expires - SEALED_SENDER_RESEAL_SKEW_MS;
      if (shortUseUntil > signalRelayNow) {
        const refreshAt =
          expires -
          SEALED_SENDER_CERTIFICATE_MARGIN_MS -
          Math.floor(Math.random() * SEALED_SENDER_CERTIFICATE_JITTER_MS);
        this.cachedSenderCertificate = certBase64;
        this.cachedCertificateExpiry = refreshAt > signalRelayNow ? refreshAt : shortUseUntil;
        return certBase64;
      }
      if (attempt > 0) {
        throw new EncryptionError(
          'The sender certificate expires before a post can reach the Relay',
          EncryptionErrorCode.INITIALIZATION_FAILED
        );
      }
      // The Relay can cap a certificate at a period end and issue the next
      // one only after it. The wait is at most the skew.
      await new Promise<void>((resolve) => setTimeout(resolve, expires + 1 - signalRelayNow));
    }
  }

  private async request(): Promise<string> {
    const sealedSender = this.host.sealedSender;
    if (!sealedSender || sealedSender.trustRoots.length === 0) {
      throw new EncryptionError(
        'Sender certificate trust is not configured',
        EncryptionErrorCode.INITIALIZATION_FAILED
      );
    }
    if (sealedSender.certificateProvider) return sealedSender.certificateProvider();
    if (this.host.signalProtocolRelay?.fetchSenderCertificate) {
      return this.host.signalProtocolRelay.fetchSenderCertificate(this.host.deviceId);
    }
    throw new EncryptionError(
      'No sender certificate provider configured. Set sealedSender.certificateProvider or use a relay that supports fetchSenderCertificate.',
      EncryptionErrorCode.INITIALIZATION_FAILED
    );
  }

  private async validatedExpiry(certBase64: string, signalRelayNow: number): Promise<number> {
    const sealedSender = this.host.sealedSender!;
    try {
      const certificate = deserializeSenderCertificate(base64ToBytes(certBase64 as Base64));
      await validateSenderCertificate(
        certificate,
        sealedSender.trustRoots.map((root) => bytesToBase64(root) as Base64),
        signalRelayNow,
        {
          expectedRelayScopeId: bytesToBase64(sealedSenderSignalProtocolRelayScopeId(sealedSender)) as Base64,
          revokedIssuerKeyIds: sealedSender.revokedIssuerKeyIds,
        }
      );
      const identity = await this.host.storage.getIdentityKey();
      if (
        !identity ||
        certificate.senderUuid !== this.host.userId ||
        certificate.senderDeviceId !== this.host.deviceId ||
        !constantTimeEqual(
          base64ToBytes(certificate.senderIdentityKey),
          base64ToBytes(identity.dhKey.publicKey)
        )
      ) {
        throw new Error('certificate binding mismatch');
      }
      return certificate.expires;
    } catch {
      throw new EncryptionError(
        'Fetched sender certificate failed client binding validation',
        EncryptionErrorCode.INVALID_CIPHERTEXT
      );
    }
  }
}

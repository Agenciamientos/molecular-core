import { ed25519 } from '@noble/curves/ed25519';
import { z } from 'zod';

import type { Ed25519KeyPair } from '../identity/derivation.js';
import { decodeEd25519DidKey, isValidEd25519DidKey } from '../identity/did-key.js';
import { type SiteDocument, SiteDocumentSchema } from '../storefront/site-schema.js';
import { fromBase64Url, toBase64Url } from '../utils/bytes.js';
import { canonicalJsonBytes } from '../utils/canonical-json.js';
import {
  AppInstallPayloadSchema,
  AppRemovePayloadSchema,
  type ControlEventSignature,
  ControlEventSignatureSchema,
  KeyRotatePayloadSchema,
  MemberAddPayloadSchema,
  MemberRevokePayloadSchema,
  PolicyUpdatePayloadSchema,
  SpaceLockPayloadSchema,
} from './control-log.js';

export const PROPOSALS_APP_ID = 'proposals' as const;

const DidKeySchema = z.string().refine(isValidEd25519DidKey, {
  message: 'Invalid Ed25519 did:key.',
});

export const ProposalStatusSchema = z.enum(['pending', 'committed', 'rejected']);
export type ProposalStatus = z.infer<typeof ProposalStatusSchema>;

const BaseUnsignedGovernanceEventSchema = z.object({
  spaceDid: DidKeySchema,
  seq: z.number().int().positive(),
  prev: z.array(z.string().min(1)).min(1),
  timestamp: z.string().datetime(),
});

export const UnsignedGovernanceControlEventSchema = z.discriminatedUnion('type', [
  BaseUnsignedGovernanceEventSchema.extend({
    type: z.literal('molecular/control/member.add/v1'),
    payload: MemberAddPayloadSchema,
  }),
  BaseUnsignedGovernanceEventSchema.extend({
    type: z.literal('molecular/control/member.revoke/v1'),
    payload: MemberRevokePayloadSchema,
  }),
  BaseUnsignedGovernanceEventSchema.extend({
    type: z.literal('molecular/control/app.install/v1'),
    payload: AppInstallPayloadSchema,
  }),
  BaseUnsignedGovernanceEventSchema.extend({
    type: z.literal('molecular/control/app.remove/v1'),
    payload: AppRemovePayloadSchema,
  }),
  BaseUnsignedGovernanceEventSchema.extend({
    type: z.literal('molecular/control/key.rotate/v1'),
    payload: KeyRotatePayloadSchema,
  }),
  BaseUnsignedGovernanceEventSchema.extend({
    type: z.literal('molecular/control/policy.update/v1'),
    payload: PolicyUpdatePayloadSchema,
  }),
  BaseUnsignedGovernanceEventSchema.extend({
    type: z.literal('molecular/control/space.lock/v1'),
    payload: SpaceLockPayloadSchema,
  }),
]);
export type UnsignedGovernanceControlEvent = z.infer<typeof UnsignedGovernanceControlEventSchema>;

export const GovernanceProposalSchema = z.object({
  id: z.string().min(1).max(120),
  kind: z.literal('governance'),
  spaceDid: DidKeySchema,
  proposedByDid: DidKeySchema,
  createdAt: z.string().datetime(),
  updatedAt: z.string().datetime(),
  summary: z.string().trim().max(240).optional(),
  status: ProposalStatusSchema,
  unsignedEvent: UnsignedGovernanceControlEventSchema,
  signatures: z.array(ControlEventSignatureSchema).min(1),
  rejectedByDid: DidKeySchema.optional(),
});
export type GovernanceProposal = z.infer<typeof GovernanceProposalSchema>;

export const StorefrontDraftProposalSchema = z.object({
  id: z.string().min(1).max(120),
  kind: z.literal('storefront-draft'),
  spaceDid: DidKeySchema,
  proposedByDid: DidKeySchema,
  createdAt: z.string().datetime(),
  updatedAt: z.string().datetime(),
  summary: z.string().trim().max(240).optional(),
  status: ProposalStatusSchema,
  siteDocument: SiteDocumentSchema,
  approvals: z.array(ControlEventSignatureSchema).default([]),
  rejectedByDid: DidKeySchema.optional(),
});
export type StorefrontDraftProposal = z.infer<typeof StorefrontDraftProposalSchema>;

export const SpaceProposalSchema = z.discriminatedUnion('kind', [
  GovernanceProposalSchema,
  StorefrontDraftProposalSchema,
]);
export type SpaceProposal = z.infer<typeof SpaceProposalSchema>;

function storefrontDraftApprovalBytes(
  proposalId: string,
  spaceDid: string,
  siteDocument: SiteDocument,
): Uint8Array {
  return canonicalJsonBytes({
    domain: 'molecular/proposal/storefront-draft/v1',
    proposalId,
    spaceDid,
    siteDocument,
  });
}

export function signStorefrontDraftApproval(
  proposalId: string,
  spaceDid: string,
  siteDocument: SiteDocument,
  signer: Ed25519KeyPair,
): ControlEventSignature {
  const bytes = storefrontDraftApprovalBytes(proposalId, spaceDid, siteDocument);
  return {
    signerDid: signer.did,
    sig: toBase64Url(ed25519.sign(bytes, signer.privateKey)),
  };
}

export function countValidStorefrontDraftApprovals(
  proposal: StorefrontDraftProposal,
  activeStewards: ReadonlySet<string>,
): number {
  const bytes = storefrontDraftApprovalBytes(
    proposal.id,
    proposal.spaceDid,
    proposal.siteDocument,
  );
  const verified = new Set<string>();
  for (const entry of proposal.approvals) {
    if (!activeStewards.has(entry.signerDid) || verified.has(entry.signerDid)) {
      continue;
    }
    try {
      const pubKey = decodeEd25519DidKey(entry.signerDid);
      const sigBytes = fromBase64Url(entry.sig);
      if (ed25519.verify(sigBytes, bytes, pubKey)) {
        verified.add(entry.signerDid);
      }
    } catch {
      // Ignore malformed signature entry
    }
  }
  return verified.size;
}

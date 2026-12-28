import {
  isMemberText,
  OPEN_MEMBER_LOOKUP_MAX_SUBJECTS,
  parseMemberIdentityEcho,
  STRICT_SUBJECT_MAX_UNITS,
  type MemberIdentityEcho,
  type MemberResolveResult,
} from '../../internal/identity/member-text';
import type { SignalProtocolLocalStore } from '../../types';
import type { DefaultSignalProtocolClient } from '../client';
import type { GetIdentityAssertion, IdentityAssertionRequest } from './hosted-types';

/** Metadata key prefix for the locally cached Relay-verified member identity echo. */
export const MEMBER_IDENTITY_RECORD_PREFIX = 'signalRelay.memberIdentity.v1:';

/** Minimum remaining statement lifetime (ms) to serve from the in-process cache. */
const STATEMENT_CACHE_MIN_REMAINING_MS = 60_000;

/** Signed own-account member identity statement returned by the hosted Signal Protocol Relay. */
export interface HostedSignalProtocolRelayMemberStatement {
  readonly accountAddress: string;
  readonly member: MemberIdentityEcho;
  readonly notBeforeMilliseconds: number;
  readonly notAfterMilliseconds: number;
  readonly statement: string;
  readonly signature: string;
  readonly signerCertificate: string;
}

/** Input options for requesting an own-account member identity statement (`PROVE`). */
export type HostedSignalProtocolRelayMemberStatementOptions = (
  | {
      /** A fresh identity assertion (`purpose: "refresh"` for custom-token, or a fresh provider session token). */
      readonly assertion: string;
      readonly getIdentityAssertion?: never;
    }
  | {
      /**
       * Callback invoked only when the in-process statement cache misses or is refreshed.
       * Accepts either a zero-argument callback or the same `GetIdentityAssertion`
       * callback passed to `createHostedSignalProtocolClient()`.
       */
      readonly assertion?: never;
      readonly getIdentityAssertion: GetIdentityAssertion;
    }
) & {
  /** Bypass the in-process cache and request a newly signed statement from the Relay. */
  readonly forceRefresh?: boolean;
};

/** Hosted Signal Protocol Relay member identity operations for one client. */
export interface HostedSignalProtocolRelayMemberIdentity {
  /**
   * Canonical base64url Signal Protocol Relay environment scope ID for the
   * connected hosted client. Pass this value as `signalRelayScopeId` to
   * `verifyMemberStatement` or `verifyAndBind`.
   */
  readonly signalRelayScopeId: string;
  /**
   * Returns the locally stored Relay-verified member identity echo from
   * registration, recovery, device-link transfer, or a previous statement,
   * or `null` when unavailable (for example in device-owned environments).
   */
  currentMember(): Promise<MemberIdentityEcho | null>;
  /**
   * Resolves 1 to 25 application member subjects to Relay account addresses
   * using the project environment's opt-in open member lookup (`POST /signal/v1/identity/members/resolve`).
   */
  findMembers(subjects: readonly string[]): Promise<readonly MemberResolveResult[]>;
  /**
   * Resolves a single application member subject to a Relay account address
   * using the project environment's opt-in open member lookup.
   */
  findMember(subject: string): Promise<MemberResolveResult>;
  /**
   * Requests (or returns from in-process single-flight cache) a short-lived,
   * Relay-signed own-account member identity statement (`POST /signal/v1/identity/statement`).
   */
  memberStatement(
    options: HostedSignalProtocolRelayMemberStatementOptions,
  ): Promise<HostedSignalProtocolRelayMemberStatement>;
}

/** @internal SDK-owned transport runtime bound to a hosted client via WeakMap. */
export interface HostedSignalProtocolRelayMemberIdentityRuntime {
  readonly signalRelayScopeId: string;
  readCurrentMember(): Promise<MemberIdentityEcho | null>;
  resolveMembers(subjects: readonly string[]): Promise<readonly MemberResolveResult[]>;
  issueMemberStatement(
    assertion: string,
    shouldCommit?: () => boolean,
  ): Promise<HostedSignalProtocolRelayMemberStatement>;
  readonly statementAssertionRequest?: () => IdentityAssertionRequest;
}

const runtimes = new WeakMap<
  DefaultSignalProtocolClient,
  HostedSignalProtocolRelayMemberIdentityRuntime
>();
const instances = new WeakMap<
  DefaultSignalProtocolClient,
  HostedSignalProtocolRelayMemberIdentity
>();

/** @internal Returns the store metadata key for the verified member echo of a scope digest. */
export function memberIdentityMetadataKey(scopeDigest: string): string {
  return `${MEMBER_IDENTITY_RECORD_PREFIX}${scopeDigest}`;
}

/** @internal Reads and strictly validates the stored verified member echo, or returns null. */
export async function readStoredMemberIdentity(
  storage: Pick<SignalProtocolLocalStore, 'getMetadata'>,
  scopeDigest: string,
): Promise<MemberIdentityEcho | null> {
  const raw = await storage.getMetadata(memberIdentityMetadataKey(scopeDigest));
  if (raw === null) return null;
  try {
    const parsed = parseMemberIdentityEcho(JSON.parse(raw));
    return parsed ?? null;
  } catch {
    return null;
  }
}

/** @internal Persists a Relay-verified member echo in its dedicated store record. */
export async function writeStoredMemberIdentity(
  storage: Pick<SignalProtocolLocalStore, 'setMetadata'>,
  scopeDigest: string,
  member: MemberIdentityEcho,
): Promise<void> {
  await storage.setMetadata(
    memberIdentityMetadataKey(scopeDigest),
    JSON.stringify({
      mode: member.mode,
      issuer: member.issuer,
      subject: member.subject,
    }),
  );
}

/** @internal Removes any stored member echo for a scope digest. */
export async function deleteStoredMemberIdentity(
  storage: Pick<SignalProtocolLocalStore, 'deleteMetadata'>,
  scopeDigest: string,
): Promise<void> {
  await storage.deleteMetadata(memberIdentityMetadataKey(scopeDigest));
}

/** @internal Binds the hosted transport's member identity runtime to a client instance. */
export function bindHostedSignalProtocolRelayMemberIdentityRuntime(
  client: DefaultSignalProtocolClient,
  runtime: HostedSignalProtocolRelayMemberIdentityRuntime,
): void {
  runtimes.set(client, runtime);
  instances.delete(client);
}

function assertValidSubjects(subjects: readonly string[]): readonly string[] {
  if (
    !Array.isArray(subjects) ||
    subjects.length < 1 ||
    subjects.length > OPEN_MEMBER_LOOKUP_MAX_SUBJECTS
  ) {
    throw new Error(
      `findMembers requires between 1 and ${OPEN_MEMBER_LOOKUP_MAX_SUBJECTS} subjects`,
    );
  }
  for (const subject of subjects) {
    if (!isMemberText(subject, STRICT_SUBJECT_MAX_UNITS)) {
      throw new Error('Member lookup subject is invalid');
    }
  }
  return [...subjects];
}

/**
 * Returns the hosted Signal Protocol Relay member identity handle bound to a
 * client created by `createHostedSignalProtocolClient`,
 * `resumeHostedSignalProtocolClient`, or `joinHostedSignalProtocolRelayAccount`.
 *
 * @example
 * ```ts
 * const members = hostedSignalProtocolRelayMemberIdentity(client);
 * const peer = await members.findMember('user_bob');
 * if (peer.state === 'bound') {
 *   await client.send(peer.accountAddress, 'Hello');
 * }
 * ```
 */
export function hostedSignalProtocolRelayMemberIdentity(
  client: DefaultSignalProtocolClient,
): HostedSignalProtocolRelayMemberIdentity {
  const existing = instances.get(client);
  if (existing !== undefined) return existing;
  const runtime = runtimes.get(client);
  if (runtime === undefined) {
    throw new Error(
      'Client is not bound to a hosted Signal Protocol Relay member identity runtime',
    );
  }
  let cachedStatement: HostedSignalProtocolRelayMemberStatement | undefined;
  let committedGeneration = 0;
  let nextGeneration = 0;
  let inflightStatement: Promise<HostedSignalProtocolRelayMemberStatement> | undefined;

  const findMembers = async (
    subjects: readonly string[],
  ): Promise<readonly MemberResolveResult[]> => {
    const validated = assertValidSubjects(subjects);
    return runtime.resolveMembers(validated);
  };

  const findMember = async (subject: string): Promise<MemberResolveResult> => {
    const results = await findMembers([subject]);
    const first = results[0];
    if (first === undefined) {
      throw new Error('Signal Protocol Relay returned an empty member lookup result');
    }
    return first;
  };

  const memberStatement = async (
    options: HostedSignalProtocolRelayMemberStatementOptions,
  ): Promise<HostedSignalProtocolRelayMemberStatement> => {
    const forceRefresh = options.forceRefresh === true;
    const now = Date.now();
    if (
      !forceRefresh &&
      cachedStatement !== undefined &&
      cachedStatement.notAfterMilliseconds - now >= STATEMENT_CACHE_MIN_REMAINING_MS
    ) {
      return cachedStatement;
    }
    if (!forceRefresh && inflightStatement !== undefined) {
      return inflightStatement;
    }
    const requestGeneration = ++nextGeneration;
    const run = (async (): Promise<HostedSignalProtocolRelayMemberStatement> => {
      const assertion =
        options.getIdentityAssertion !== undefined
          ? await options.getIdentityAssertion(
              runtime.statementAssertionRequest?.() ?? {
                environment: 'production',
                publishableKey: '',
                purpose: 'refresh',
                assurance: 'normal',
              },
            )
          : options.assertion;
      if (typeof assertion !== 'string' || assertion.length === 0) {
        throw new Error('A non-empty identity assertion is required for memberStatement');
      }
      const issued = await runtime.issueMemberStatement(assertion, () => {
        if (requestGeneration < committedGeneration) {
          return false;
        }
        committedGeneration = requestGeneration;
        return true;
      });
      if (requestGeneration >= committedGeneration) {
        committedGeneration = requestGeneration;
        cachedStatement = issued;
      }
      return issued;
    })();
    if (!forceRefresh) {
      inflightStatement = run;
    }
    try {
      return await run;
    } finally {
      if (inflightStatement === run) {
        inflightStatement = undefined;
      }
    }
  };

  const handle: HostedSignalProtocolRelayMemberIdentity = {
    get signalRelayScopeId(): string {
      return runtime.signalRelayScopeId;
    },
    currentMember: () => runtime.readCurrentMember(),
    findMembers,
    findMember,
    memberStatement,
  };
  instances.set(client, handle);
  return handle;
}

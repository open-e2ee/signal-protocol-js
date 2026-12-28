/** Server-side Signal Protocol Relay member identity helpers and statement verification. */
export {
  encodeMemberIdentityStatement,
  issueIdentityAssertion,
  MemberStatementVerificationError,
  resolveMembers,
  verifyAndBind,
  verifyMemberStatement,
} from '../internal/identity/server';
export { HostedSignalProtocolRelayHttpError } from '../types/errors-signal-relay-http';
export type {
  IdentityAssertionAssurance,
  IdentityAssertionPurpose,
  IdentityServerFetch,
  IdentitySigningCryptoKey,
  IdentitySigningJwk,
  IssueIdentityAssertionOptions,
  ManagedSignalRelayProfileName,
  MemberIdentityStatementFields,
  MemberStatementVerificationFailureReason,
  RelayIdentityProfileName,
  ResolveMembersOptions,
  SignedMemberIdentityStatement,
  VerifiedMemberIdentityStatement,
  VerifyMemberStatementPolicy,
} from '../internal/identity/server';
export type {
  ExternalMemberIdentityMode,
  MemberIdentityEcho,
  MemberResolveResult,
} from '../internal/identity/member-text';
export {
  BACKEND_MEMBER_RESOLVE_MAX_SUBJECTS,
  MEMBER_STATEMENT_MAX_LIFETIME_MS,
  SIGNAL_RELAY_MEMBER_STATEMENT_DOMAIN_V1,
} from '../internal/identity/member-text';

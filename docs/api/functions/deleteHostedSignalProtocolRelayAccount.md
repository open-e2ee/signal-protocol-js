[**@open-e2ee/signal-protocol-sdk**](../README.md)

***

[@open-e2ee/signal-protocol-sdk](../README.md) / deleteHostedSignalProtocolRelayAccount

# ~~Function: deleteHostedSignalProtocolRelayAccount()~~

> **deleteHostedSignalProtocolRelayAccount**(`options`): `Promise`\<[`HostedSignalProtocolRelayAccountDeletionReceipt`](../interfaces/HostedSignalProtocolRelayAccountDeletionReceipt.md)\>

Request deletion with the retained device authority. This call never registers an account.
A store without the retained device authentication or session of the hosted account
gets a `HostedSignalProtocolRelayResumeError`, and the call writes nothing and sends nothing.
Otherwise the SDK saves one operation and a secret status capability before the first status request.
Each attempt reads versioned status before submission, including after a lost response or process restart.

The saved operation binds the store to the hosted account, also when the first attempt fails
before it submits the request. Before submission, `createHostedSignalProtocolClient` runs the
strict resume of `resumeHostedSignalProtocolClient` for that account, and it reports the
`bootstrap` progress of an ordinary resume. A recovery, a re-registration, and a custom
protocol manager refuse with `DELETION_PREFLIGHT_PENDING`. After submission,
`createHostedSignalProtocolClient` and `resumeHostedSignalProtocolClient` refuse with
`DELETION_ALREADY_REQUESTED`, so that store cannot register again.
A later call continues the same operation. Only `storage.clearAllKeys()` discards the binding,
and then the SDK keeps no record of a deletion that the Relay may have received.

To register the person again with device-owned identity, read the deletion with
`readHostedSignalProtocolRelayAccountDeletion` until the receipt has `purgeState: 'complete'` and a
`capacityRelease` other than `'pending'`. Then call `storage.clearAllKeys()`, and register with the
same store. The registration makes a new account with a new identity and a new account address.
Contacts of the deleted account do not reach the new account.

In the SDK store adapters, `storage.clearAllKeys()` deletes each record of the store. These records
include the protocol identity, the device-owned identity key, the device session, and the deletion
intent with its status capability. After the clear, the SDK cannot retry the deletion request or
read its status. `readHostedSignalProtocolRelayAccountDeletion` throws `DELETION_INTENT_UNAVAILABLE`.
Before the store registers again, this call throws `HostedSignalProtocolRelayResumeError`. After
the store registers again, this call asks the Relay to delete the new account. The SDK does not
enforce the order, so do not clear the store before that receipt.

The Relay refuses a registration with an identity of a deleted account. Examples are a store copy
that holds the device-owned identity key of the deleted account, and the same subject of an
application-bound identity. The SDK throws `HostedSignalProtocolRelayHttpError` with the code
`AUTHORITY_DENIED`. With application-bound identity, the Relay refuses the same subject after the
deletion. To register the person again, clear the store and use a different subject that has no
account. The registration then makes a new account.

Acknowledgment and `capacityRelease: 'pending'` do not confirm a free slot.
Only `capacityRelease: 'released'` confirms release. No timer infers release.
The call preserves identities, protocol state, and failed deletion intents.

## Parameters

### options

[`HostedSignalProtocolRelayAccountDeletionOptions`](../interfaces/HostedSignalProtocolRelayAccountDeletionOptions.md)

## Returns

`Promise`\<[`HostedSignalProtocolRelayAccountDeletionReceipt`](../interfaces/HostedSignalProtocolRelayAccountDeletionReceipt.md)\>

## Throws

HostedSignalProtocolRelayResumeError `RETAINED_DEVICE_AUTHENTICATION_UNAVAILABLE` or
`RETAINED_SESSION_UNAVAILABLE` when the store does not retain the hosted account.

## Throws

HostedSignalProtocolRelayAccountDeletionError `DELETION_UNSUPPORTED` when the Relay
has no versioned deletion receipt route, and `DELETION_STATE_INVALID` when the stored intent
or a Relay receipt is invalid.

## Throws

HostedSignalProtocolRelayHttpError `404` with code `NOT_FOUND` when the Relay refuses
the deletion request, or has no status for a submitted operation. The intent stays, and a later
call reads its status again. Each other Relay refusal also keeps its own error.

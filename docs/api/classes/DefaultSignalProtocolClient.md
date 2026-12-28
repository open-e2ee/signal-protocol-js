[**@open-e2ee/signal-protocol-sdk**](../README.md)

***

[@open-e2ee/signal-protocol-sdk](../README.md) / DefaultSignalProtocolClient

# ~~Class: DefaultSignalProtocolClient~~

Modern Signal Protocol client.

## Deprecated

Direct `DefaultSignalProtocolClient` root export is removed in v16.0.0.
Use `createSignalProtocolClient()` from `@open-e2ee/signal-protocol-sdk` (or
`createRelayClient()` from `@open-e2ee/signal-protocol-sdk/relay`).

## Implements

- [`SignalProtocolClient`](../interfaces/SignalProtocolClient.md)

## Properties

### ~~deviceId~~

> `readonly` **deviceId**: `number`

Device ID for this client instance (1 = primary, 2-5 = linked)

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`deviceId`](../interfaces/SignalProtocolClient.md#deviceid)

***

### ~~logger~~

> `readonly` **logger**: `Required`\<[`Logger`](../interfaces/Logger.md)\>

Resolved logger for this client instance.

This is the client-scoped logger used throughout the Signal Protocol runtime.

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`logger`](../interfaces/SignalProtocolClient.md#logger)

***

### ~~media~~

> `readonly` **media**: [`SignalProtocolClientMedia`](../interfaces/SignalProtocolClientMedia.md)

Durable media job facade backed by the configured Signal Protocol local store.

Use this for background-safe attachment uploads, downloads, and cleanup
when the app provides media lifecycle callbacks in `config.media`.

## Accessors

### ~~contentRecoveryStatus~~

#### Get Signature

> **get** **contentRecoveryStatus**(): [`ContentRecoveryStatus`](../interfaces/ContentRecoveryStatus.md)

Whether this client keeps resendable content to answer retry requests.

##### Returns

[`ContentRecoveryStatus`](../interfaces/ContentRecoveryStatus.md)

Whether this client keeps resendable content to answer retry requests.

The client decides at creation, from the `protection` that the local
store declares and from `protocol.contentRecovery`. When `enabled` is
false, `reason` says why, and the client deletes any resendable content
that the store already holds.

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`contentRecoveryStatus`](../interfaces/SignalProtocolClient.md#contentrecoverystatus)

***

### ~~isSealedSenderEnabled~~

#### Get Signature

> **get** **isSealedSenderEnabled**(): `boolean`

Whether the client enables and configures sealed sender.

##### Returns

`boolean`

***

### ~~relayConnectionState~~

#### Get Signature

> **get** **relayConnectionState**(): [`SignalProtocolRelayConnectionState`](../interfaces/SignalProtocolRelayConnectionState.md)

The connection state of the relay subscription. Reads `stopped` when no

##### Returns

[`SignalProtocolRelayConnectionState`](../interfaces/SignalProtocolRelayConnectionState.md)

The connection state of the relay subscription.

It reads `stopped` before `startRelaySubscription()`, after
`stopRelaySubscription()`, and when no relay is configured.
Use it for a local indicator of this device's connection.

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`relayConnectionState`](../interfaces/SignalProtocolClient.md#relayconnectionstate)

***

### ~~syncStatus~~

#### Get Signature

> **get** **syncStatus**(): `"synced"` \| `"failed"` \| `"none"`

##### Returns

`"synced"` \| `"failed"` \| `"none"`

***

### ~~userId~~

#### Get Signature

> **get** **userId**(): `string`

Get user ID for this client instance

##### Returns

`string`

User ID for this client instance

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`userId`](../interfaces/SignalProtocolClient.md#userid)

## Methods

### ~~acceptGroupMemberInvitation()~~

> **acceptGroupMemberInvitation**(`groupId`): `Promise`\<`void`\>

Accept this client's pending profile-key invitation.

#### Parameters

##### groupId

[`GroupId`](../type-aliases/GroupId.md)

#### Returns

`Promise`\<`void`\>

***

### ~~acceptIdentityRotation()~~

> **acceptIdentityRotation**(`userId`, `identity`, `identityType?`): `Promise`\<[`ContactIdentityRecord`](../namespaces/keys/interfaces/ContactIdentityRecord.md)\>

Accept an authenticated composite-identity rotation and reset bound sessions.

#### Parameters

##### userId

`string`

##### identity

[`CompositeIdentityV1`](../namespaces/keys/interfaces/CompositeIdentityV1.md)

##### identityType?

[`IdentityType`](../namespaces/keys/type-aliases/IdentityType.md) = `'aci'`

#### Returns

`Promise`\<[`ContactIdentityRecord`](../namespaces/keys/interfaces/ContactIdentityRecord.md)\>

***

### ~~addGroupMember()~~

> **addGroupMember**(`groupId`, `editorAci`, `member`): `Promise`\<`void`\>

Add a member to a group.

#### Parameters

##### groupId

[`GroupId`](../type-aliases/GroupId.md)

##### editorAci

`Uint8Array`

##### member

[`GroupMemberInput`](../type-aliases/GroupMemberInput.md)

#### Returns

`Promise`\<`void`\>

***

### ~~address()~~

> **address**(): [`ProtocolAddress`](../interfaces/ProtocolAddress.md)

Get the ProtocolAddress for this client's device.

#### Returns

[`ProtocolAddress`](../interfaces/ProtocolAddress.md)

***

### ~~archiveSession()~~

> **archiveSession**(`remoteAddress`): `Promise`\<`void`\>

Archive a session after a stale-device response.

#### Parameters

##### remoteAddress

[`ProtocolAddress`](../interfaces/ProtocolAddress.md)

#### Returns

`Promise`\<`void`\>

***

### ~~checkContactKeyTransparency()~~

> **checkContactKeyTransparency**(`userId`): `Promise`\<[`KeyTransparencyCheckOutcome`](../type-aliases/KeyTransparencyCheckOutcome.md)\>

Check the pinned identity of a contact against the identity log of the

#### Parameters

##### userId

`string`

#### Returns

`Promise`\<[`KeyTransparencyCheckOutcome`](../type-aliases/KeyTransparencyCheckOutcome.md)\>

***

### ~~checkPreKeyStatus()~~

> **checkPreKeyStatus**(): `Promise`\<[`PreKeyStatusResult`](../interfaces/PreKeyStatusResult.md)\>

Check prekey status and trigger warning if running low

#### Returns

`Promise`\<[`PreKeyStatusResult`](../interfaces/PreKeyStatusResult.md)\>

***

### ~~cleanupExpiredKeys()~~

> **cleanupExpiredKeys**(`remoteAddress`): `Promise`\<`boolean`\>

Clean up expired message keys for a session

#### Parameters

##### remoteAddress

[`ProtocolAddress`](../interfaces/ProtocolAddress.md)

#### Returns

`Promise`\<`boolean`\>

***

### ~~cleanupExpiredSesameSessions()~~

> **cleanupExpiredSesameSessions**(): `Promise`\<`number`\>

Cleanup expired Sesame sessions

#### Returns

`Promise`\<`number`\>

***

### ~~clearAllData()~~

> **clearAllData**(): `Promise`\<`void`\>

Clear all encryption data

#### Returns

`Promise`\<`void`\>

***

### ~~completeReceive()~~

> **completeReceive**(`messageId`): `Promise`\<`void`\>

Complete a helper receive: delete its receive record and mark its

#### Parameters

##### messageId

`string`

#### Returns

`Promise`\<`void`\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`completeReceive`](../interfaces/SignalProtocolClient.md#completereceive)

***

### ~~confirmSafetyNumber()~~

> **confirmSafetyNumber**(`confirmation`): `Promise`\<`void`\>

Confirm an authenticated comparison of the currently displayed tuple.

#### Parameters

##### confirmation

[`SafetyNumberConfirmation`](../interfaces/SafetyNumberConfirmation.md)

#### Returns

`Promise`\<`void`\>

***

### ~~createGroup()~~

> **createGroup**(`creatorAci`, `creatorProfileKey`, `members`, `title`, `options?`): `Promise`\<\{ `groupId`: [`GroupId`](../type-aliases/GroupId.md); `masterKey`: `Uint8Array`; \}\>

Create a new group.

#### Parameters

##### creatorAci

`Uint8Array`

##### creatorProfileKey

`Uint8Array`

##### members

[`GroupMemberInput`](../type-aliases/GroupMemberInput.md)[]

##### title

`string`

##### options?

###### accessControl?

`Partial`\<`AccessControl`\>

###### avatarUrl?

`string`

###### description?

`string`

###### disappearingMessagesDuration?

`number`

#### Returns

`Promise`\<\{ `groupId`: [`GroupId`](../type-aliases/GroupId.md); `masterKey`: `Uint8Array`; \}\>

***

### ~~createGroupInviteLink()~~

> **createGroupInviteLink**(`groupId`, `editorAci`): `Promise`\<`string`\>

Create an invite link for a group.

#### Parameters

##### groupId

[`GroupId`](../type-aliases/GroupId.md)

##### editorAci

`Uint8Array`

#### Returns

`Promise`\<`string`\>

***

### ~~createGroupSenderKey()~~

> **createGroupSenderKey**(`groupId`): `Promise`\<\{ `distributionMessage`: [`SenderKeyDistributionMessage`](../interfaces/SenderKeyDistributionMessage.md); `senderKeyId`: `string`; \}\>

Create a new sender key for group messaging

#### Parameters

##### groupId

`string`

#### Returns

`Promise`\<\{ `distributionMessage`: [`SenderKeyDistributionMessage`](../interfaces/SenderKeyDistributionMessage.md); `senderKeyId`: `string`; \}\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`createGroupSenderKey`](../interfaces/SignalProtocolClient.md#creategroupsenderkey)

***

### ~~declineGroupMemberInvitation()~~

> **declineGroupMemberInvitation**(`groupId`, `identity?`): `Promise`\<`void`\>

Decline this account's ACI- or PNI-keyed pending invitation.

#### Parameters

##### groupId

[`GroupId`](../type-aliases/GroupId.md)

##### identity?

`"aci"` \| `"pni"`

#### Returns

`Promise`\<`void`\>

***

### ~~decryptEnvelope()~~

> **decryptEnvelope**(`envelope`): `Promise`\<\{ `groupContext?`: [`GroupContentContext`](../interfaces/GroupContentContext.md); `plaintext`: `string`; \}\>

Decrypt one envelope with no receive record.

#### Parameters

##### envelope

[`IncomingEnvelope`](../interfaces/IncomingEnvelope.md)

#### Returns

`Promise`\<\{ `groupContext?`: [`GroupContentContext`](../interfaces/GroupContentContext.md); `plaintext`: `string`; \}\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`decryptEnvelope`](../interfaces/SignalProtocolClient.md#decryptenvelope)

***

### ~~decryptFile()~~

> **decryptFile**(`remoteAddress`, `encryptedBlob`, `encryptedKey`): `Promise`\<`Blob`\>

Decrypt file blob

#### Parameters

##### remoteAddress

[`ProtocolAddress`](../interfaces/ProtocolAddress.md)

##### encryptedBlob

`Blob`

##### encryptedKey

[`Ciphertext`](../type-aliases/Ciphertext.md)

#### Returns

`Promise`\<`Blob`\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`decryptFile`](../interfaces/SignalProtocolClient.md#decryptfile)

***

### ~~decryptFiles()~~

> **decryptFiles**(`remoteAddress`, `files`): `Promise`\<`Blob`[]\>

Decrypt multiple files in batch

#### Parameters

##### remoteAddress

[`ProtocolAddress`](../interfaces/ProtocolAddress.md)

##### files

`object`[]

#### Returns

`Promise`\<`Blob`[]\>

***

### ~~decryptMessage()~~

> **decryptMessage**(`remoteAddress`, `ciphertext`): `Promise`\<`string`\>

Decrypt a message from a session

#### Parameters

##### remoteAddress

[`ProtocolAddress`](../interfaces/ProtocolAddress.md)

##### ciphertext

[`Ciphertext`](../type-aliases/Ciphertext.md)

#### Returns

`Promise`\<`string`\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`decryptMessage`](../interfaces/SignalProtocolClient.md#decryptmessage)

***

### ~~decryptMessages()~~

> **decryptMessages**(`remoteAddress`, `ciphertexts`): `Promise`\<`string`[]\>

Decrypt multiple messages in batch

#### Parameters

##### remoteAddress

[`ProtocolAddress`](../interfaces/ProtocolAddress.md)

##### ciphertexts

[`Ciphertext`](../type-aliases/Ciphertext.md)[]

#### Returns

`Promise`\<`string`[]\>

***

### ~~deleteGroupSenderKey()~~

> **deleteGroupSenderKey**(`groupId`): `Promise`\<`void`\>

Delete sender key when leaving a group

#### Parameters

##### groupId

`string`

#### Returns

`Promise`\<`void`\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`deleteGroupSenderKey`](../interfaces/SignalProtocolClient.md#deletegroupsenderkey)

***

### ~~deleteRemoteAttachment()~~

> **deleteRemoteAttachment**(`attachment`, `options?`): `Promise`\<`void`\>

Delete the encrypted remote object referenced by an attachment pointer.

This only touches the remote object store. The application must delete
app-owned local message rows and local media caches.

#### Parameters

##### attachment

[`MediaAttachmentPointer`](../interfaces/MediaAttachmentPointer.md)

##### options?

`Pick`\<[`AttachmentTransferOptions`](../interfaces/AttachmentTransferOptions.md), `"signal"` \| `"onProgress"`\>

#### Returns

`Promise`\<`void`\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`deleteRemoteAttachment`](../interfaces/SignalProtocolClient.md#deleteremoteattachment)

***

### ~~deleteSession()~~

> **deleteSession**(`remoteAddress`): `Promise`\<`void`\>

Delete a session

#### Parameters

##### remoteAddress

[`ProtocolAddress`](../interfaces/ProtocolAddress.md)

#### Returns

`Promise`\<`void`\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`deleteSession`](../interfaces/SignalProtocolClient.md#deletesession)

***

### ~~discardPendingReceive()~~

> **discardPendingReceive**(`messageId`): `Promise`\<[`PendingReceive`](../interfaces/PendingReceive.md) \| `null`\>

Remove one stored receive that the application gives up on, such as a

#### Parameters

##### messageId

`string`

#### Returns

`Promise`\<[`PendingReceive`](../interfaces/PendingReceive.md) \| `null`\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`discardPendingReceive`](../interfaces/SignalProtocolClient.md#discardpendingreceive)

***

### ~~distributeGroupSenderKey()~~

> **distributeGroupSenderKey**(`groupId`, `memberUserIds`): `Promise`\<`void`\>

Distribute sender key to all group members.

#### Parameters

##### groupId

`string`

##### memberUserIds

`string`[]

#### Returns

`Promise`\<`void`\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`distributeGroupSenderKey`](../interfaces/SignalProtocolClient.md#distributegroupsenderkey)

***

### ~~distributeSenderKeyToUser()~~

> **distributeSenderKeyToUser**(`groupId`, `recipientUserId`): `Promise`\<`void`\>

Distribute sender key to a specific user via pairwise encryption.

#### Parameters

##### groupId

`string`

##### recipientUserId

`string`

#### Returns

`Promise`\<`void`\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`distributeSenderKeyToUser`](../interfaces/SignalProtocolClient.md#distributesenderkeytouser)

***

### ~~downloadAttachment()~~

> **downloadAttachment**(`attachment`, `options?`): `Promise`\<[`ResolvedMediaAttachment`](../interfaces/ResolvedMediaAttachment.md)\>

Download, verify, and decrypt an uploaded attachment pointer.

The client validates pointer metadata, verifies the encrypted blob digest,
and only returns plaintext after streaming AEAD authentication succeeds.

#### Parameters

##### attachment

[`MediaAttachmentPointer`](../interfaces/MediaAttachmentPointer.md)

##### options?

[`AttachmentTransferOptions`](../interfaces/AttachmentTransferOptions.md)

#### Returns

`Promise`\<[`ResolvedMediaAttachment`](../interfaces/ResolvedMediaAttachment.md)\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`downloadAttachment`](../interfaces/SignalProtocolClient.md#downloadattachment)

***

### ~~encryptFile()~~

> **encryptFile**(`remoteAddress`, `fileBlob`, `mimeType?`): `Promise`\<\{ `encryptedBlob`: `Blob`; `encryptedKey`: [`Ciphertext`](../type-aliases/Ciphertext.md); `keyId`: `string`; \}\>

Encrypt file blob with two-layer encryption

#### Parameters

##### remoteAddress

[`ProtocolAddress`](../interfaces/ProtocolAddress.md)

##### fileBlob

`Blob`

##### mimeType?

`string`

#### Returns

`Promise`\<\{ `encryptedBlob`: `Blob`; `encryptedKey`: [`Ciphertext`](../type-aliases/Ciphertext.md); `keyId`: `string`; \}\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`encryptFile`](../interfaces/SignalProtocolClient.md#encryptfile)

***

### ~~encryptFiles()~~

> **encryptFiles**(`remoteAddress`, `files`): `Promise`\<`object`[]\>

Encrypt multiple files in batch

#### Parameters

##### remoteAddress

[`ProtocolAddress`](../interfaces/ProtocolAddress.md)

##### files

`object`[]

#### Returns

`Promise`\<`object`[]\>

***

### ~~encryptGroupMessage()~~

> **encryptGroupMessage**(`groupId`, `plaintext`): `Promise`\<`Uint8Array`\<`ArrayBufferLike`\>\>

Encrypt a message for group using sender key (O(1) encryption)

#### Parameters

##### groupId

`string`

##### plaintext

`string`

#### Returns

`Promise`\<`Uint8Array`\<`ArrayBufferLike`\>\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`encryptGroupMessage`](../interfaces/SignalProtocolClient.md#encryptgroupmessage)

***

### ~~encryptMessage()~~

> **encryptMessage**(`remoteAddress`, `plaintext`): `Promise`\<[`Ciphertext`](../type-aliases/Ciphertext.md)\>

Encrypt a message for a remote address

#### Parameters

##### remoteAddress

[`ProtocolAddress`](../interfaces/ProtocolAddress.md)

Remote party's protocol address (userId:deviceId)

##### plaintext

`string`

Message to encrypt

#### Returns

`Promise`\<[`Ciphertext`](../type-aliases/Ciphertext.md)\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`encryptMessage`](../interfaces/SignalProtocolClient.md#encryptmessage)

***

### ~~encryptMessages()~~

> **encryptMessages**(`remoteAddress`, `plaintexts`): `Promise`\<[`Ciphertext`](../type-aliases/Ciphertext.md)[]\>

Encrypt multiple messages in batch

#### Parameters

##### remoteAddress

[`ProtocolAddress`](../interfaces/ProtocolAddress.md)

##### plaintexts

`string`[]

#### Returns

`Promise`\<[`Ciphertext`](../type-aliases/Ciphertext.md)[]\>

***

### ~~establishSession()~~

> **establishSession**(`remoteAddress`, `prekeyBundle`, `recipientIdentityType?`): `Promise`\<`void`\>

Establish a new session with a specific remote device.

#### Parameters

##### remoteAddress

[`ProtocolAddress`](../interfaces/ProtocolAddress.md)

##### prekeyBundle

[`PreKeyBundle`](../interfaces/PreKeyBundle.md)

##### recipientIdentityType?

[`IdentityType`](../namespaces/keys/type-aliases/IdentityType.md) = `'aci'`

#### Returns

`Promise`\<`void`\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`establishSession`](../interfaces/SignalProtocolClient.md#establishsession)

***

### ~~fetchSenderCertificate()~~

> **fetchSenderCertificate**(): `Promise`\<`string`\>

Fetch (or return cached) sender certificate for sealed sender.

#### Returns

`Promise`\<`string`\>

***

### ~~forceCompleteKeyReset()~~

> **forceCompleteKeyReset**(): `Promise`\<[`ForceKeyResetResult`](../interfaces/ForceKeyResetResult.md)\>

Force complete key reset (development/debugging only).

#### Returns

`Promise`\<[`ForceKeyResetResult`](../interfaces/ForceKeyResetResult.md)\>

***

### ~~forgetSentContent()~~

> **forgetSentContent**(`clientMessageId`): `Promise`\<`boolean`\>

Delete the resendable content of one group send.

The client keeps the content of a resendable group send to answer a
retry request, until each recipient device confirms it with an E2EE
delivery receipt or the retention ends. Call this method when the
application deletes the message, so a later retry request gets no
content. The method does not delete pairwise message records.

#### Parameters

##### clientMessageId

`string`

The `clientMessageId` of the send

#### Returns

`Promise`\<`boolean`\>

True when the client held content for the send

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`forgetSentContent`](../interfaces/SignalProtocolClient.md#forgetsentcontent)

***

### ~~getGroupInitStatus()~~

> **getGroupInitStatus**(`groupId`): `Promise`\<[`GroupInitStatus`](../type-aliases/GroupInitStatus.md) \| `null`\>

Get the init status of a group on this device.

#### Parameters

##### groupId

[`GroupId`](../type-aliases/GroupId.md)

#### Returns

`Promise`\<[`GroupInitStatus`](../type-aliases/GroupInitStatus.md) \| `null`\>

***

### ~~getGroupSenderKeyDistribution()~~

> **getGroupSenderKeyDistribution**(`groupId`): `Promise`\<[`SenderKeyDistributionMessage`](../interfaces/SenderKeyDistributionMessage.md) \| `null`\>

Get the current sender key distribution message for a group

#### Parameters

##### groupId

`string`

#### Returns

`Promise`\<[`SenderKeyDistributionMessage`](../interfaces/SenderKeyDistributionMessage.md) \| `null`\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`getGroupSenderKeyDistribution`](../interfaces/SignalProtocolClient.md#getgroupsenderkeydistribution)

***

### ~~getGroupSenderKeyStats()~~

> **getGroupSenderKeyStats**(`groupId`, `senderId`, `senderDeviceId`): `Promise`\<\{ `chainIndex`: `number`; `generation`: `number`; `skippedKeysCount`: `number`; \}\>

Get statistics for a group sender key.

#### Parameters

##### groupId

`string`

##### senderId

`string`

##### senderDeviceId

`number`

#### Returns

`Promise`\<\{ `chainIndex`: `number`; `generation`: `number`; `skippedKeysCount`: `number`; \}\>

***

### ~~getGroupState()~~

> **getGroupState**(`groupId`): `Promise`\<[`DecryptedGroup`](../interfaces/DecryptedGroup.md)\>

Get decrypted group state (from cache or server).

#### Parameters

##### groupId

[`GroupId`](../type-aliases/GroupId.md)

#### Returns

`Promise`\<[`DecryptedGroup`](../interfaces/DecryptedGroup.md)\>

***

### ~~getIdentityPublicKey()~~

> **getIdentityPublicKey**(): `Promise`\<[`PublicKey`](../type-aliases/PublicKey.md)\>

Get client's identity public key

#### Returns

`Promise`\<[`PublicKey`](../type-aliases/PublicKey.md)\>

***

### ~~getPendingRecipients()~~

> **getPendingRecipients**(`clientMessageId`): `Promise`\<`SendLogDevice`[]\>

The recipient devices of a resendable group send that have not
confirmed it with an E2EE delivery receipt.

A device leaves the list when its E2EE delivery receipt arrives. A Relay
delivery receipt does not remove it, because a device also acknowledges
a copy that it could not decrypt. The list is empty after the retention
ends, after `forgetSentContent`, and for a send that the client did not
log.

#### Parameters

##### clientMessageId

`string`

The `clientMessageId` of the send

#### Returns

`Promise`\<`SendLogDevice`[]\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`getPendingRecipients`](../interfaces/SignalProtocolClient.md#getpendingrecipients)

***

### ~~getSesameStats()~~

> **getSesameStats**(): `Promise`\<[`SesameStats`](../interfaces/SesameStats.md)\>

Get Sesame session statistics (for debugging)

#### Returns

`Promise`\<[`SesameStats`](../interfaces/SesameStats.md)\>

***

### ~~getSessionHealth()~~

> **getSessionHealth**(`userId`): `Promise`\<[`SessionHealthResult`](../interfaces/SessionHealthResult.md)\>

Get health status for encryption sessions with a specific user.

#### Parameters

##### userId

`string`

#### Returns

`Promise`\<[`SessionHealthResult`](../interfaces/SessionHealthResult.md)\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`getSessionHealth`](../interfaces/SignalProtocolClient.md#getsessionhealth)

***

### ~~getStats()~~

> **getStats**(): `Promise`\<\{ `hasIdentityKey`: `boolean`; `oneTimePreKeysCount`: `number`; `sessionCount`: `number`; \}\>

Get encryption statistics

#### Returns

`Promise`\<\{ `hasIdentityKey`: `boolean`; `oneTimePreKeysCount`: `number`; `sessionCount`: `number`; \}\>

***

### ~~handleGroupMembershipChange()~~

> **handleGroupMembershipChange**(`groupId`, `change`): `Promise`\<\{ `distributionMessage?`: [`SenderKeyDistributionMessage`](../interfaces/SenderKeyDistributionMessage.md); `rotated`: `boolean`; \}\>

Handle group membership change with appropriate sender key actions.

#### Parameters

##### groupId

`string`

##### change

`"member_added"` \| `"member_removed"` \| `"metadata_changed"`

#### Returns

`Promise`\<\{ `distributionMessage?`: [`SenderKeyDistributionMessage`](../interfaces/SenderKeyDistributionMessage.md); `rotated`: `boolean`; \}\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`handleGroupMembershipChange`](../interfaces/SignalProtocolClient.md#handlegroupmembershipchange)

***

### ~~hasGroupSenderKey()~~

> **hasGroupSenderKey**(`groupId`): `Promise`\<`boolean`\>

Check if we have a sender key for a group

#### Parameters

##### groupId

`string`

#### Returns

`Promise`\<`boolean`\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`hasGroupSenderKey`](../interfaces/SignalProtocolClient.md#hasgroupsenderkey)

***

### ~~hasSession()~~

> **hasSession**(`remoteAddress`): `Promise`\<`boolean`\>

Check if a session exists

#### Parameters

##### remoteAddress

[`ProtocolAddress`](../interfaces/ProtocolAddress.md)

#### Returns

`Promise`\<`boolean`\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`hasSession`](../interfaces/SignalProtocolClient.md#hassession)

***

### ~~isInitialized()~~

> **isInitialized**(): `Promise`\<`boolean`\>

Check whether the client completed initialization

#### Returns

`Promise`\<`boolean`\>

***

### ~~joinGroupViaInviteLink()~~

> **joinGroupViaInviteLink**(`url`, `userAci`, `userProfileKey`): `Promise`\<\{ `groupId`: [`GroupId`](../type-aliases/GroupId.md); `status`: `"joined"` \| `"pending_approval"`; \}\>

Join a group via invite link.

#### Parameters

##### url

`string`

##### userAci

`Uint8Array`

##### userProfileKey

`Uint8Array`

#### Returns

`Promise`\<\{ `groupId`: [`GroupId`](../type-aliases/GroupId.md); `status`: `"joined"` \| `"pending_approval"`; \}\>

***

### ~~leaveGroup()~~

> **leaveGroup**(`groupId`, `userAci`): `Promise`\<`void`\>

Leave a group.

#### Parameters

##### groupId

[`GroupId`](../type-aliases/GroupId.md)

##### userAci

`Uint8Array`

#### Returns

`Promise`\<`void`\>

***

### ~~listPendingReceives()~~

> **listPendingReceives**(`query?`): `Promise`\<\{ `items`: [`PendingReceive`](../interfaces/PendingReceive.md)[]; `next?`: `string`; \}\>

List the stored receives in arrival order, one page at a time. A receive

#### Parameters

##### query?

###### after?

`string`

###### limit?

`number`

###### ready?

`boolean`

#### Returns

`Promise`\<\{ `items`: [`PendingReceive`](../interfaces/PendingReceive.md)[]; `next?`: `string`; \}\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`listPendingReceives`](../interfaces/SignalProtocolClient.md#listpendingreceives)

***

### ~~markAsRead()~~

> **markAsRead**(`messageId`): `Promise`\<`void`\>

Mark a message as read/delivered

#### Parameters

##### messageId

`string`

#### Returns

`Promise`\<`void`\>

***

### ~~processGroupSenderKeyDistribution()~~

> **processGroupSenderKeyDistribution**(`groupId`, `senderId`, `senderDeviceId`, `message`): `Promise`\<`void`\>

Process a sender key distribution message from another group member

#### Parameters

##### groupId

`string`

##### senderId

`string`

##### senderDeviceId

`number`

##### message

[`SenderKeyDistributionMessage`](../interfaces/SenderKeyDistributionMessage.md)

#### Returns

`Promise`\<`void`\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`processGroupSenderKeyDistribution`](../interfaces/SignalProtocolClient.md#processgroupsenderkeydistribution)

***

### ~~processIncomingEnvelope()~~

> **processIncomingEnvelope**(`envelope`, `options?`): `Promise`\<[`ReceiveOutcome`](../type-aliases/ReceiveOutcome.md)\>

Process an incoming encrypted message envelope.

#### Parameters

##### envelope

[`IncomingEnvelope`](../interfaces/IncomingEnvelope.md)

##### options?

[`ProcessEnvelopeOptions`](../interfaces/ProcessEnvelopeOptions.md)

#### Returns

`Promise`\<[`ReceiveOutcome`](../type-aliases/ReceiveOutcome.md)\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`processIncomingEnvelope`](../interfaces/SignalProtocolClient.md#processincomingenvelope)

***

### ~~processIncomingEnvelopes()~~

> **processIncomingEnvelopes**(`envelopes`, `options?`): `Promise`\<(\{ `envelope`: [`IncomingEnvelope`](../interfaces/IncomingEnvelope.md); `outcome`: [`ReceiveOutcome`](../type-aliases/ReceiveOutcome.md); \} \| \{ `envelope`: [`IncomingEnvelope`](../interfaces/IncomingEnvelope.md); `error`: `Error`; \})[]\>

Process multiple incoming encrypted message envelopes.

#### Parameters

##### envelopes

[`IncomingEnvelope`](../interfaces/IncomingEnvelope.md)[]

##### options?

[`ProcessEnvelopeOptions`](../interfaces/ProcessEnvelopeOptions.md)

#### Returns

`Promise`\<(\{ `envelope`: [`IncomingEnvelope`](../interfaces/IncomingEnvelope.md); `outcome`: [`ReceiveOutcome`](../type-aliases/ReceiveOutcome.md); \} \| \{ `envelope`: [`IncomingEnvelope`](../interfaces/IncomingEnvelope.md); `error`: `Error`; \})[]\>

***

### ~~processPendingReceives()~~

> **processPendingReceives**(`options?`): `Promise`\<\{ `processed`: `number`; `remaining`: `number`; \}\>

Run one pass of the receive queue now, and stop between records at the

#### Parameters

##### options?

###### deadlineMs?

`number`

#### Returns

`Promise`\<\{ `processed`: `number`; `remaining`: `number`; \}\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`processPendingReceives`](../interfaces/SignalProtocolClient.md#processpendingreceives)

***

### ~~receive()~~

> **receive**(`message`): `Promise`\<`string`\>

Receive and decrypt message from another device (multi-device support)

#### Parameters

##### message

[`SesameMessage`](../interfaces/SesameMessage.md)

#### Returns

`Promise`\<`string`\>

***

### ~~receiveIncomingEnvelopes()~~

> **receiveIncomingEnvelopes**(`envelopes`): `Promise`\<\{ `failedMessageIds`: `string`[]; `processedMessageIds`: `string`[]; \}\>

Receive a pulled batch through the subscription content handler.

#### Parameters

##### envelopes

[`IncomingEnvelope`](../interfaces/IncomingEnvelope.md)[]

#### Returns

`Promise`\<\{ `failedMessageIds`: `string`[]; `processedMessageIds`: `string`[]; \}\>

***

### ~~registerHook()~~

> **registerHook**\<`K`\>(`name`, `callback`): `void`

Register a hook callback after construction

#### Type Parameters

##### K

`K` *extends* keyof [`SignalProtocolClientHooks`](../interfaces/SignalProtocolClientHooks.md)

#### Parameters

##### name

`K`

##### callback

`NonNullable`\<[`SignalProtocolClientHooks`](../interfaces/SignalProtocolClientHooks.md)\[`K`\]\>

#### Returns

`void`

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`registerHook`](../interfaces/SignalProtocolClient.md#registerhook)

***

### ~~removeGroupMember()~~

> **removeGroupMember**(`groupId`, `editorAci`, `targetAci`): `Promise`\<`void`\>

Remove a member from a group. Triggers sender key rotation.

#### Parameters

##### groupId

[`GroupId`](../type-aliases/GroupId.md)

##### editorAci

`Uint8Array`

##### targetAci

`Uint8Array`

#### Returns

`Promise`\<`void`\>

***

### ~~resendMessage()~~

> **resendMessage**(`clientMessageId`): `Promise`\<[`SendResult`](../interfaces/SendResult.md)\>

Post a send again, as a new message, after it ended at its posting
deadline without acceptance.

Call it only for a send whose `send()` threw `SendAcceptanceUnknownError`
or `SendNeverAcceptedBySignalProtocolRelayError`, or whose `onSendOutcome` event gave
`failed` or `acceptance-unknown`. The resend keeps the `clientMessageId`,
the client timestamp and the content of the send. It encrypts the content
again for each recipient device that the Relay did not accept, and posts
each copy under the message ID `<clientMessageId>:manual:N`, N from 1. The
receive queue of a recipient device that already holds the message drops
the copy by its sender and its client timestamp, from any device of the
sender. The drop needs the timestamp that the content adapter reads from
the message. Content with no timestamp, such as raw string or byte
content, takes no drop key, and a recipient that holds it receives the
copy again. The recipient records the message with the completion of its
receive record, or, when a receipt is due, right after the receipt-due
write and again with the completion of the receipt. The record expires
after 60 days. The caller-origin receive path gives every decrypted
message to the caller, and a caller that keeps its own records removes a
copy itself.

Only a send younger than 30 days takes a new resend. An open resend of
an older send still posts until its own deadline.

The resend is a new Relay operation with its own operation epoch, so the
Relay can charge a resend as a new message. It has its own posting
deadline, 24 hours after the call. Until that deadline, a later call
posts the same resend again, and the SDK send driver posts it again
after a restart. At the deadline it ends: `onSendOutcome` reports its end
once, with `manualResend` set. With `acceptance-unknown`, the resend
might have arrived.

The content must still be stored: the message record of the send, or
its send log entry for a resendable group send. A resend of a group send
posts the content of its send log entry, so each copy carries the group
context of the original send, not the current one.

#### Parameters

##### clientMessageId

`string`

The `clientMessageId` of the send

#### Returns

`Promise`\<[`SendResult`](../interfaces/SendResult.md)\>

The result of the resend when the Relay accepted each device

#### Throws

SendAcceptanceUnknownError or SendNeverAcceptedBySignalProtocolRelayError when
  the resend ends at its posting deadline

#### Throws

Error when the send is unknown, still open or completed, when
  the Relay accepted each recipient device, when the content is gone, or
  when the send is 30 days old or older and has no open resend

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`resendMessage`](../interfaces/SignalProtocolClient.md#resendmessage)

***

### ~~rotateAccountIdentity()~~

> **rotateAccountIdentity**(`expectedCurrentCommitment`, `identityType?`): `Promise`\<`void`\>

Explicitly rotate this account's relay identity using a caller-authenticated

#### Parameters

##### expectedCurrentCommitment

`Uint8Array`

##### identityType?

[`IdentityType`](../namespaces/keys/type-aliases/IdentityType.md) = `'aci'`

#### Returns

`Promise`\<`void`\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`rotateAccountIdentity`](../interfaces/SignalProtocolClient.md#rotateaccountidentity)

***

### ~~rotateGroupSenderKey()~~

> **rotateGroupSenderKey**(`groupId`): `Promise`\<\{ `distributionMessage`: [`SenderKeyDistributionMessage`](../interfaces/SenderKeyDistributionMessage.md); `senderKeyId`: `string`; \}\>

Rotate sender key for a group (forward secrecy on membership changes).

#### Parameters

##### groupId

`string`

#### Returns

`Promise`\<\{ `distributionMessage`: [`SenderKeyDistributionMessage`](../interfaces/SenderKeyDistributionMessage.md); `senderKeyId`: `string`; \}\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`rotateGroupSenderKey`](../interfaces/SignalProtocolClient.md#rotategroupsenderkey)

***

### ~~rotatePreKeys()~~

> **rotatePreKeys**(): `Promise`\<[`PreKeyRotationResult`](../interfaces/PreKeyRotationResult.md)\>

Rotate the device's prekeys in one publication.

#### Returns

`Promise`\<[`PreKeyRotationResult`](../interfaces/PreKeyRotationResult.md)\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`rotatePreKeys`](../interfaces/SignalProtocolClient.md#rotateprekeys)

***

### ~~send()~~

> **send**(`recipientId`, `content`, `options?`): `Promise`\<[`SendResult`](../interfaces/SendResult.md)\>

Send encrypted content to a user or group

#### Parameters

##### recipientId

`string`

##### content

`string` \| `Uint8Array`\<`ArrayBufferLike`\> \| [`DataMessageInput`](../interfaces/DataMessageInput.md)

##### options?

[`SendOptions`](../interfaces/SendOptions.md)

#### Returns

`Promise`\<[`SendResult`](../interfaces/SendResult.md)\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`send`](../interfaces/SignalProtocolClient.md#send)

***

### ~~sendReadReceipt()~~

> **sendReadReceipt**(`recipientUserId`, `timestamps`): `Promise`\<`void`\>

Send read receipt to original message sender (all devices)

#### Parameters

##### recipientUserId

`string`

##### timestamps

`number`[]

#### Returns

`Promise`\<`void`\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`sendReadReceipt`](../interfaces/SignalProtocolClient.md#sendreadreceipt)

***

### ~~sendTypingIndicator()~~

> **sendTypingIndicator**(`recipientUserId`, `recipientDeviceId`, `conversationId`, `action`, `groupId?`): `Promise`\<`void`\>

Send typing indicator to conversation recipient

#### Parameters

##### recipientUserId

`string`

##### recipientDeviceId

`number`

##### conversationId

`string`

##### action

[`TypingAction`](../enumerations/TypingAction.md)

##### groupId?

`string`

#### Returns

`Promise`\<`void`\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`sendTypingIndicator`](../interfaces/SignalProtocolClient.md#sendtypingindicator)

***

### ~~sendViewedReceipt()~~

> **sendViewedReceipt**(`recipientUserId`, `timestamps`): `Promise`\<`void`\>

Send viewed receipt to original message sender (all devices).

#### Parameters

##### recipientUserId

`string`

##### timestamps

`number`[]

#### Returns

`Promise`\<`void`\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`sendViewedReceipt`](../interfaces/SignalProtocolClient.md#sendviewedreceipt)

***

### ~~startRelaySubscription()~~

> **startRelaySubscription**(): `void`

Start relay subscription for automatic message decryption

#### Returns

`void`

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`startRelaySubscription`](../interfaces/SignalProtocolClient.md#startrelaysubscription)

***

### ~~stop()~~

> **stop**(): `Promise`\<`void`\>

Stop the Signal Protocol client and clean up resources

#### Returns

`Promise`\<`void`\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`stop`](../interfaces/SignalProtocolClient.md#stop)

***

### ~~stopRelaySubscription()~~

> **stopRelaySubscription**(): `void`

Stop the relay subscription

#### Returns

`void`

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`stopRelaySubscription`](../interfaces/SignalProtocolClient.md#stoprelaysubscription)

***

### ~~subscribeRelayConnectionState()~~

> **subscribeRelayConnectionState**(`listener`): [`Unsubscribe`](../type-aliases/Unsubscribe.md)

Subscribe to relay connection transitions. Without a relay, the listener

#### Parameters

##### listener

(`state`) => `void`

#### Returns

[`Unsubscribe`](../type-aliases/Unsubscribe.md)

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`subscribeRelayConnectionState`](../interfaces/SignalProtocolClient.md#subscriberelayconnectionstate)

***

### ~~syncBlockedRecipientsToLinkedDevices()~~

> **syncBlockedRecipientsToLinkedDevices**(`blocked`): `Promise`\<`void`\>

Sync the current blocked-recipient snapshot to the account's other linked devices.

#### Parameters

##### blocked

[`BlockedRecipientsSyncInput`](../interfaces/BlockedRecipientsSyncInput.md)

#### Returns

`Promise`\<`void`\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`syncBlockedRecipientsToLinkedDevices`](../interfaces/SignalProtocolClient.md#syncblockedrecipientstolinkeddevices)

***

### ~~syncConfigurationToLinkedDevices()~~

> **syncConfigurationToLinkedDevices**(`configuration`): `Promise`\<`void`\>

Sync local account-level communication/privacy configuration to our other linked devices.

#### Parameters

##### configuration

[`ConfigurationSyncInput`](../interfaces/ConfigurationSyncInput.md)

#### Returns

`Promise`\<`void`\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`syncConfigurationToLinkedDevices`](../interfaces/SignalProtocolClient.md#syncconfigurationtolinkeddevices)

***

### ~~syncGroup()~~

> **syncGroup**(`groupId`): `Promise`\<[`DecryptedGroup`](../interfaces/DecryptedGroup.md)\>

Sync group state from server.

#### Parameters

##### groupId

[`GroupId`](../type-aliases/GroupId.md)

#### Returns

`Promise`\<[`DecryptedGroup`](../interfaces/DecryptedGroup.md)\>

***

### ~~syncMediaAttachmentDeleteToLinkedDevices()~~

> **syncMediaAttachmentDeleteToLinkedDevices**(`entry`): `Promise`\<`void`\>

Sync a local media attachment delete event to our other linked devices.

#### Parameters

##### entry

[`MediaAttachmentDeleteSyncInput`](../interfaces/MediaAttachmentDeleteSyncInput.md)

#### Returns

`Promise`\<`void`\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`syncMediaAttachmentDeleteToLinkedDevices`](../interfaces/SignalProtocolClient.md#syncmediaattachmentdeletetolinkeddevices)

***

### ~~syncReadToLinkedDevices()~~

> **syncReadToLinkedDevices**(`entries`): `Promise`\<`void`\>

Sync local read state to our other linked devices.

#### Parameters

##### entries

[`ReadSyncEntryInput`](../interfaces/ReadSyncEntryInput.md)[]

#### Returns

`Promise`\<`void`\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`syncReadToLinkedDevices`](../interfaces/SignalProtocolClient.md#syncreadtolinkeddevices)

***

### ~~syncRecipientUsernameToLinkedDevices()~~

> **syncRecipientUsernameToLinkedDevices**(`recipientUsername`): `Promise`\<`void`\>

Sync learned recipient username metadata to the account's other linked devices.

#### Parameters

##### recipientUsername

[`RecipientUsernameSyncInput`](../interfaces/RecipientUsernameSyncInput.md)

#### Returns

`Promise`\<`void`\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`syncRecipientUsernameToLinkedDevices`](../interfaces/SignalProtocolClient.md#syncrecipientusernametolinkeddevices)

***

### ~~syncTaskNotificationAckToLinkedDevices()~~

> **syncTaskNotificationAckToLinkedDevices**(`input`): `Promise`\<`void`\>

Sync task-notification acknowledgment state to our other linked devices.

#### Parameters

##### input

`Omit`\<[`TaskNotificationAckSyncInput`](../interfaces/TaskNotificationAckSyncInput.md), `"acknowledgedOnDevice"`\>

#### Returns

`Promise`\<`void`\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`syncTaskNotificationAckToLinkedDevices`](../interfaces/SignalProtocolClient.md#synctasknotificationacktolinkeddevices)

***

### ~~syncToServer()~~

> **syncToServer**(`onProgress?`): `Promise`\<`void`\>

Sync the public prekey bundle to the configured relay.

#### Parameters

##### onProgress?

[`ProgressCallback`](../type-aliases/ProgressCallback.md)

#### Returns

`Promise`\<`void`\>

***

### ~~syncUsernameStateToLinkedDevices()~~

> **syncUsernameStateToLinkedDevices**(`usernameState`): `Promise`\<`void`\>

Sync local username and username-link state to the account's other linked devices.

#### Parameters

##### usernameState

[`UsernameStateSyncInput`](../interfaces/UsernameStateSyncInput.md)

#### Returns

`Promise`\<`void`\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`syncUsernameStateToLinkedDevices`](../interfaces/SignalProtocolClient.md#syncusernamestatetolinkeddevices)

***

### ~~syncVerificationStateToLinkedDevices()~~

> **syncVerificationStateToLinkedDevices**(`verificationState`): `Promise`\<`void`\>

Sync local safety-number verification state to our other linked devices.

#### Parameters

##### verificationState

[`VerificationStateSyncInput`](../interfaces/VerificationStateSyncInput.md)

#### Returns

`Promise`\<`void`\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`syncVerificationStateToLinkedDevices`](../interfaces/SignalProtocolClient.md#syncverificationstatetolinkeddevices)

***

### ~~syncViewOnceOpenToLinkedDevices()~~

> **syncViewOnceOpenToLinkedDevices**(`entry`): `Promise`\<`void`\>

Sync a local view-once open event to our other linked devices.

#### Parameters

##### entry

[`ViewOnceOpenSyncInput`](../interfaces/ViewOnceOpenSyncInput.md)

#### Returns

`Promise`\<`void`\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`syncViewOnceOpenToLinkedDevices`](../interfaces/SignalProtocolClient.md#syncviewonceopentolinkeddevices)

***

### ~~updateGroupAccessControl()~~

> **updateGroupAccessControl**(`groupId`, `editorAci`, `updates`): `Promise`\<`void`\>

Update a group's access control.

#### Parameters

##### groupId

[`GroupId`](../type-aliases/GroupId.md)

##### editorAci

`Uint8Array`

##### updates

`Partial`\<`AccessControl`\>

#### Returns

`Promise`\<`void`\>

***

### ~~updateGroupDescription()~~

> **updateGroupDescription**(`groupId`, `editorAci`, `description`): `Promise`\<`void`\>

Update a group's description.

#### Parameters

##### groupId

[`GroupId`](../type-aliases/GroupId.md)

##### editorAci

`Uint8Array`

##### description

`string`

#### Returns

`Promise`\<`void`\>

***

### ~~updateGroupTitle()~~

> **updateGroupTitle**(`groupId`, `editorAci`, `title`): `Promise`\<`void`\>

Update a group's title.

#### Parameters

##### groupId

[`GroupId`](../type-aliases/GroupId.md)

##### editorAci

`Uint8Array`

##### title

`string`

#### Returns

`Promise`\<`void`\>

***

### ~~uploadAttachment()~~

> **uploadAttachment**(`data`, `options`): `Promise`\<[`MediaAttachmentPointer`](../interfaces/MediaAttachmentPointer.md)\>

Encrypt and upload an attachment without sending a standalone message.

Used by higher-level content types that want to carry attachment metadata
atomically inside another message payload.

#### Parameters

##### data

`Uint8Array`

##### options

[`SendOptions`](../interfaces/SendOptions.md) & `object`

#### Returns

`Promise`\<[`MediaAttachmentPointer`](../interfaces/MediaAttachmentPointer.md)\>

#### Implementation of

[`SignalProtocolClient`](../interfaces/SignalProtocolClient.md).[`uploadAttachment`](../interfaces/SignalProtocolClient.md#uploadattachment)

***

### ~~verify()~~

> **verify**(`userId`, `identityType?`): `Promise`\<[`SafetyNumber`](../interfaces/SafetyNumber.md)\>

Generate safety number for verifying identity with another user

#### Parameters

##### userId

`string`

##### identityType?

[`IdentityType`](../namespaces/keys/type-aliases/IdentityType.md) = `'aci'`

#### Returns

`Promise`\<[`SafetyNumber`](../interfaces/SafetyNumber.md)\>

***

### ~~create()~~

> `static` **create**(`userId`, `config`): `Promise`\<`DefaultSignalProtocolClient`\>

Create and initialize a new DefaultSignalProtocolClient instance.

#### Parameters

##### userId

`string`

##### config

[`SignalProtocolClientConfig`](../interfaces/SignalProtocolClientConfig.md)

#### Returns

`Promise`\<`DefaultSignalProtocolClient`\>

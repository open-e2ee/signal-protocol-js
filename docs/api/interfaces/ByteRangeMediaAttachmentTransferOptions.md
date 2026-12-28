[**@open-e2ee/signal-protocol-sdk**](../README.md)

***

[@open-e2ee/signal-protocol-sdk](../README.md) / ByteRangeMediaAttachmentTransferOptions

# ~~Interface: ByteRangeMediaAttachmentTransferOptions~~

## Deprecated

Import canonical `Attachment*` types from `@open-e2ee/signal-protocol-sdk/attachments`.
Removed from root in v16.0.0.

## Properties

### ~~chunkSizeBytes?~~

> `optional` **chunkSizeBytes?**: `number`

***

### ~~fetch?~~

> `optional` **fetch?**: \{(`input`, `init?`): `Promise`\<`Response`\>; (`input`, `init?`): `Promise`\<`Response`\>; (`input`, `init?`): `Promise`\<`Response`\>; \}

#### Call Signature

> (`input`, `init?`): `Promise`\<`Response`\>

[MDN Reference](https://developer.mozilla.org/docs/Web/API/Window/fetch)

##### Parameters

###### input

`RequestInfo` \| `URL`

###### init?

`RequestInit`

##### Returns

`Promise`\<`Response`\>

#### Call Signature

> (`input`, `init?`): `Promise`\<`Response`\>

[MDN Reference](https://developer.mozilla.org/docs/Web/API/Window/fetch)

##### Parameters

###### input

`RequestInfo`

###### init?

`RequestInit`

##### Returns

`Promise`\<`Response`\>

#### Call Signature

> (`input`, `init?`): `Promise`\<`Response`\>

[MDN Reference](https://developer.mozilla.org/docs/Web/API/Window/fetch)

##### Parameters

###### input

`string` \| `Request` \| `URL`

###### init?

`RequestInit`

##### Returns

`Promise`\<`Response`\>

***

### ~~partialStore?~~

> `optional` **partialStore?**: [`ByteRangeMediaAttachmentPartialStore`](ByteRangeMediaAttachmentPartialStore.md)

***

### ~~resumeToken?~~

> `optional` **resumeToken?**: `string` \| ((`url`, `options`) => `string`)

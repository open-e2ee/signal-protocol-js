[**@open-e2ee/signal-protocol-sdk**](../README.md)

***

[@open-e2ee/signal-protocol-sdk](../README.md) / SignalProtocolClientMedia

# ~~Interface: SignalProtocolClientMedia~~

## Deprecated

Import canonical client attachment types from
`@open-e2ee/signal-protocol-sdk/attachments` or `@open-e2ee/signal-protocol-sdk/client`.
Removed from root in v16.0.0.

## Methods

### ~~abandonUpload()~~

> **abandonUpload**(`jobId`): `Promise`\<[`SignalProtocolClientMediaAbandonmentResult`](../type-aliases/SignalProtocolClientMediaAbandonmentResult.md)\>

#### Parameters

##### jobId

`string`

#### Returns

`Promise`\<[`SignalProtocolClientMediaAbandonmentResult`](../type-aliases/SignalProtocolClientMediaAbandonmentResult.md)\>

***

### ~~cleanup()~~

> **cleanup**(`input`, `options?`): `Promise`\<[`SignalProtocolClientMediaCleanupResult`](../type-aliases/SignalProtocolClientMediaCleanupResult.md)\>

#### Parameters

##### input

[`PlanMediaAttachmentCleanupJobsInput`](PlanMediaAttachmentCleanupJobsInput.md)

##### options?

[`SignalProtocolClientMediaOperationOptions`](SignalProtocolClientMediaOperationOptions.md)

#### Returns

`Promise`\<[`SignalProtocolClientMediaCleanupResult`](../type-aliases/SignalProtocolClientMediaCleanupResult.md)\>

***

### ~~download()~~

> **download**(`input`, `options?`): `Promise`\<[`SignalProtocolClientMediaDownloadResult`](../type-aliases/SignalProtocolClientMediaDownloadResult.md)\>

#### Parameters

##### input

[`PlanMediaAttachmentDownloadJobInput`](PlanMediaAttachmentDownloadJobInput.md)

##### options?

[`SignalProtocolClientMediaOperationOptions`](SignalProtocolClientMediaOperationOptions.md)

#### Returns

`Promise`\<[`SignalProtocolClientMediaDownloadResult`](../type-aliases/SignalProtocolClientMediaDownloadResult.md)\>

***

### ~~processPending()~~

> **processPending**(`options?`): `Promise`\<[`SignalProtocolClientMediaProcessResult`](SignalProtocolClientMediaProcessResult.md)\>

#### Parameters

##### options?

[`SignalProtocolClientProcessPendingMediaOptions`](SignalProtocolClientProcessPendingMediaOptions.md)

#### Returns

`Promise`\<[`SignalProtocolClientMediaProcessResult`](SignalProtocolClientMediaProcessResult.md)\>

***

### ~~upload()~~

> **upload**(`input`, `options?`): `Promise`\<[`SignalProtocolClientMediaUploadResult`](../type-aliases/SignalProtocolClientMediaUploadResult.md)\>

#### Parameters

##### input

[`PlanMediaAttachmentUploadJobInput`](PlanMediaAttachmentUploadJobInput.md)

##### options?

[`SignalProtocolClientMediaOperationOptions`](SignalProtocolClientMediaOperationOptions.md)

#### Returns

`Promise`\<[`SignalProtocolClientMediaUploadResult`](../type-aliases/SignalProtocolClientMediaUploadResult.md)\>

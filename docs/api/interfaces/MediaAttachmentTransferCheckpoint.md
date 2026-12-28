[**@open-e2ee/signal-protocol-sdk**](../README.md)

***

[@open-e2ee/signal-protocol-sdk](../README.md) / MediaAttachmentTransferCheckpoint

# ~~Interface: MediaAttachmentTransferCheckpoint~~

## Deprecated

Import canonical `Attachment*` types from `@open-e2ee/signal-protocol-sdk/attachments`.
Removed from root in v16.0.0.

## Properties

### ~~attachmentId?~~

> `optional` **attachmentId?**: `string`

***

### ~~attempt?~~

> `optional` **attempt?**: `number`

***

### ~~bytesTransferred?~~

> `optional` **bytesTransferred?**: `number`

***

### ~~operation~~

> **operation**: `"upload"` \| `"download"`

***

### ~~phase~~

> **phase**: `"complete"` \| `"transfer"` \| `"retry"` \| `"request-url"`

***

### ~~requestId?~~

> `optional` **requestId?**: `string`

Stable idempotency key for one logical upload.

***

### ~~resumeToken?~~

> `optional` **resumeToken?**: `string`

***

### ~~storageId?~~

> `optional` **storageId?**: `string`

***

### ~~totalBytes?~~

> `optional` **totalBytes?**: `number`

***

### ~~updatedAt~~

> **updatedAt**: `number`

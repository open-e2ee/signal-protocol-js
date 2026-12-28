# Encrypted Attachments

`@open-e2ee/signal-protocol-sdk/attachments` is the canonical entry point for
two-layer encrypted attachments, streaming AEAD file encryption/decryption,
resumable TUS and Byte-Range transfers, background attachment job planning, and
client attachment queue contracts.

## Usage

<!-- doc-snippet:illustrative canonical attachments subpath imports -->
```typescript
import {
  prepareAttachmentUpload,
  resolveAttachment,
  streamingEncrypt,
  streamingDecrypt,
} from '@open-e2ee/signal-protocol-sdk/attachments';
```

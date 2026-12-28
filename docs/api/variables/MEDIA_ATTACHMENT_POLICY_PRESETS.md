[**@open-e2ee/signal-protocol-sdk**](../README.md)

***

[@open-e2ee/signal-protocol-sdk](../README.md) / MEDIA\_ATTACHMENT\_POLICY\_PRESETS

# ~~Variable: MEDIA\_ATTACHMENT\_POLICY\_PRESETS~~

> `const` **MEDIA\_ATTACHMENT\_POLICY\_PRESETS**: `object`

## Type Declaration

### ~~Audio~~

> `readonly` **Audio**: `object`

#### Audio.allowedContentTypes

> `readonly` **allowedContentTypes**: readonly \[`"audio/*"`\]

#### Audio.maxCiphertextSizeBytes

> `readonly` **maxCiphertextSizeBytes**: `number`

#### Audio.maxDurationMs

> `readonly` **maxDurationMs**: `number`

#### Audio.maxPlaintextSizeBytes

> `readonly` **maxPlaintextSizeBytes**: `number`

#### Audio.maxWaveformSamples

> `readonly` **maxWaveformSamples**: `4096` = `4_096`

### ~~Document~~

> `readonly` **Document**: `object`

#### Document.allowedContentTypes

> `readonly` **allowedContentTypes**: readonly \[`"application/pdf"`, `"text/*"`\]

#### Document.maxCiphertextSizeBytes

> `readonly` **maxCiphertextSizeBytes**: `number`

#### Document.maxPlaintextSizeBytes

> `readonly` **maxPlaintextSizeBytes**: `number`

### ~~Image~~

> `readonly` **Image**: `object`

#### Image.allowedContentTypes

> `readonly` **allowedContentTypes**: readonly \[`"image/*"`\]

#### Image.maxCiphertextSizeBytes

> `readonly` **maxCiphertextSizeBytes**: `number`

#### Image.maxPlaintextSizeBytes

> `readonly` **maxPlaintextSizeBytes**: `number`

#### Image.maxThumbnailBytes

> `readonly` **maxThumbnailBytes**: `number`

### ~~Video~~

> `readonly` **Video**: `object`

#### Video.allowedContentTypes

> `readonly` **allowedContentTypes**: readonly \[`"video/*"`\]

#### Video.maxCiphertextSizeBytes

> `readonly` **maxCiphertextSizeBytes**: `number`

#### Video.maxDurationMs

> `readonly` **maxDurationMs**: `number`

#### Video.maxPlaintextSizeBytes

> `readonly` **maxPlaintextSizeBytes**: `number`

#### Video.maxThumbnailBytes

> `readonly` **maxThumbnailBytes**: `number`

## Deprecated

Import canonical `Attachment*` APIs from `@open-e2ee/signal-protocol-sdk/attachments`.
Removed from root in v16.0.0.

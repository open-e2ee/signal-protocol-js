[**@open-e2ee/signal-protocol-sdk**](../README.md)

***

[@open-e2ee/signal-protocol-sdk](../README.md) / SignalProtocolClientMediaProcessResult

# ~~Interface: SignalProtocolClientMediaProcessResult~~

## Deprecated

Import canonical client attachment types from
`@open-e2ee/signal-protocol-sdk/attachments` or `@open-e2ee/signal-protocol-sdk/client`.
Removed from root in v16.0.0.

## Properties

### ~~abandoned~~

> **abandoned**: `number`

***

### ~~attempted~~

> **attempted**: `number`

***

### ~~completed~~

> **completed**: `number`

***

### ~~expired~~

> **expired**: `number`

***

### ~~failed~~

> **failed**: `number`

***

### ~~results~~

> **results**: [`MediaAttachmentJobExecutionResult`](MediaAttachmentJobExecutionResult.md)[]

***

### ~~skipped~~

> **skipped**: `number`

***

### ~~uploadFailures~~

> **uploadFailures**: `object`[]

Broker refusals that require explicit recovery with the original preparation.

#### ~~failure~~

> **failure**: [`RemoteObjectUploadFailure`](RemoteObjectUploadFailure.md)

#### ~~jobId~~

> **jobId**: `string`

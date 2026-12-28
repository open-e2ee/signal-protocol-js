import { nodeEnv } from './internal/platform';

declare const __DEV__: boolean | undefined;

/**
 * Signal Protocol package logging primitives.
 *
 * The package resolves a logger once at composition time and passes it through
 * explicit dependencies. This keeps logging package-local without relying on
 * mutable module-global state.
 */

export interface Logger {
  debug?(message: string, data?: unknown): void;
  info?(message: string, data?: unknown): void;
  warn?(message: string, data?: unknown): void;
  error?(message: string, errorOrData?: Error | unknown, data?: unknown): void;
  breadcrumb?(message: string, data?: unknown): void;
}

function createDefaultLogger(): Logger {
  const isDev = typeof __DEV__ !== 'undefined' && __DEV__;
  const isTest = nodeEnv() === 'test';

  if (isTest) {
    return {};
  }

  if (isDev) {
    return {
      debug: console.debug.bind(console),
      info: console.info.bind(console),
      warn: console.warn.bind(console),
      error: console.error.bind(console),
      breadcrumb: console.debug.bind(console),
    };
  }

  return {
    warn: console.warn.bind(console),
    error: console.error.bind(console),
  };
}

export function createDefaultSignalProtocolLogger(): Logger {
  return createDefaultLogger();
}

export { createDefaultSignalProtocolLogger as createLogger };

const baseDefaultLogger = createDefaultLogger();

export const defaultSignalProtocolLogger: Required<Logger> = {
  debug: (message: string, data?: unknown): void => {
    baseDefaultLogger.debug?.(message, data);
  },
  info: (message: string, data?: unknown): void => {
    baseDefaultLogger.info?.(message, data);
  },
  warn: (message: string, data?: unknown): void => {
    baseDefaultLogger.warn?.(message, data);
  },
  error: (...args): void => {
    baseDefaultLogger.error?.(...args);
  },
  breadcrumb: (message: string, data?: unknown): void => {
    baseDefaultLogger.breadcrumb?.(message, data);
  },
};

export { defaultSignalProtocolLogger as defaultLogger };

/**
 * Calls a logger of the application. An error that the logger throws stays
 * here, so that a log call cannot stop a protocol operation.
 */
function callApplicationLogger(call: () => void): void {
  try {
    call();
  } catch {
    // The logger failed. No second channel exists to report it.
  }
}

export function resolveSignalProtocolLogger(logger?: Logger): Required<Logger> {
  if (!logger) {
    return defaultSignalProtocolLogger;
  }

  return {
    debug: (message: string, data?: unknown): void => {
      callApplicationLogger(() => logger.debug?.(message, data));
    },
    info: (message: string, data?: unknown): void => {
      callApplicationLogger(() => logger.info?.(message, data));
    },
    warn: (message: string, data?: unknown): void => {
      callApplicationLogger(() => logger.warn?.(message, data));
    },
    error: (message: string, errorOrData?: Error | unknown, data?: unknown): void => {
      callApplicationLogger(() => logger.error?.(message, errorOrData, data));
    },
    breadcrumb: (message: string, data?: unknown): void => {
      callApplicationLogger(() => logger.breadcrumb?.(message, data));
    },
  };
}

export { resolveSignalProtocolLogger as resolveLogger };

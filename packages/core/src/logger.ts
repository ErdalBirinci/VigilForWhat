export type LogLevel = 'debug' | 'info' | 'warn' | 'error';

export interface Logger {
  debug(fields: Record<string, unknown>, message: string): void;
  info(fields: Record<string, unknown>, message: string): void;
  warn(fields: Record<string, unknown>, message: string): void;
  error(fields: Record<string, unknown>, message: string): void;
  child(fields: Record<string, unknown>): Logger;
}

const LEVEL_WEIGHT: Record<LogLevel, number> = { debug: 10, info: 20, warn: 30, error: 40 };

function serializeError(value: unknown): unknown {
  if (value instanceof Error) return { name: value.name, message: value.message };
  return value;
}

/** Structured JSON logs. Callers pass identifiers, never personal data or secrets. */
export function createLogger(options: {
  service: string;
  level?: LogLevel;
  destination?: (line: string) => void;
  base?: Record<string, unknown>;
}): Logger {
  const threshold = LEVEL_WEIGHT[options.level ?? 'info'];
  const destination = options.destination ?? ((line: string) => process.stdout.write(`${line}\n`));

  const make = (base: Record<string, unknown>): Logger => {
    const emit = (level: LogLevel, fields: Record<string, unknown>, message: string) => {
      if (LEVEL_WEIGHT[level] < threshold) return;
      const safeFields: Record<string, unknown> = {};
      for (const [key, value] of Object.entries(fields)) {
        safeFields[key] = serializeError(value);
      }
      destination(
        JSON.stringify({
          time: new Date().toISOString(),
          level,
          service: options.service,
          ...base,
          ...safeFields,
          msg: message,
        }),
      );
    };
    return {
      debug: (fields, message) => emit('debug', fields, message),
      info: (fields, message) => emit('info', fields, message),
      warn: (fields, message) => emit('warn', fields, message),
      error: (fields, message) => emit('error', fields, message),
      child: (fields) => make({ ...base, ...fields }),
    };
  };
  return make(options.base ?? {});
}

export const silentLogger: Logger = {
  debug: () => undefined,
  info: () => undefined,
  warn: () => undefined,
  error: () => undefined,
  child: () => silentLogger,
};

export interface Options {
  /** Path of the onceenv program. Default: ONCEENV_BIN, or the PATH. */
  binary?: string;
  /** "https", "grpc://host:port" or "wire://host:port". Default: what the token says. */
  connect?: string;
  /** Keep an encrypted copy here, for when the hub cannot be reached. */
  cacheDir?: string;
  cacheMaxAgeSeconds?: number;
  timeoutSeconds?: number;
  onWarning?: (message: string) => void;
}

export class Values {
  get(name: string): string;
  has(name: string): boolean;
  names(): string[];
  version(name: string): number;
  /** Age of the cached copy in seconds, or 0. */
  readonly cached: number;
}

export class OnceenvError extends Error {
  /** Trying again later may help. */
  readonly retryable: boolean;
}

/** Returns the values once. */
export function load(options?: Options): Promise<Values>;

/** Gives the values now and after every change. Leave the loop, or abort, to end it. */
export function watch(options?: Options & { signal?: AbortSignal }): AsyncGenerator<Values, void, void>;

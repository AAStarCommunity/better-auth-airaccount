/**
 * Minimal Standard Schema (https://standardschema.dev) validators.
 *
 * `createAuthEndpoint` accepts any Standard Schema for `body`, and zod 4 is
 * one, but zod is a transitive dependency here (pnpm does not hoist it to the
 * package root and better-auth only re-exports its types), so this package
 * ships these tiny hand-rolled validators instead of importing zod.
 */

export interface StandardSchemaV1<Input = unknown, Output = Input> {
  readonly "~standard": {
    readonly version: 1;
    readonly vendor: string;
    readonly validate: (
      value: unknown,
    ) =>
      | { readonly value: Output; readonly issues?: undefined }
      | { readonly issues: ReadonlyArray<{ readonly message: string; readonly path?: readonly string[] }> };
    readonly types?: { readonly input: Input; readonly output: Output } | undefined;
  };
}

/** A field check: returns the narrowed value, throws an Error with a message otherwise. */
export type Check<T> = (value: unknown) => T;

export function objectSchema<T extends Record<string, unknown>>(shape: {
  [K in keyof T]: Check<T[K]>;
}): StandardSchemaV1<unknown, T> {
  return {
    "~standard": {
      version: 1,
      vendor: "@aastar/better-auth-airaccount",
      validate(value) {
        if (typeof value !== "object" || value === null || Array.isArray(value)) {
          return { issues: [{ message: "expected a JSON object body" }] };
        }
        const input = value as Record<string, unknown>;
        const output: Record<string, unknown> = {};
        const issues: { message: string; path: string[] }[] = [];
        for (const key of Object.keys(shape) as (keyof T & string)[]) {
          try {
            output[key] = shape[key](input[key]);
          } catch (error) {
            issues.push({ message: error instanceof Error ? error.message : String(error), path: [key] });
          }
        }
        if (issues.length > 0) return { issues };
        return { value: output as T };
      },
    },
  };
}

export function nonEmptyString(label: string): Check<string> {
  return (value) => {
    if (typeof value !== "string" || value.length === 0) {
      throw new Error(`${label} must be a non-empty string`);
    }
    return value;
  };
}

export function objectRecord(label: string): Check<Record<string, unknown>> {
  return (value) => {
    if (typeof value !== "object" || value === null || Array.isArray(value)) {
      throw new Error(`${label} must be an object`);
    }
    return value as Record<string, unknown>;
  };
}

/** A string with a length cap, so a single field cannot balloon the request body. */
export function boundedString(label: string, maxLength = 16 * 1024): Check<string> {
  return (value) => {
    if (typeof value !== "string" || value.length === 0) {
      throw new Error(`${label} must be a non-empty string`);
    }
    if (value.length > maxLength) {
      throw new Error(`${label} must be at most ${maxLength} characters`);
    }
    return value;
  };
}

/** A bounded array of bounded strings (e.g. WebAuthn transports). */
export function boundedStringArray(label: string, maxItems: number, maxItemLength: number): Check<string[]> {
  return (value) => {
    if (!Array.isArray(value)) {
      throw new Error(`${label} must be an array of strings`);
    }
    if (value.length > maxItems) {
      throw new Error(`${label} must have at most ${maxItems} entries`);
    }
    for (const item of value) {
      if (typeof item !== "string" || item.length === 0 || item.length > maxItemLength) {
        throw new Error(`${label} entries must be strings of 1..${maxItemLength} characters`);
      }
    }
    return value;
  };
}

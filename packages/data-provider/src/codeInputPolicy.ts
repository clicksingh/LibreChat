/** Execution-input policy. Downloadability and generic upload limits are separate. */
export const CODE_INPUT_DEFAULT_MAX_BYTES = 50 * 1024 * 1024;
const CODE_INPUT_NAME = /^[A-Za-z0-9_. -]{1,180}$/;
const CODE_INPUT_TYPE = /\.(?:docx|pdf|odt|txt|md|html?|xlsx|xls|csv|ods|pptx|png|jpe?g|webp|gif)$/i;
const CODE_INPUT_IMAGE = /\.(?:png|jpe?g|webp|gif)$/i;

export function getCodeInputMaxBytes(configured?: unknown): number {
  const n = Number(configured);
  return Number.isSafeInteger(n) && n > 0 ? n : CODE_INPUT_DEFAULT_MAX_BYTES;
}

export function codeInputNameError(name: unknown): string | undefined {
  if (typeof name !== 'string' || !CODE_INPUT_NAME.test(name)) {
    return 'CODEAPI_FILE_NAME_INVALID';
  }
  if (!CODE_INPUT_TYPE.test(name)) return 'CODEAPI_FILE_TYPE_UNSUPPORTED';
}

export function codeInputSizeError(bytes: unknown, maxBytes: number): string | undefined {
  if (typeof bytes !== 'number' || !Number.isSafeInteger(bytes) || bytes <= 0) {
    return 'CODEAPI_FILE_SIZE_INVALID';
  }
  if (bytes > maxBytes) return 'CODEAPI_FILE_INPUT_TOO_LARGE';
}

export function codeInputError(name: unknown, bytes: unknown, maxBytes: number): string | undefined {
  return codeInputNameError(name) ?? codeInputSizeError(bytes, maxBytes);
}

/** Preserve the separate image-edit route for unindexed direct images. */
export function isDirectCodeDocument(name: unknown, bytes: unknown, maxBytes: number): boolean {
  return !codeInputError(name, bytes, maxBytes) && !CODE_INPUT_IMAGE.test(name as string);
}

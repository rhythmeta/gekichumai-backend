import { Buffer } from "node:buffer";

const encoder = new TextEncoder();

const sha256Bytes = async (value: string): Promise<Uint8Array> =>
  new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(value)));

export const sha256Hex = async (value: string): Promise<string> => {
  return Buffer.from(await sha256Bytes(value)).toString("hex");
};

export const sha256HexBytes = async (value: Uint8Array): Promise<string> => {
  const buffer = await crypto.subtle.digest("SHA-256", toBufferSource(value));
  return Buffer.from(buffer).toString("hex");
};

const toBufferSource = (value: Uint8Array): Uint8Array<ArrayBuffer> =>
  value.buffer instanceof ArrayBuffer
    ? new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
    : new Uint8Array(value);

export const randomToken = (bytes = 48): string => {
  return Buffer.from(crypto.getRandomValues(new Uint8Array(bytes))).toString(
    "base64url",
  );
};

export const timingSafeEqual = (a: Uint8Array, b: Uint8Array): boolean => {
  if (a.length !== b.length) return false;
  let difference = 0;
  for (let index = 0; index < a.length; index += 1)
    difference |= a[index]! ^ b[index]!;
  return difference === 0;
};

/** Constant-time client secret comparison over SHA-256 digests of both inputs. */
export const secretsMatch = async (
  provided: string,
  expected: string,
): Promise<boolean> => {
  const [a, b] = await Promise.all([
    sha256Bytes(provided),
    sha256Bytes(expected),
  ]);
  return timingSafeEqual(a, b);
};

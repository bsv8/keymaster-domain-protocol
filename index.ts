import { ens_normalize } from "@adraffy/ens-normalize";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { ripemd160 } from "@noble/hashes/legacy.js";
import { sha256 } from "@noble/hashes/sha2.js";

export const intentContentType = "application/vnd.keymaster.domain-intent+json";
export const maxBatchProfiles = 1000;
export const officialSuffix = "bsv8";

export function normalizeName(value: string): string {
  const size = (label: string) => new TextEncoder().encode(label).length;
  if (!value || value.includes(".") || size(value) > 255) throw new Error("Expected a single name label");
  const name = ens_normalize(value);
  if (!name || name.includes(".") || size(name) > 255) throw new Error("Invalid name label");
  return name;
}

export function isPublicKey(value: string): boolean {
  if (!/^0[23][0-9a-f]{64}$/.test(value)) return false;
  try {
    secp256k1.Point.fromHex(value);
    return true;
  } catch {
    return false;
  }
}

export function primaryName(names: string[], selected: string): { name: string } | { code: string } {
  if (names.length === 0) return { code: "name_not_found" };
  if (names.length === 1) return { name: names[0] };
  return names.includes(selected) ? { name: selected } : { code: "primary_name_required" };
}

export interface Owner { publicKeyHex: string }
export interface BitFSReference { seedHashHex: string }
export interface Records { text?: Record<string, string>; avatar?: BitFSReference; header?: BitFSReference }
export interface DomainName { name: string; owner: Owner; revision: number; expiresAt: number; records: Records }
export interface DomainProfile extends Records { publicKeyHex: string; domain: string; expiresAt: number }
export function toProfile({ name, owner, expiresAt, records }: DomainName): DomainProfile {
  const profile: DomainProfile = { publicKeyHex: owner.publicKeyHex, domain: `${name}.${officialSuffix}`, expiresAt };
  if (records.text && Object.keys(records.text).length > 0) profile.text = records.text;
  if (records.avatar) profile.avatar = records.avatar;
  if (records.header) profile.header = records.header;
  return profile;
}
export interface ProfilesRequest { publicKeys: string[] }
export type ProfileErrorCode = "invalid_public_key" | "name_not_found" | "primary_name_required";
export type ProfileResult =
  | { publicKeyHex: string; profile: DomainProfile }
  | { publicKeyHex: string; error: { code: ProfileErrorCode } };
export interface ProfilesResponse { revision: number; results: ProfileResult[] }
export interface PaymentOutput { amount: number; script: string }
export interface Order {
  orderId: string;
  operation: "register" | "renew" | "sale";
  name: string;
  years?: number;
  expiresAt: number;
  outputs: PaymentOutput[];
  status: "awaiting_payment" | "verifying_payment" | "completed" | "expired" | "needs_review";
  registrationExpiresAt?: number;
  txid?: string;
}
export interface Listing {
  listingId: string;
  name: string;
  seller: Owner;
  priceSats: number;
  expiresAt: number;
  reserved: boolean;
}
export interface Intent {
  requestId: string;
  service: string;
  method: string;
  path: string;
  input: object;
}

export interface RegistrationQuote {
  name: string;
  amount: number;
  stopHeight: number;
  years: number;
  buyerPublicKeyHex: string;
}
export interface SignedRegistrationQuote extends RegistrationQuote {
  script: string;
}

function hexBytes(value: string): Uint8Array<ArrayBuffer> {
  if (!/^(?:[0-9a-f]{2})+$/.test(value)) throw new Error("Invalid hexadecimal data");
  return Uint8Array.from(value.match(/../g)!, pair => parseInt(pair, 16));
}

function hexString(bytes: Uint8Array): string {
  return Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
}

function quoteInteger(value: number): number[] {
  if (!Number.isSafeInteger(value) || value < 1) throw new Error("Invalid quote integer");
  const output: number[] = [];
  while (value >= 128) {
    output.push(value % 128 + 128);
    value = Math.floor(value / 128);
  }
  output.push(value);
  return output;
}

export function verifyRegistrationQuote(quote: SignedRegistrationQuote, publicKeyHex: string): void {
  if (!Number.isInteger(quote.years) || quote.years < 1 || quote.years > 100 ||
      !isPublicKey(quote.buyerPublicKeyHex) || normalizeName(quote.name) !== quote.name) {
    throw new Error("Invalid registration quote");
  }
  const data = Uint8Array.of(0x6b, 0x6d, 0x64, 1, ...quoteInteger(quote.amount), ...quoteInteger(quote.stopHeight),
    quote.years, ...hexBytes(quote.buyerPublicKeyHex), ...new TextEncoder().encode(quote.name));
  const size = data.length + 64;
  const push = size <= 75 ? [size] : size <= 255 ? [0x4c, size] : [0x4d, size & 255, size >> 8];
  const prefix = hexString(Uint8Array.of(0, 0x6a, ...push, ...data));
  if (!quote.script.startsWith(prefix) || quote.script.length !== prefix.length + 128 ||
      !secp256k1.verify(hexBytes(quote.script.slice(prefix.length)), data, hexBytes(publicKeyHex), { format: "compact", lowS: true })) {
    throw new Error("Invalid registration quote signature");
  }
}

export function publisherPaymentScript(publicKeyHex: string): string {
  if (!isPublicKey(publicKeyHex)) throw new Error("Invalid Publisher public key");
  return "76a914" + hexString(ripemd160(sha256(hexBytes(publicKeyHex)))) + "88ac";
}

export function verifyPublisherRecord(record: string, publicKeyHex: string, origin: string): void {
  const match = /^([A-Za-z0-9_-]+)\.([0-9a-f]{128})$/.exec(record);
  if (!match) throw new Error("Missing Publisher proof");
  const json = new TextDecoder("utf-8", { fatal: true }).decode(
    Uint8Array.from(atob(match[1].replace(/-/g, "+").replace(/_/g, "/")), char => char.charCodeAt(0)),
  );
  const publication = JSON.parse(json);
  if (publication.appPublicKeyHex !== publicKeyHex || new URL(publication.url?.address).origin !== origin ||
      !secp256k1.verify(hexBytes(match[2]), new TextEncoder().encode("keymaster.app-publication.v1\0" + json),
        hexBytes(publicKeyHex), { format: "compact", lowS: true })) {
    throw new Error("Invalid Publisher proof");
  }
}

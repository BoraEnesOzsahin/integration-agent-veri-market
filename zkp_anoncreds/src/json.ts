/** A parsed JSON object: not null and not an array. */
export type JsonRecord = { [key: string]: unknown }

export function isJsonRecord(value: unknown): value is JsonRecord {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/**
 * The raw values of an AnonCreds value map ({ [name]: { raw, encoded } }), as in a credential's
 * values or a presentation's revealed_attrs. Entries without a text raw value are left out.
 */
export function rawValues(value: unknown): Record<string, string> {
  const result: Record<string, string> = {}
  if (isJsonRecord(value)) {
    for (const [key, entry] of Object.entries(value)) {
      if (isJsonRecord(entry) && typeof entry.raw === 'string') {
        result[key] = entry.raw
      }
    }
  }
  return result
}

import pool from './pool'

export interface PresentationRequestRow {
  id: string
  credDefId: string
  requestedAttributes: Record<string, { name: string }>
  requestedPredicates: Record<string, unknown>
  nonce: string
  name: string
  version: string
}

/** A PresentationRequest row as pg returns it. */
type PresentationRequestDbRow = {
  id: string
  cred_def_id: string
  requested_attributes: Record<string, { name: string }>
  requested_predicates: Record<string, unknown>
  nonce: string
  name: string
  version: string
  created_at: Date
  updated_at: Date
}

export async function savePresentationRequest(row: PresentationRequestRow): Promise<void> {
  await pool.query(
    `INSERT INTO presentation_requests (id, cred_def_id, requested_attributes, requested_predicates, nonce, name, version) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
    [
      row.id,
      row.credDefId,
      JSON.stringify(row.requestedAttributes),
      JSON.stringify(row.requestedPredicates),
      row.nonce,
      row.name,
      row.version,
    ]
  )
}

export async function getPresentationRequestById(id: string): Promise<PresentationRequestRow | null> {
  const { rows } = await pool.query<PresentationRequestDbRow>(`SELECT * FROM presentation_requests WHERE id=$1`, [id])
  if (!rows[0]) { return null }
  return {
    id: rows[0].id,
    credDefId: rows[0].cred_def_id,
    requestedAttributes: rows[0].requested_attributes,
    requestedPredicates: rows[0].requested_predicates,
    nonce: rows[0].nonce,
    name: rows[0].name,
    version: rows[0].version,
  }
}

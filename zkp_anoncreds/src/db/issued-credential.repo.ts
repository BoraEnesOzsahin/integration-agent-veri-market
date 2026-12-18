import pool from './pool'

export interface IssuedCredentialRow {
  id: string
  credentialRequestId: string
  credDefId: string
  schemaId: string
  credential: Record<string, unknown>
  createdAt: Date
  updatedAt: Date
}

/** A IssuedCredential row as pg returns it. */
type IssuedCredentialDbRow = {
  id: string
  credential_request_id: string
  cred_def_id: string
  schema_id: string
  credential: Record<string, unknown>
  created_at: Date
  updated_at: Date
}

const map = (r: IssuedCredentialDbRow): IssuedCredentialRow => ({
  id: r.id,
  credentialRequestId: r.credential_request_id,
  credDefId: r.cred_def_id,
  schemaId: r.schema_id,
  credential: r.credential,
  createdAt: r.created_at,
  updatedAt: r.updated_at,
})

export async function saveIssuedCredential(row: Omit<IssuedCredentialRow, 'createdAt' | 'updatedAt'>): Promise<void> {
  await pool.query(
    `INSERT INTO issued_credentials (id, credential_request_id, cred_def_id, schema_id, credential) VALUES ($1,$2,$3,$4,$5)`,
    [row.id, row.credentialRequestId, row.credDefId, row.schemaId, JSON.stringify(row.credential)]
  )
}

export async function getIssuedCredentialById(id: string): Promise<IssuedCredentialRow | null> {
  const { rows } = await pool.query<IssuedCredentialDbRow>(`SELECT * FROM issued_credentials WHERE id=$1`, [id])
  return rows[0] ? map(rows[0]) : null
}

import pool from './pool'
import type { SchemaModel } from '../anoncreds/anoncred-model'

export type SchemaRow = SchemaModel & {
  createdAt: Date
  updatedAt: Date
}

/** A Schema row as pg returns it. */
type SchemaDbRow = {
  id: string
  issuer_id: string
  name: string
  version: string
  attr_names: Array<string>
  created_at: Date
  updated_at: Date
}

const map = (r: SchemaDbRow): SchemaRow => ({
  id: r.id,
  issuerId: r.issuer_id,
  name: r.name,
  version: r.version,
  attrNames: r.attr_names,
  createdAt: r.created_at,
  updatedAt: r.updated_at,
})

export async function saveSchema(schema: SchemaModel): Promise<void> {
  await pool.query(
    `INSERT INTO schemas (id, issuer_id, name, version, attr_names)
     VALUES ($1, $2, $3, $4, $5)
     ON CONFLICT (id) DO NOTHING`,
    [schema.id, schema.issuerId, schema.name, schema.version, schema.attrNames],
  )
}

export async function getSchemaById(id: string): Promise<SchemaRow | null> {
  const { rows } = await pool.query<SchemaDbRow>(`SELECT * FROM schemas WHERE id=$1`, [id])
  return rows[0] ? map(rows[0]) : null
}

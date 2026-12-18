import pool from './pool'

export interface WalletRow {
  id: string
  label: string
  did: string
  verkey: string
  createdAt: string
  updatedAt: string
}

export async function saveWallet(wallet: Omit<WalletRow, 'createdAt' | 'updatedAt'>): Promise<void> {
  await pool.query(
    `INSERT INTO wallets (id, label, did, verkey) VALUES ($1,$2,$3,$4)`,
    [wallet.id, wallet.label, wallet.did, wallet.verkey]
  )
}


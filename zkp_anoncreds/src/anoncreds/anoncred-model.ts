import type { Credential, Presentation, PresentationRequest, Schema, CredentialDefinition } from '@hyperledger/anoncreds-nodejs'

// Type aliases, not interfaces: they are assignable to the anoncreds library's JsonObject.
export type SchemaModel = {
  id: string
  name: string
  version: string
  issuerId: string
  attrNames: Array<string>
}

export type CredentialDefinitionModel = {
  id: string
  schemaId: string
  issuerId: string
  tag: string
  type: string
  value: Record<string, unknown>
}

export type CredentialDefinitionPrivateModel = {
  value: Record<string, unknown>
}

export type KeyCorrectnessProofModel = {
  c: string
  xzCap: string
  xrCap: Array<[string, string]>
}

export interface CreateProofInput {
  credential: Credential
  linkSecret: string
  schemaId: string
  schema: Schema
  credentialDefinitionId: string
  credentialDefinition: CredentialDefinition
  presentationRequest: PresentationRequest
}

export interface CreateProofResult {
  presentation: Presentation
  presentationJson: Record<string, unknown>
}

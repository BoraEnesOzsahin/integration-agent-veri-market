import { Presentation, PresentationRequest, Schema } from '@hyperledger/anoncreds-nodejs'
import { getCredentialDefinitionById } from '../db/cred-def.repo'
import { getSchemaById } from '../db/schema.repo'
import { getPresentationById, updatePresentationVerified } from '../db/presentation.repo'
import { getPresentationRequestById } from '../db/presentation-request.repo'
import { isJsonRecord, rawValues } from '../json'

export interface VerifyPresentationInput {
  presentationId: string
}

export interface VerifyPresentationResult {
  presentationId: string
  verified: boolean
  disclosedAttributes: Record<string, string>
}

export interface VerifyExternalInput {
  presentation: Record<string, unknown>
  presentationRequest: {
    name: string
    version: string
    nonce: string
    requested_attributes: Record<string, unknown>
    requested_predicates?: Record<string, unknown>
  }
  schema: Record<string, unknown> & { id: string }
  credentialDefinition: Record<string, unknown> & { id: string }
  /** Doğrulayıcının kendi ürettiği nonce; sunum isteğindeki nonce ile birebir eşleşmelidir. */
  expectedNonce?: string
}

export interface VerifyExternalResult {
  verified: boolean
  nonceMatch: boolean
  credDefId: string
  disclosedAttributes: Record<string, string>
  provedPredicates: Array<RequestedPredicate>
}

type RequestedPredicate = { name: string; p_type: string; p_value: number }

function isRequestedPredicate(value: unknown): value is RequestedPredicate {
  return isJsonRecord(value) && typeof value.name === 'string' && typeof value.p_type === 'string' && typeof value.p_value === 'number'
}

/** A presentation's revealed attributes by name (the attr_ referent prefix removed), from requested_proof.revealed_attrs. */
function revealedAttributes(presentation: Record<string, unknown>): Record<string, string> {
  const requestedProof = presentation.requested_proof
  const raw = rawValues(isJsonRecord(requestedProof) ? requestedProof.revealed_attrs : undefined)
  const attributes: Record<string, string> = {}
  for (const [referent, value] of Object.entries(raw)) {
    attributes[referent.replace(/^attr_/, '')] = value
  }
  return attributes
}

export class VerificationService {
  /**
   * Durumsuz (DB'siz) doğrulama: kanıt sahibinin kendi servisindeki 'verified' bayrağına GÜVENMEZ.
   * Doğrulayıcı kendi nonce'unu, şemasını ve cred-def'ini verir; kriptografik doğrulama yeniden yapılır.
   */
  verifyExternal(input: VerifyExternalInput): VerifyExternalResult {
    if (!input?.presentation || !input?.presentationRequest || !input?.schema || !input?.credentialDefinition) {
      throw new Error('presentation, presentationRequest, schema and credentialDefinition are required.')
    }
    const nonceMatch = input.expectedNonce === undefined || String(input.presentationRequest.nonce) === String(input.expectedNonce)
    if (!nonceMatch) {
      return { verified: false, nonceMatch: false, credDefId: input.credentialDefinition.id, disclosedAttributes: {}, provedPredicates: [] }
    }

    const presentationRequest = PresentationRequest.fromJson(input.presentationRequest)
    const presentation = Presentation.fromJson(input.presentation)
    const schema = Schema.fromJson(input.schema)
    const credDef = input.credentialDefinition

    let verified: boolean
    try {
      verified = presentation.verify({
        presentationRequest,
        schemas: { [input.schema.id]: schema },
        credentialDefinitions: { [input.credentialDefinition.id]: credDef },
      })
    } catch {
      verified = false
    }

    const disclosedAttributes = revealedAttributes(input.presentation)
    const provedPredicates = Object.values(input.presentationRequest.requested_predicates ?? {}).filter(isRequestedPredicate)

    return { verified, nonceMatch: true, credDefId: input.credentialDefinition.id, disclosedAttributes, provedPredicates }
  }

  async verify(input: VerifyPresentationInput): Promise<VerifyPresentationResult> {
    if (!input.presentationId?.trim()) { throw new Error('presentationId is required.') }

    const presRow = await getPresentationById(input.presentationId)
    if (!presRow) { throw new Error(`Presentation not found: ${input.presentationId}`) }

    const presReqRow = await getPresentationRequestById(presRow.presentationRequestId)
    if (!presReqRow) { throw new Error(`Presentation request not found: ${presRow.presentationRequestId}`) }

    const credDefRow = await getCredentialDefinitionById(presReqRow.credDefId)
    if (!credDefRow) { throw new Error(`Credential definition not found: ${presReqRow.credDefId}`) }

    const schemaRow = await getSchemaById(credDefRow.credentialDefinition.schemaId)
    if (!schemaRow) { throw new Error(`Schema not found: ${credDefRow.credentialDefinition.schemaId}`) }

    const presReqJson = {
      name: presReqRow.name,
      version: presReqRow.version,
      nonce: presReqRow.nonce,
      requested_attributes: presReqRow.requestedAttributes,
      requested_predicates: presReqRow.requestedPredicates,
    }

    const presentationRequest = PresentationRequest.fromJson(presReqJson)
    const presentation = Presentation.fromJson(presRow.presentation)
    const schema = Schema.fromJson(schemaRow)
    const credDef = credDefRow.credentialDefinition

    const verified = presentation.verify({
      presentationRequest,
      schemas: { [schemaRow.id]: schema },
      credentialDefinitions: { [presReqRow.credDefId]: credDef },
    })

    await updatePresentationVerified(input.presentationId, verified)

    const disclosedAttributes = revealedAttributes(presRow.presentation)

    return { presentationId: input.presentationId, verified, disclosedAttributes }
  }
}

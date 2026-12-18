import type { Request, Response } from 'express'
import type { VerifyExternalInput } from '../anoncreds/verification-service'
import { VerificationService } from '../anoncreds/verification-service'
import { errorMessage } from './error-message'
import type { JsonRecord } from '../json'
import { isJsonRecord } from '../json'
import { bodyOf, optionalText } from './request-body'

/**
 * Checks the fields verifyExternal reads. The AnonCreds objects themselves pass through unchanged:
 * the anoncreds library parses them when it verifies.
 */
function parseVerifyExternalInput(body: JsonRecord): VerifyExternalInput {
  const { presentation, presentationRequest, schema, credentialDefinition } = body
  if (!isJsonRecord(presentation) || !isJsonRecord(presentationRequest) || !isJsonRecord(schema) || !isJsonRecord(credentialDefinition)) {
    throw new Error('presentation, presentationRequest, schema and credentialDefinition are required.')
  }
  const { name, version, nonce, requested_attributes: requestedAttributes, requested_predicates: requestedPredicates } = presentationRequest
  if (
    typeof name !== 'string' ||
    typeof version !== 'string' ||
    typeof nonce !== 'string' ||
    !isJsonRecord(requestedAttributes) ||
    (requestedPredicates !== undefined && !isJsonRecord(requestedPredicates))
  ) {
    throw new Error('presentationRequest needs a name, version, nonce and requested_attributes.')
  }
  const schemaId = schema.id
  const credDefId = credentialDefinition.id
  if (typeof schemaId !== 'string' || typeof credDefId !== 'string') {
    throw new Error('schema and credentialDefinition need an id.')
  }
  return {
    presentation,
    presentationRequest: {
      ...presentationRequest,
      name,
      version,
      nonce,
      requested_attributes: requestedAttributes,
      ...(requestedPredicates === undefined ? null : { requested_predicates: requestedPredicates }),
    },
    schema: { ...schema, id: schemaId },
    credentialDefinition: { ...credentialDefinition, id: credDefId },
    expectedNonce: optionalText(body.expectedNonce, 'expectedNonce'),
  }
}

/** Bağımsız (durumsuz) doğrulama: koordinatör, ajanın kanıtını kendi nonce'u ile yeniden doğrular. */
export class VerifyController {
  private readonly verificationService = new VerificationService()

  verifyExternal = async (req: Request, res: Response) => {
    try {
      const result = this.verificationService.verifyExternal(parseVerifyExternalInput(bodyOf(req)))
      res.json({ ok: true, data: result })
    } catch (error: unknown) {
      res.status(400).json({ ok: false, error: errorMessage(error) })
    }
  }
}

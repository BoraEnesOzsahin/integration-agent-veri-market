import { createHash, randomUUID } from 'node:crypto'
import type { Request, Response } from 'express'
import { WalletService } from '../anoncreds/wallet-service'
import { SchemaService } from '../anoncreds/schema-service'
import { CredentialDefinitionService } from '../anoncreds/cred-def-service'
import { LinkSecretService } from '../anoncreds/link-secret-service'
import { OfferService } from '../anoncreds/offer-service'
import { CredentialRequestService } from '../anoncreds/credential-request-service'
import { IssuanceService } from '../anoncreds/issuance-service'
import { ReceptionService } from '../anoncreds/reception-service'
import { PresentationRequestService } from '../anoncreds/presentation-request-service'
import { PresentationService } from '../anoncreds/presentation-service'
import { PredicateProofService } from '../anoncreds/predicate-proof-service'
import { errorMessage } from './error-message'
import { bodyOf, optionalJsonRecord, optionalPredicates, optionalText, optionalTextList, requiredText } from './request-body'
import { saveCredentialDefinition, getCredentialDefinitionById } from '../db/cred-def.repo'
import { getSchemaById } from '../db/schema.repo'
import { getPresentationById } from '../db/presentation.repo'
import {
  deleteProofRecords,
  getInstitutionCredentialByKey,
  getInstitutionDid,
  getLatestInstitutionCredential,
  getPredicateCommitment,
  saveInstitutionCredential,
  savePredicateCommitment,
} from '../db/institution-credential.repo'

const queues = new Map<string, Promise<unknown>>()

/** Aynı anahtar için işleri sırayla çalıştırır (tek süreç). */
function serialized<T>(key: string, job: () => Promise<T>): Promise<T> {
  const next = (queues.get(key) ?? Promise.resolve()).catch(() => undefined).then(job)
  queues.set(key, next)
  next.finally(() => { if (queues.get(key) === next) {queues.delete(key)} }).catch(() => undefined)
  return next
}

/**
 * Kurumun kalıcı belgesi: anahtar ve belge tanımı kurum ve tablo başına bir kez üretilir, yayınlarda yalnızca
 * belge yenilenir. Kanıtlar bu belgeden üretilir; böylece sorgu başına yeni kimlik açılmaz.
 */
export class InstitutionController {
  private walletService = new WalletService()
  private schemaService = new SchemaService()
  private credDefService = new CredentialDefinitionService()
  private linkSecretService = new LinkSecretService()
  private offerService = new OfferService()
  private credRequestService = new CredentialRequestService()
  private issuanceService = new IssuanceService()
  private receptionService = new ReceptionService()
  private presRequestService = new PresentationRequestService()
  private presentationService = new PresentationService()
  private predicateProofService = new PredicateProofService()

  issueCredential = async (req: Request, res: Response) => {
    try {
      const body = bodyOf(req)
      const institutionId = optionalText(body.institutionId, 'institutionId')
      const tableName = optionalText(body.tableName, 'tableName')
      const attributeValues = optionalJsonRecord(body.attributeValues, 'attributeValues')
      if (!institutionId || !tableName || !attributeValues || Object.keys(attributeValues).length === 0) {
        throw new Error('institutionId, tableName and attributeValues are required.')
      }
      // Aynı kurumun eşzamanlı yayınları sırayla işlenir: kimlik ve belge tanımı iki kez üretilmez
      const result = await serialized(institutionId, () => this.issue(institutionId, tableName, attributeValues))
      res.json({ ok: true, ...result })
    } catch (error: unknown) {
      res.status(400).json({ ok: false, error: errorMessage(error) })
    }
  }

  private async issue(institutionId: string, tableName: string, attributeValues: Record<string, unknown>) {
    const values: Record<string, string> = {}
    for (const [k, v] of Object.entries(attributeValues)) {
      values[k] = String(v)
    }
    const names = Object.keys(values).sort()
    const hash = createHash('sha256').update(`${institutionId}|${tableName}|${names.join(',')}`).digest('hex').slice(0, 16)
    const key = `${institutionId}/${tableName}/${hash}`

    const row = await getInstitutionCredentialByKey(key)
    let did = row?.did ?? (await getInstitutionDid(institutionId))
    if (!did) {
      did = (await this.walletService.createWallet({ label: `institution-${institutionId}-${hash}` })).did
    }
    let schemaId = row?.schemaId
    let credDefId = row?.credDefId
    let linkSecretId = row?.linkSecretId
    // Eski sürümler bir kurumun bütün tablolarına aynı belge tanımı adını verirdi; ikinci tablonun tanımı
    // kaydedilmez, kanıt da başka tablonun şemasını arardı. Tanım bu tablonun şemasına ait değilse yeniden üretilir.
    const storedCredDef = credDefId ? await getCredentialDefinitionById(credDefId) : null
    if (!schemaId || !credDefId || !storedCredDef || storedCredDef.credentialDefinition.schemaId !== schemaId) {
      const { schemaJson } = await this.schemaService.createSchema({
        issuerId: did,
        name: `verimarket-${hash}`,
        version: '1.0',
        attributeNames: names,
      })
      schemaId = schemaJson.id
      const credDef = await this.credDefService.createCredentialDefinition({ schemaId, issuerId: did, tag: `t-${hash}` })
      await saveCredentialDefinition(credDef.credentialDefinitionJson, credDef.credentialDefinitionPrivateJson, credDef.keyCorrectnessProofJson)
      credDefId = credDef.credentialDefinitionJson.id
      const saved = await getCredentialDefinitionById(credDefId)
      if (!saved || saved.credentialDefinition.schemaId !== schemaId) {
        throw new Error(`Belge tanımı ${credDefId} başka bir şemaya ait.`)
      }
    }
    if (!linkSecretId) {
      linkSecretId = (await this.linkSecretService.create({ label: `institution-${hash}-${randomUUID().slice(0, 8)}` })).id
    }

    const offer = await this.offerService.createOffer({ credDefId })
    const credRequest = await this.credRequestService.createRequest({ offerId: offer.id, linkSecretId })
    const issued = await this.issuanceService.issue({ credentialRequestId: credRequest.id, attributeValues: values })
    const held = await this.receptionService.receive({ issuedCredentialId: issued.id, linkSecretId })

    await saveInstitutionCredential({
      key,
      institutionId,
      tableName,
      did,
      schemaId,
      credDefId,
      linkSecretId,
      heldCredentialId: held.id,
      credential: held.credentialJson,
    })

    return { credDefId, attributeNames: names }
  }

  /**
   * Değeri yeni bir tuzla taahhüt eder ve açılımı saklar. Yayında hangi sütunun yeniden taahhüt edileceğine (değer
   * değişmediyse önceki taahhüdün korunmasına) ajanın yayın modülü karar verir; burası yalnızca saklar ve üretir.
   */
  commit = async (req: Request, res: Response) => {
    try {
      const body = bodyOf(req)
      const institutionId = optionalText(body.institutionId, 'institutionId')
      const tableName = optionalText(body.tableName, 'tableName')
      const metric = optionalText(body.metric, 'metric')
      const value = optionalText(body.value, 'value')
      if (!institutionId || !tableName || !metric || value === undefined || !/^-?\d{1,19}$/.test(value)) {
        throw new Error('institutionId, tableName, metric and an integer value are required.')
      }
      const committed = await serialized(`${institutionId}/${tableName}/${metric}`, async () => {
        const c = await this.predicateProofService.commit(value)
        await savePredicateCommitment(institutionId, tableName, metric, c)
        return c
      })
      res.json({ ok: true, commitment: committed.commitment })
    } catch (error: unknown) {
      res.status(400).json({ ok: false, error: errorMessage(error) })
    }
  }

  /**
   * Taahhüdün açılımı (değer ve tuz): yalnızca aynı makinedeki ajan çağırır; MPC girdi kontrolünde kurumun kendi
   * değerinin ve tuzunun gizli girdisi olur. Motor 127.0.0.1'i dinler, tuz makineden çıkmaz.
   */
  getOpening = async (req: Request, res: Response) => {
    const body = bodyOf(req)
    let institutionId: string, tableName: string, metric: string
    try {
      // Eksik alan hiçbir kayda uymaz: önceki gibi 404 döner
      institutionId = optionalText(body.institutionId, 'institutionId') ?? ''
      tableName = optionalText(body.tableName, 'tableName') ?? ''
      metric = optionalText(body.metric, 'metric') ?? ''
    } catch (error: unknown) {
      return res.status(400).json({ ok: false, error: errorMessage(error) })
    }
    const stored = await getPredicateCommitment(institutionId, tableName, metric)
    if (!stored) {
      return res.status(404).json({ ok: false, code: 'NO_COMMITMENT', error: 'Bu sütun için yayınlanmış taahhüt yok.' })
    }
    res.json({ ok: true, value: stored.value, salt: stored.salt, commitment: stored.commitment })
  }

  /**
   * Koşul kanıtı (PLONK), saklanan açılımdan. Yayının güncelliğine ajanın yayın modülü kanıttan önce karar verir;
   * istenen taahhüt saklanan değilse (araya yeni yayın girdiyse) kanıt üretilmez.
   */
  createPredicateProof = async (req: Request, res: Response) => {
    try {
      const body = bodyOf(req)
      // Eksik alan hiçbir kayda uymaz: önceki gibi 404 / 409 döner
      const institutionId = optionalText(body.institutionId, 'institutionId') ?? ''
      const tableName = optionalText(body.tableName, 'tableName') ?? ''
      const metric = optionalText(body.metric, 'metric') ?? ''
      const commitment = optionalText(body.commitment, 'commitment')
      const comparator = optionalText(body.comparator, 'comparator') ?? ''
      const limit = requiredText(body.limit, 'limit')
      const nonce = requiredText(body.nonce, 'nonce')
      const stored = await getPredicateCommitment(institutionId, tableName, metric)
      if (!stored) {
        return res.status(404).json({ ok: false, code: 'NO_COMMITMENT', error: 'Bu sütun için yayınlanmış taahhüt yok.' })
      }
      if (stored.commitment !== commitment) {
        return res.status(409).json({ ok: false, code: 'COMMITMENT_REPLACED', error: 'Taahhüt kanıttan önce yenilendi.' })
      }
      const { proof, publicSignals } = await this.predicateProofService.prove({ ...stored, comparator, limit, nonce })
      res.json({ ok: true, proof, publicSignals })
    } catch (error: unknown) {
      res.status(422).json({ ok: false, code: 'NOT_PROVABLE', error: errorMessage(error) })
    }
  }

  createProof = async (req: Request, res: Response) => {
    let presentationRequestId: string | undefined
    let presentationId: string | null = null
    try {
      const body = bodyOf(req)
      // Eksik kimlik hiçbir belgeye uymaz: önceki gibi 404 döner
      const institutionId = optionalText(body.institutionId, 'institutionId') ?? ''
      const tableName = optionalText(body.tableName, 'tableName') ?? ''
      const nonce = optionalText(body.nonce, 'nonce')
      const predicates = optionalPredicates(body.predicates)
      const revealedAttributes = optionalTextList(body.revealedAttributes, 'revealedAttributes')
      const row = await getLatestInstitutionCredential(institutionId, tableName)
      if (!row) {
        return res.status(404).json({ ok: false, code: 'NO_CREDENTIAL', error: 'Bu tablo için yayınlanmış belge yok.' })
      }
      const presReq = await this.presRequestService.createRequest({
        credDefId: row.credDefId,
        revealedAttributes: revealedAttributes ?? ['dataset_id', 'institution_id'],
        predicates: predicates ?? [],
        name: 'Veri Marketi Proof',
        nonce,
      })
      presentationRequestId = presReq.id

      const presentation = await this.presentationService.createPresentation({
        presentationRequestId: presReq.id,
        heldCredentialId: row.heldCredentialId,
        credentialJson: row.credential,
        linkSecretId: row.linkSecretId,
        credDefId: row.credDefId,
        schemaId: row.schemaId,
      })
      presentationId = presentation.id

      const presRow = await getPresentationById(presentation.id)
      const credDefRow = await getCredentialDefinitionById(row.credDefId)
      res.json({
        ok: true,
        credDefId: row.credDefId,
        artifacts: {
          presentation: presRow?.presentation,
          presentationRequest: {
            name: presReq.name,
            version: '1.0',
            nonce: presReq.nonce,
            requested_attributes: presReq.requestedAttributes,
            requested_predicates: presReq.requestedPredicates,
          },
          schema: await getSchemaById(row.schemaId).then(s => s && { id: s.id, name: s.name, version: s.version, issuerId: s.issuerId, attrNames: s.attrNames }),
          credentialDefinition: credDefRow?.credentialDefinition,
        },
      })
    } catch (error: unknown) {
      // Kimlik kanıtı değere bağlı değildir: buradaki hata veri değişikliği değil, belge veya motor hatasıdır
      res.status(500).json({ ok: false, code: 'PROOF_FAILED', error: errorMessage(error) })
    } finally {
      if (presentationRequestId) {
        await deleteProofRecords(presentationId, presentationRequestId).catch(() => undefined)
      }
    }
  }
}

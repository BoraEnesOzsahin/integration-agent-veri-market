import type { Request } from 'express'
import type { CreatePresentationRequestInput } from '../anoncreds/presentation-request-service'
import type { JsonRecord } from '../json'
import { isJsonRecord } from '../json'


/** The fields of a JSON request body. A body that is not a JSON object has none, as `req.body ?? {}` read before. */
export function bodyOf(req: Request): JsonRecord {
  const body: unknown = req.body
  return isJsonRecord(body) ? body : {}
}

/** A text field. Numbers are read as their decimal text, as String() did; an absent field is undefined. */
export function optionalText(value: unknown, name: string): string | undefined {
  if (value === undefined) {
    return undefined
  }
  if (typeof value === 'string') {
    return value
  }
  if (typeof value === 'number' || typeof value === 'bigint') {
    return String(value)
  }
  throw new Error(`${name} must be text or a number.`)
}

/** A text field that must be present and not empty. */
export function requiredText(value: unknown, name: string): string {
  const text = optionalText(value, name)
  if (!text) {
    throw new Error(`${name} is required.`)
  }
  return text
}

export function optionalJsonRecord(value: unknown, name: string): JsonRecord | undefined {
  if (value === undefined) {
    return undefined
  }
  if (!isJsonRecord(value)) {
    throw new Error(`${name} must be a JSON object.`)
  }
  return value
}

export function optionalTextList(value: unknown, name: string): Array<string> | undefined {
  if (value === undefined) {
    return undefined
  }
  if (!Array.isArray(value) || !value.every((item): item is string => typeof item === 'string')) {
    throw new Error(`${name} must be a list of text.`)
  }
  return value
}

type Predicate = NonNullable<CreatePresentationRequestInput['predicates']>[number]
const PREDICATE_TYPES: ReadonlySet<string> = new Set(['>=', '<=', '>', '<'])

function isPredicateType(value: unknown): value is Predicate['predicateType'] {
  return typeof value === 'string' && PREDICATE_TYPES.has(value)
}

/** Predicates as the agent sends them: name, predicateType (>=, <=, >, <) and a numeric predicateValue. */
export function optionalPredicates(value: unknown): Array<Predicate> | undefined {
  if (value === undefined) {
    return undefined
  }
  if (!Array.isArray(value)) {
    throw new Error('predicates must be a list.')
  }
  return value.map((item: unknown, index): Predicate => {
    if (
      !isJsonRecord(item) ||
      typeof item.name !== 'string' ||
      !isPredicateType(item.predicateType) ||
      typeof item.predicateValue !== 'number' ||
      !Number.isFinite(item.predicateValue)
    ) {
      throw new Error(`predicates[${index}] needs a name, a predicateType (>=, <=, >, <) and a numeric predicateValue.`)
    }
    return { name: item.name, predicateType: item.predicateType, predicateValue: item.predicateValue }
  })
}

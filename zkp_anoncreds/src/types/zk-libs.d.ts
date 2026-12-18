// snarkjs and circomlibjs ship no TypeScript types. These declarations cover
// only what predicate-proof-service uses; extend them when using more.

declare module 'snarkjs' {
  export const plonk: {
    fullProve(
      input: Record<string, bigint | number>,
      wasmFile: string,
      zkeyFile: string,
    ): Promise<{ proof: Record<string, unknown>; publicSignals: Array<string> }>
  }
}

declare module 'circomlibjs' {
  /** A field element in the wasm-backed Poseidon field. */
  export type FieldElement = Uint8Array

  export interface Poseidon {
    (inputs: Array<bigint>): FieldElement
    F: { toObject(element: FieldElement): bigint }
  }

  export function buildPoseidon(): Promise<Poseidon>
}

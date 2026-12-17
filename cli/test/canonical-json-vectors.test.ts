import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { canonicalHash, canonicalJson } from '../src/hashing.js'
import { canonicalMetadataHash } from '../src/metadata.js'
import { createProofManifest, serializeManifest } from '../src/manifest.js'

type VectorFixture = {
  fixtureVersion: number
  nonFiniteMarker: { key: string; values: string[] }
  validVectors: Array<{
    name: string
    input: unknown
    canonical: string
    sha256: string
  }>
  rejectedVectors: Array<{ name: string; input: unknown }>
}

const here = dirname(fileURLToPath(import.meta.url))
const fixturePath = resolve(here, '../../devx/fixtures/canonical-json-hash/vectors.json')
const vectors = JSON.parse(readFileSync(fixturePath, 'utf-8')) as VectorFixture
const markerKey = vectors.nonFiniteMarker.key

function reviveNonFinite(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(reviveNonFinite)
  if (value && typeof value === 'object') {
    const obj = value as Record<string, unknown>
    const keys = Object.keys(obj)
    if (keys.length === 1 && keys[0] === markerKey) {
      switch (obj[markerKey]) {
        case 'NaN':
          return Number.NaN
        case 'Infinity':
          return Number.POSITIVE_INFINITY
        case '-Infinity':
          return Number.NEGATIVE_INFINITY
        default:
          throw new Error(`unknown non-finite marker: ${String(obj[markerKey])}`)
      }
    }
    return Object.fromEntries(keys.map((key) => [key, reviveNonFinite(obj[key])]))
  }
  return value
}

describe('shared canonical JSON hashing vectors', () => {
  it('uses fixture version 1', () => {
    expect(vectors.fixtureVersion).toBe(1)
  })

  for (const vector of vectors.validVectors) {
    it(`matches canonical string and digest: ${vector.name}`, () => {
      expect(canonicalJson(vector.input)).toBe(vector.canonical)
      expect(canonicalHash(vector.input)).toBe(vector.sha256)
    })
  }

  for (const vector of vectors.rejectedVectors) {
    it(`rejects non-finite numbers: ${vector.name}`, () => {
      const input = reviveNonFinite(vector.input)
      expect(() => canonicalJson(input)).toThrow(/non-finite/)
      expect(() => canonicalHash(input)).toThrow(/non-finite/)
    })
  }

  it('canonicalizes nested metadata fields with the same hash as canonicalHash', () => {
    const metadata = {
      protocol: 'harpocrates',
      version: 2,
      tier: 'silent',
      sourceHash: 'a'.repeat(64),
      proofId: 'b'.repeat(64),
      timestamp: '2026-07-24T12:00:00.000Z',
      nested: { z: 1, a: { d: 4, c: 3 } },
    }
    expect(canonicalMetadataHash(metadata)).toBe(canonicalHash(metadata))
  })

  it('sorts nested manifest objects deterministically', () => {
    const manifest = createProofManifest({
      proofId: 'a'.repeat(64),
      tier: 'silent',
      network: 'Test SDF Network ; September 2015',
      contractId: 'CA',
      transactionRef: 'b'.repeat(64),
      videoHash: 'c'.repeat(64),
      metadataHash: 'd'.repeat(64),
      sourceHash: 'e'.repeat(64),
      timestamp: '2026-07-24T12:00:00.000Z',
      selectiveDisclosure: {
        schemaHash: 'aa'.repeat(32),
        publicInputs: 'bb'.repeat(64),
        predicateCommitment: 'cc'.repeat(32),
        circuitVersion: 1,
      },
    })
    expect(serializeManifest(manifest)).toBe(canonicalJson(manifest))
    expect(serializeManifest(manifest)).toContain(
      '"selectiveDisclosure":{"circuitVersion":1,"predicateCommitment":"' +
        'cc'.repeat(32) +
        '","publicInputs":"' +
        'bb'.repeat(64) +
        '","schemaHash":"' +
        'aa'.repeat(32) +
        '"}',
    )
  })
})

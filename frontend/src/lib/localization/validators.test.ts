import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  sanitizeEvidenceForLogging,
  validateArtifactSize,
  validateContract,
  validateDeploymentMetadata,
  validateEvidence,
  validateNotExpired,
  validateNotRevoked,
  validatePresence,
  validateProof,
  validateProofSize,
  validateVersion,
  type Evidence,
} from './validators'

// Limits mirrored from validators.ts. They are module-private there, so the
// boundary tests below pin them: a silent change to a limit fails here.
const MAX_ARTIFACT_SIZE = 10 * 1024 * 1024
const MAX_PROOF_SIZE = 1024 * 1024
const EXPIRY_BUFFER_MS = 5 * 60 * 1000
const SUPPORTED_VERSIONS = ['1.0.0', '1.1.0', '1.2.0']

const NOW = Date.UTC(2026, 11, 18, 12, 0, 0)
const MARKUP = '<script>alert(1)</script><img src=x onerror=alert(1)>'
const CONTROL = 'a\u0000b\u0007c\u001b[31md\u007f'

describe('validatePresence', () => {
  it('accepts present values, including falsy non-string values', () => {
    for (const value of ['x', 'Verified', 0, false, {}, [], new Uint8Array(0)]) {
      expect(validatePresence(value, 'field')).toEqual({ valid: true })
    }
  })

  it('rejects null and undefined with a missing-field error naming only the field', () => {
    expect(validatePresence(null, 'contractId')).toEqual({
      valid: false,
      error: 'Missing required field: contractId',
    })
    expect(validatePresence(undefined, 'contractId')).toEqual({
      valid: false,
      error: 'Missing required field: contractId',
    })
  })

  it('rejects empty and whitespace-only strings', () => {
    for (const value of ['', ' ', '\t\n\r ', '\u00a0', '\u3000']) {
      expect(validatePresence(value, 'label')).toEqual({ valid: false, error: 'Empty field: label' })
    }
  })

  it('does not put the rejected value in the error message', () => {
    const result = validatePresence('   ', 'secret')
    expect(result.error).toBe('Empty field: secret')
  })

  it('treats markup and control characters as present: it checks presence, not content', () => {
    expect(validatePresence(MARKUP, 'label')).toEqual({ valid: true })
    expect(validatePresence('\u0000', 'label')).toEqual({ valid: true })
    expect(validatePresence(CONTROL, 'label')).toEqual({ valid: true })
  })
})

describe('validateArtifactSize', () => {
  it('accepts a string of exactly the limit and rejects one byte more', () => {
    expect(validateArtifactSize('a'.repeat(MAX_ARTIFACT_SIZE), 'evidence.data')).toEqual({ valid: true })
    expect(validateArtifactSize('a'.repeat(MAX_ARTIFACT_SIZE + 1), 'evidence.data')).toEqual({
      valid: false,
      error: `Artifact too large: evidence.data is ${MAX_ARTIFACT_SIZE + 1} bytes (max ${MAX_ARTIFACT_SIZE})`,
    })
  })

  it('accepts a byte array of exactly the limit and rejects one byte more', () => {
    expect(validateArtifactSize(new Uint8Array(MAX_ARTIFACT_SIZE), 'blob')).toEqual({ valid: true })
    const result = validateArtifactSize(new Uint8Array(MAX_ARTIFACT_SIZE + 1), 'blob')
    expect(result.valid).toBe(false)
    expect(result.error).toContain(`${MAX_ARTIFACT_SIZE + 1} bytes`)
  })

  it('measures strings in UTF-8 bytes, not characters', () => {
    // "é" is two bytes in UTF-8, so half the limit in characters is exactly the limit.
    expect(validateArtifactSize('é'.repeat(MAX_ARTIFACT_SIZE / 2), 'data').valid).toBe(true)
    expect(validateArtifactSize('é'.repeat(MAX_ARTIFACT_SIZE / 2) + 'a', 'data').valid).toBe(false)
  })

  it('accepts empty input', () => {
    expect(validateArtifactSize('', 'data')).toEqual({ valid: true })
    expect(validateArtifactSize(new Uint8Array(0), 'data')).toEqual({ valid: true })
  })

  it('reports the size and field name but never the content', () => {
    const payload = 'TOP-SECRET-' + 'x'.repeat(MAX_ARTIFACT_SIZE)
    const result = validateArtifactSize(payload, 'evidence.data')
    expect(result.valid).toBe(false)
    expect(result.error).toContain('evidence.data')
    expect(result.error).not.toContain('TOP-SECRET')
  })
})

describe('validateProofSize', () => {
  // JSON.stringify({ p: s }) is s.length + 8 bytes for ASCII s: {"p":"..."}.
  const OVERHEAD = JSON.stringify({ p: '' }).length

  it('accepts a proof whose JSON is exactly the limit and rejects one byte more', () => {
    expect(validateProofSize({ p: 'a'.repeat(MAX_PROOF_SIZE - OVERHEAD) })).toEqual({ valid: true })
    expect(validateProofSize({ p: 'a'.repeat(MAX_PROOF_SIZE - OVERHEAD + 1) })).toEqual({
      valid: false,
      error: `Proof too large: ${MAX_PROOF_SIZE + 1} bytes (max ${MAX_PROOF_SIZE})`,
    })
  })

  it('counts JSON escaping, so control characters and markup take more bytes', () => {
    // A NUL byte serialises as \u0000 (6 bytes); < and > are not escaped by JSON.stringify.
    expect(JSON.stringify({ p: '\u0000' }).length).toBe(OVERHEAD + 6)
    const nulCount = Math.floor((MAX_PROOF_SIZE - OVERHEAD) / 6) + 1
    expect(validateProofSize({ p: '\u0000'.repeat(nulCount) }).valid).toBe(false)
    expect(validateProofSize({ p: MARKUP }).valid).toBe(true)
  })

  it('accepts an empty proof object', () => {
    expect(validateProofSize({})).toEqual({ valid: true })
  })

  it('does not put proof content in the error message', () => {
    const result = validateProofSize({ witness: 'w1tness-' + 'a'.repeat(MAX_PROOF_SIZE) })
    expect(result.valid).toBe(false)
    expect(result.error).not.toContain('w1tness')
  })
})

describe('validateVersion', () => {
  it('accepts every supported version', () => {
    for (const version of SUPPORTED_VERSIONS) {
      expect(validateVersion(version)).toEqual({ valid: true })
    }
  })

  it('rejects unsupported and malformed versions and lists the supported ones', () => {
    for (const version of ['', '2.0.0', '1.3.0', '1.0', 'v1.0.0', '1.0.0-rc.1', 'latest']) {
      const result = validateVersion(version)
      expect(result.valid).toBe(false)
      expect(result.error).toContain(`Supported: ${SUPPORTED_VERSIONS.join(', ')}`)
    }
  })

  it('matches exactly: no trimming, case folding or prefix matching', () => {
    for (const version of [' 1.0.0', '1.0.0 ', '1.0.0\n', '1.0.00', '01.0.0', '1.0.0.0']) {
      expect(validateVersion(version).valid).toBe(false)
    }
  })

  it('rejects versions carrying markup or control characters', () => {
    expect(validateVersion(`1.0.0${MARKUP}`).valid).toBe(false)
    expect(validateVersion('1.0.0\u0000').valid).toBe(false)
    expect(validateVersion(`\u001b[31m1.0.0`).valid).toBe(false)
  })

  it('rejects an oversized version string', () => {
    expect(validateVersion('1.0.0'.repeat(100_000)).valid).toBe(false)
  })
})

describe('validateNotExpired', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    vi.setSystemTime(NOW)
  })
  afterEach(() => {
    vi.useRealTimers()
  })

  const evidence = (expiresAt?: number): Evidence => ({ data: 'd', expiresAt })

  it('accepts evidence with no expiry or an expiry of zero', () => {
    expect(validateNotExpired(evidence())).toEqual({ valid: true })
    expect(validateNotExpired(evidence(0))).toEqual({ valid: true })
  })

  it('accepts evidence that expires in the future or just now', () => {
    expect(validateNotExpired(evidence(NOW + 60_000))).toEqual({ valid: true })
    expect(validateNotExpired(evidence(NOW))).toEqual({ valid: true })
  })

  it('allows the five-minute clock-skew buffer up to its exact edge', () => {
    expect(validateNotExpired(evidence(NOW - EXPIRY_BUFFER_MS))).toEqual({ valid: true })
    expect(validateNotExpired(evidence(NOW - EXPIRY_BUFFER_MS - 1))).toEqual({
      valid: false,
      error: 'Evidence has expired',
    })
  })

  it('rejects long-expired evidence without echoing the timestamp', () => {
    const result = validateNotExpired(evidence(NOW - 24 * 60 * 60 * 1000))
    expect(result).toEqual({ valid: false, error: 'Evidence has expired' })
  })
})

describe('validateNotRevoked', () => {
  it('accepts contracts that are not revoked', () => {
    expect(validateNotRevoked({})).toEqual({ valid: true })
    expect(validateNotRevoked({ revoked: false })).toEqual({ valid: true })
  })

  it('rejects revoked contracts', () => {
    expect(validateNotRevoked({ revoked: true })).toEqual({ valid: false, error: 'Contract has been revoked' })
  })
})

describe('sanitizeEvidenceForLogging', () => {
  it('removes private keys, secrets, media and witness values', () => {
    const evidence: Evidence = {
      data: 'hash-only',
      expiresAt: 123,
      privateKey: 'S-PRIVATE',
      secret: 'hunter2',
      media: new Uint8Array([1, 2, 3]),
      witnessValue: '42',
      label: 'case-7',
    }
    const logged = sanitizeEvidenceForLogging(evidence)
    expect(logged).toEqual({ data: 'hash-only', expiresAt: 123, label: 'case-7' })
    expect(JSON.stringify(logged)).not.toMatch(/S-PRIVATE|hunter2|"42"/)
  })

  it('does not mutate the input', () => {
    const evidence: Evidence = { data: 'd', secret: 's' }
    sanitizeEvidenceForLogging(evidence)
    expect(evidence).toEqual({ data: 'd', secret: 's' })
  })

  it('returns a copy even when there is nothing to remove', () => {
    const evidence: Evidence = { data: 'd' }
    const logged = sanitizeEvidenceForLogging(evidence)
    expect(logged).toEqual({ data: 'd' })
    expect(logged).not.toBe(evidence)
  })

  it('removes only top-level sensitive fields', () => {
    const logged = sanitizeEvidenceForLogging({ data: 'd', meta: { secret: 'nested' } })
    expect(logged).toEqual({ data: 'd', meta: { secret: 'nested' } })
  })
})

describe('validateDeploymentMetadata', () => {
  it('accepts a supported version with a contract id', () => {
    expect(validateDeploymentMetadata({ version: '1.2.0', contractId: 'CABC' })).toEqual({ valid: true })
  })

  it('rejects an unsupported version before checking the contract id', () => {
    const result = validateDeploymentMetadata({ version: '9.9.9', contractId: '' })
    expect(result.valid).toBe(false)
    expect(result.error).toMatch(/^Unsupported version/)
  })

  it('rejects an empty or whitespace-only contract id', () => {
    expect(validateDeploymentMetadata({ version: '1.0.0', contractId: '' })).toEqual({
      valid: false,
      error: 'Empty field: contractId',
    })
    expect(validateDeploymentMetadata({ version: '1.0.0', contractId: ' \t' }).valid).toBe(false)
  })

  it('rejects a missing contract id at runtime', () => {
    const metadata = { version: '1.0.0' } as unknown as Parameters<typeof validateDeploymentMetadata>[0]
    expect(validateDeploymentMetadata(metadata)).toEqual({
      valid: false,
      error: 'Missing required field: contractId',
    })
  })
})

describe('validateEvidence', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    vi.setSystemTime(NOW)
  })
  afterEach(() => {
    vi.useRealTimers()
  })

  it('accepts present, in-limit, unexpired evidence', () => {
    expect(validateEvidence({ data: 'hash', expiresAt: NOW + 1000 })).toEqual({ valid: true })
    expect(validateEvidence({ data: new Uint8Array(16) })).toEqual({ valid: true })
  })

  it('rejects missing evidence', () => {
    const missing = null as unknown as Evidence
    expect(validateEvidence(missing)).toEqual({ valid: false, error: 'Missing required field: evidence' })
  })

  it('rejects oversized evidence data and names the field', () => {
    const result = validateEvidence({ data: 'a'.repeat(MAX_ARTIFACT_SIZE + 1) })
    expect(result.valid).toBe(false)
    expect(result.error).toContain('evidence.data')
  })

  it('rejects expired evidence', () => {
    expect(validateEvidence({ data: 'hash', expiresAt: NOW - EXPIRY_BUFFER_MS - 1 })).toEqual({
      valid: false,
      error: 'Evidence has expired',
    })
  })

  it('reports the size failure first when evidence is both oversized and expired', () => {
    const result = validateEvidence({ data: 'a'.repeat(MAX_ARTIFACT_SIZE + 1), expiresAt: 1 })
    expect(result.error).toMatch(/^Artifact too large/)
  })
})

describe('validateProof', () => {
  it('accepts a present, in-limit proof', () => {
    expect(validateProof({ a: '0x01', b: ['0x02'] })).toEqual({ valid: true })
  })

  it('rejects a missing proof', () => {
    expect(validateProof(undefined as unknown as Record<string, unknown>)).toEqual({
      valid: false,
      error: 'Missing required field: proof',
    })
  })

  it('rejects an oversized proof', () => {
    expect(validateProof({ p: 'a'.repeat(MAX_PROOF_SIZE) }).valid).toBe(false)
  })
})

describe('validateContract', () => {
  it('accepts a present, active contract', () => {
    expect(validateContract({ id: 'CABC', revoked: false })).toEqual({ valid: true })
  })

  it('rejects a missing contract', () => {
    expect(validateContract(null as unknown as { revoked?: boolean })).toEqual({
      valid: false,
      error: 'Missing required field: contract',
    })
  })

  it('rejects a revoked contract', () => {
    expect(validateContract({ id: 'CABC', revoked: true })).toEqual({
      valid: false,
      error: 'Contract has been revoked',
    })
  })
})

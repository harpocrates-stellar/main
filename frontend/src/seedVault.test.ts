import { describe, it, expect, vi } from 'vitest'
import { fieldSecret, hasSeeds, deriveSeeds, createClearSeeds } from './seedVault'
import { fieldSecret as utilsFieldSecret } from './utils'

describe('fieldSecret', () => {
  it('is the single canonical implementation re-exported from utils', () => {
    expect(fieldSecret).toBe(utilsFieldSecret)
  })

  it('returns a deterministic decimal string for a given label and seed', async () => {
    const a = await fieldSecret('credential', 'StrongSeed42!')
    const b = await fieldSecret('credential', 'StrongSeed42!')
    expect(a).toBe(b)
    expect(a).toMatch(/^\d+$/)
  })

  it('returns different values for different labels', async () => {
    const credential = await fieldSecret('credential', 'StrongSeed42!')
    const nullifier = await fieldSecret('nullifier', 'StrongSeed42!')
    expect(credential).not.toBe(nullifier)
  })

  it('returns different values for different seeds', async () => {
    const a = await fieldSecret('credential', 'StrongSeedA42!')
    const b = await fieldSecret('credential', 'StrongSeedB42!')
    expect(a).not.toBe(b)
  })

  it('never returns zero (maps zero to "1")', async () => {
    const results = await Promise.all(
      Array.from({ length: 50 }, (_, i) =>
        fieldSecret('credential', `StrongSeed${i}42!`),
      ),
    )
    for (const result of results) {
      expect(result).not.toBe('0')
      expect(result).not.toBe('0n')
    }
  })

  it('returns a value within the BN254 field', async () => {
    const value = await fieldSecret('credential', 'StrongTestSeed42!')
    const bn = BigInt(value)
    expect(bn).toBeGreaterThan(0n)
    expect(bn).toBeLessThan(
      21888242871839275222246405745257275088548364400416034343698204186575808495617n,
    )
  })
})

describe('hasSeeds', () => {
  it('returns true when both seeds are non-empty', () => {
    expect(
      hasSeeds({
        credentialSeed: 'StrongSeed42!',
        nullifierSeed: 'StrongNullifier42!',
      }),
    ).toBe(true)
  })

  it('returns false when credential seed is empty', () => {
    expect(hasSeeds({ credentialSeed: '', nullifierSeed: 'def' })).toBe(false)
  })

  it('returns false when nullifier seed is empty', () => {
    expect(hasSeeds({ credentialSeed: 'abc', nullifierSeed: '' })).toBe(false)
  })

  it('returns false when both seeds are empty', () => {
    expect(hasSeeds({ credentialSeed: '', nullifierSeed: '' })).toBe(false)
  })

  it('trims whitespace before checking', () => {
    expect(hasSeeds({ credentialSeed: '   ', nullifierSeed: 'StrongSeed42!' })).toBe(false)
    expect(hasSeeds({ credentialSeed: 'StrongSeed42!', nullifierSeed: '   ' })).toBe(false)
  })

  it('returns false when either seed is below the minimum strength', () => {
    expect(
      hasSeeds({ credentialSeed: 'short', nullifierSeed: 'StrongNullifier42!' }),
    ).toBe(false)
    expect(
      hasSeeds({ credentialSeed: 'StrongSeed42!', nullifierSeed: 'short' }),
    ).toBe(false)
  })
})

describe('deriveSeeds', () => {
  it('trims whitespace from both seeds', () => {
    const result = deriveSeeds({
      credentialSeed: '  StrongSeed42!  ',
      nullifierSeed: '  StrongNullifier42!  ',
    })
    expect(result).toEqual({
      credentialSeed: 'StrongSeed42!',
      nullifierSeed: 'StrongNullifier42!',
    })
  })

  it('returns the same values when already trimmed', () => {
    const result = deriveSeeds({
      credentialSeed: 'StrongSeed42!',
      nullifierSeed: 'StrongNullifier42!',
    })
    expect(result).toEqual({
      credentialSeed: 'StrongSeed42!',
      nullifierSeed: 'StrongNullifier42!',
    })
  })

  it('rejects weak seeds', () => {
    expect(() =>
      deriveSeeds({
        credentialSeed: 'short',
        nullifierSeed: 'StrongNullifier42!',
      }),
    ).toThrow('Seeds must meet the minimum passphrase strength')
  })
})

describe('createClearSeeds', () => {
  it('returns a function that calls the setter with empty string', () => {
    const setter = vi.fn()
    const clear = createClearSeeds(setter)
    clear()
    expect(setter).toHaveBeenCalledWith('')
  })

  it('can be used to clear both credential and nullifier setters', () => {
    const setCredential = vi.fn()
    const setNullifier = vi.fn()
    const clearCredential = createClearSeeds(setCredential)
    const clearNullifier = createClearSeeds(setNullifier)

    clearCredential()
    clearNullifier()

    expect(setCredential).toHaveBeenCalledWith('')
    expect(setNullifier).toHaveBeenCalledWith('')
  })
})

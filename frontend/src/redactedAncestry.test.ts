import { afterEach, describe, expect, it, vi } from 'vitest'
import { CircuitInputError } from './circuitInputSchema'
import {
  REDACTED_ANCESTRY_ARTIFACT_VERSION,
  generateRedactedAncestryProof,
  getRedactedAncestryArtifactAvailability,
  verifyRedactedAncestryProof,
  type RedactedAncestryWitness,
} from './redactedAncestry'

const { noirExecute, generateProofMock, verifyProofMock, destroyMock } = vi.hoisted(() => ({
  noirExecute: vi.fn(),
  generateProofMock: vi.fn(),
  verifyProofMock: vi.fn().mockResolvedValue(true),
  destroyMock: vi.fn(),
}))

vi.mock('@aztec/bb.js', () => ({
  UltraHonkBackend: class {
    generateProof(...args: unknown[]) {
      return generateProofMock(...args)
    }

    verifyProof(...args: unknown[]) {
      return verifyProofMock(...args)
    }

    destroy(...args: unknown[]) {
      return destroyMock(...args)
    }
  },
}))

vi.mock('@noir-lang/noir_js', () => ({
  Noir: class {
    execute = noirExecute
  },
}))

const HELPER_PATH = '/noir/redacted_ancestry_helper.json'
const MAIN_PATH = '/noir/redacted_ancestry.json'

const publishedManifest = {
  artifacts: [
    { path: 'frontend/public/noir/redacted_ancestry.json' },
    { path: 'frontend/public/noir/redacted_ancestry_helper.json' },
  ],
  skipped: [] as string[],
}

const witness: RedactedAncestryWitness = {
  parent_hash_hi: '1',
  parent_hash_lo: '1',
  parent_blinding: '1',
  mask_commitment: '1',
  redaction_seed: '1',
  credential_secret: '1',
  nullifier_secret: '1',
  depth: 1,
}

const validProof = {
  artifactVersion: REDACTED_ANCESTRY_ARTIFACT_VERSION,
  proof: '00',
  publicInputs: '0'.repeat(8 * 64),
}

function okResponse() {
  return new Response('{}', { status: 200 })
}

function failedResponse() {
  return new Response('', { status: 503 })
}

describe('redacted ancestry circuit load retries', () => {
  afterEach(() => {
    vi.restoreAllMocks()
    vi.clearAllMocks()
  })

  it('clears a rejected helper load so the next proof request retries it', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValue(failedResponse())

    await expect(generateRedactedAncestryProof(witness, publishedManifest)).rejects.toThrowError(
      new CircuitInputError('circuit_load_failed'),
    )
    await expect(generateRedactedAncestryProof(witness, publishedManifest)).rejects.toThrowError(
      new CircuitInputError('circuit_load_failed'),
    )

    const helperCalls = fetchSpy.mock.calls.filter(([path]) => path === HELPER_PATH)
    const mainCalls = fetchSpy.mock.calls.filter(([path]) => path === MAIN_PATH)
    expect(helperCalls).toHaveLength(2)
    expect(mainCalls).toHaveLength(2)
  })

  it('keeps a successful helper load cached across failed proof requests', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const path = String(input)
      if (path === HELPER_PATH) return okResponse()
      return failedResponse()
    })

    await expect(generateRedactedAncestryProof(witness, publishedManifest)).rejects.toThrowError(
      new CircuitInputError('circuit_load_failed'),
    )
    await expect(generateRedactedAncestryProof(witness, publishedManifest)).rejects.toThrowError(
      new CircuitInputError('circuit_load_failed'),
    )

    const helperCalls = fetchSpy.mock.calls.filter(([path]) => path === HELPER_PATH)
    const mainCalls = fetchSpy.mock.calls.filter(([path]) => path === MAIN_PATH)
    expect(helperCalls).toHaveLength(1)
    expect(mainCalls).toHaveLength(2)
  })

  it('retries a rejected main load and caches the subsequent success for verification', async () => {
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(failedResponse())
      .mockResolvedValue(okResponse())

    await expect(verifyRedactedAncestryProof(validProof, publishedManifest)).rejects.toThrowError(
      new CircuitInputError('circuit_load_failed'),
    )
    await expect(verifyRedactedAncestryProof(validProof, publishedManifest)).resolves.toBe(true)
    await expect(verifyRedactedAncestryProof(validProof, publishedManifest)).resolves.toBe(true)

    expect(fetchSpy).toHaveBeenCalledTimes(2)
  })

  it('reports unsupported and makes no network request when artifacts are skipped', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch')
    // Default manifest lists both redacted ancestry artifacts as skipped.
    expect(getRedactedAncestryArtifactAvailability()).toEqual({
      available: false,
      status: 'unsupported',
      unavailableArtifacts: [
        'frontend/public/noir/redacted_ancestry.json',
        'frontend/public/noir/redacted_ancestry_helper.json',
      ],
    })
    await expect(generateRedactedAncestryProof(witness)).rejects.toThrowError(
      new CircuitInputError('artifact_unavailable'),
    )
    await expect(verifyRedactedAncestryProof(validProof)).rejects.toThrowError(
      new CircuitInputError('artifact_unavailable'),
    )
    expect(fetchSpy).not.toHaveBeenCalled()
  })

  it('reports available only when both artifacts are published and not skipped', () => {
    expect(getRedactedAncestryArtifactAvailability(publishedManifest)).toEqual({
      available: true,
      status: 'available',
      unavailableArtifacts: [],
    })
    expect(
      getRedactedAncestryArtifactAvailability({
        artifacts: publishedManifest.artifacts,
        skipped: ['frontend/public/noir/redacted_ancestry_helper.json'],
      }).status,
    ).toBe('unsupported')
    expect(getRedactedAncestryArtifactAvailability({ artifacts: [], skipped: [] }).available).toBe(false)
  })

  it.each([
    ['depth below the supported range', { ...witness, depth: 0 }],
    ['depth above the supported range', { ...witness, depth: 5 }],
    ['a non-decimal witness field', { ...witness, parent_hash_hi: '0x1' }],
    ['an oversized witness field', { ...witness, parent_hash_hi: '1'.repeat(79) }],
  ])('rejects %s before requesting circuit artifacts', async (_name, invalidWitness) => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch')

    await expect(generateRedactedAncestryProof(invalidWitness, publishedManifest)).rejects.toThrowError(
      new CircuitInputError('invalid_input'),
    )

    expect(fetchSpy).not.toHaveBeenCalled()
  })

  it.each([
    ['a truncated frame', '0'.repeat(7 * 64)],
    ['an extended frame', '0'.repeat(9 * 64)],
  ])('rejects %s before loading the verifier artifact', async (_name, publicInputs) => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch')

    await expect(
      verifyRedactedAncestryProof({ ...validProof, publicInputs }, publishedManifest),
    ).rejects.toThrowError(new CircuitInputError('invalid_input'))

    expect(fetchSpy).not.toHaveBeenCalled()
  })

  it('encodes the mocked circuit outputs as the canonical eight-field public frame', async () => {
    const helperOutputs = ['1', '2', '3', '4', '5', '2', '7']
    const expectedOperationType = BigInt('0x726564616374').toString(10)
    const publicInputs = [
      helperOutputs[0],
      helperOutputs[1],
      helperOutputs[2],
      expectedOperationType,
      helperOutputs[3],
      helperOutputs[4],
      helperOutputs[5],
      helperOutputs[6],
    ]

    noirExecute
      .mockResolvedValueOnce({ returnValue: helperOutputs })
      .mockImplementationOnce(async (inputs: Record<string, string>) => {
        console.log('main inputs', inputs)
        expect(inputs).toMatchObject({
          parent_commitment: '1',
          derivative_digest: '2',
          parameters_digest: '3',
          operation_type: expectedOperationType,
          ancestry_root: '4',
          nullifier: '5',
          depth: '2',
          domain_tag: '7',
        })
        return { witness: new Uint8Array([1, 2, 3]) }
      })
    generateProofMock.mockResolvedValue({
      proof: new Uint8Array(64),
      publicInputs,
    })
    verifyProofMock.mockResolvedValue(true)

    let result
    try {
      result = await generateRedactedAncestryProof(witness, publishedManifest)
    } catch (error) {
      console.log({
        error,
        noirCalls: noirExecute.mock.calls,
        generateCalls: generateProofMock.mock.calls,
        verifyCalls: verifyProofMock.mock.calls,
      })
      throw error
    }
    const expectedFrame = publicInputs
      .map((value) => BigInt(value).toString(16).padStart(64, '0'))
      .join('')

    expect(result.publicInputs).toBe(expectedFrame)
    expect(result.publicInputBytes).toBe(256)
    expect(result.proofBytes).toBe(64)
    expect(generateProofMock).toHaveBeenCalledWith(new Uint8Array([1, 2, 3]), { keccak: true })
    expect(verifyProofMock).toHaveBeenCalledWith(
      { proof: new Uint8Array(64), publicInputs },
      { keccak: true },
    )
    expect(destroyMock).toHaveBeenCalled()
  })
})

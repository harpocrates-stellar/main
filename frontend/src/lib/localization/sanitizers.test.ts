import { describe, it, expect } from 'vitest'
import {
  isWithinSizeLimit,
  sanitizeInput,
  sanitizeKey,
  sanitizeMetadata,
  sanitizeProof,
  sanitizeString,
  sanitizeWitnessData,
  validateArtifactSize,
  validateProofSize,
  validateWitnessDataSize,
} from './sanitizers'

// Limits mirrored from sanitizers.ts. They are module-private there, so the
// boundary tests below pin them: a silent change to a limit fails here.
const MAX_ARTIFACT_SIZE_BYTES = 10 * 1024 * 1024
const MAX_METADATA_LENGTH = 4096
const MAX_PROOF_LENGTH = 1024 * 1024
const MAX_WITNESS_DATA_LENGTH = 512 * 1024
const MAX_INPUT_LENGTH = 100 * 1024

// Every character the sanitizers strip: C0 controls except tab (0x09),
// newline (0x0A) and carriage return (0x0D), plus DEL (0x7F).
const STRIPPED_CODES = [
  ...Array.from({ length: 0x09 }, (_, i) => i),
  0x0b,
  0x0c,
  ...Array.from({ length: 0x1f - 0x0e + 1 }, (_, i) => 0x0e + i),
  0x7f,
]
const STRIPPED_CHARS = STRIPPED_CODES.map((code) => String.fromCharCode(code)).join('')
const NON_STRINGS: unknown[] = [undefined, null, 0, 1, true, false, {}, [], ['a'], Symbol('s'), () => 'x', 10n]

describe('sanitizeString', () => {
  it('returns ordinary text unchanged', () => {
    expect(sanitizeString('Verified on Stellar testnet')).toBe('Verified on Stellar testnet')
    expect(sanitizeString('')).toBe('')
  })

  it('strips every C0 control character except tab, newline and carriage return, and strips DEL', () => {
    expect(STRIPPED_CODES).toHaveLength(30)
    expect(sanitizeString(`a${STRIPPED_CHARS}b`)).toBe('ab')
    for (const char of STRIPPED_CHARS) {
      expect(sanitizeString(`x${char}y`)).toBe('xy')
    }
  })

  it('keeps tab, newline and carriage return', () => {
    expect(sanitizeString('line 1\r\nline 2\tcolumn')).toBe('line 1\r\nline 2\tcolumn')
  })

  it('removes embedded null bytes that could truncate strings downstream', () => {
    expect(sanitizeString('label\u0000.evil')).toBe('label.evil')
    expect(sanitizeString('\u0000\u0000\u0000')).toBe('')
  })

  it('strips ANSI escape introducers so terminal sequences cannot be injected', () => {
    // ESC (0x1B) is removed; the printable remainder is left as text.
    expect(sanitizeString('\u001b[31mred\u001b[0m')).toBe('[31mred[0m')
  })

  it('preserves non-ASCII localized text, including RTL, CJK, combining marks and emoji', () => {
    const samples = [
      'Vérification réussie',
      'Überprüfung erfolgreich',
      'تم التحقق بنجاح',
      '検証に成功しました',
      '검증 성공',
      'प्रमाणित',
      'e\u0301',
      'Proof 🔐✅',
      '\u00a0non-breaking',
    ]
    for (const sample of samples) {
      expect(sanitizeString(sample)).toBe(sample)
    }
  })

  it('does not treat C1 controls or Unicode bidi/zero-width format characters as control characters', () => {
    // Documents current scope: only C0 controls and DEL are stripped.
    const input = 'a\u0085b\u200bc\u202ed\u2066e'
    expect(sanitizeString(input)).toBe(input)
  })

  it('leaves HTML and script-like markup as text instead of escaping it', () => {
    // The sanitizer is not an HTML escaper; React escapes text when it renders.
    const markup = '<img src=x onerror="alert(1)"><script>alert(1)</script>'
    expect(sanitizeString(markup)).toBe(markup)
  })

  it('strips control characters hidden inside markup without otherwise changing it', () => {
    expect(sanitizeString('<scr\u0000ipt>')).toBe('<script>')
  })

  it('accepts input of exactly the default limit and rejects one character more', () => {
    expect(sanitizeString('a'.repeat(MAX_INPUT_LENGTH))).toBe('a'.repeat(MAX_INPUT_LENGTH))
    expect(sanitizeString('a'.repeat(MAX_INPUT_LENGTH + 1))).toBeNull()
  })

  it('honours a custom maxLength at the boundary', () => {
    expect(sanitizeString('abcde', 5)).toBe('abcde')
    expect(sanitizeString('abcdef', 5)).toBeNull()
    expect(sanitizeString('', 0)).toBe('')
    expect(sanitizeString('a', 0)).toBeNull()
  })

  it('checks the length before stripping, so control characters count toward the limit', () => {
    expect(sanitizeString('ab\u0000', 3)).toBe('ab')
    expect(sanitizeString('abc\u0000', 3)).toBeNull()
  })

  it('measures length in UTF-16 code units, so an astral emoji counts as two', () => {
    expect('🔐'.length).toBe(2)
    expect(sanitizeString('🔐', 2)).toBe('🔐')
    expect(sanitizeString('🔐', 1)).toBeNull()
  })

  it('rejects non-string input with null instead of coercing it', () => {
    for (const value of NON_STRINGS) {
      expect(sanitizeString(value)).toBeNull()
    }
    // A String object is not a primitive string either.
    expect(sanitizeString(new String('wrapped'))).toBeNull()
  })

  it('returns the same result when applied twice', () => {
    const once = sanitizeString(`mixed\u0007text\u007f\n`)
    expect(once).toBe('mixedtext\n')
    expect(sanitizeString(once)).toBe(once)
  })

  it('gives the same result on repeated calls with the shared global pattern', () => {
    // Guards against lastIndex state leaking between calls of a /g regex.
    for (let i = 0; i < 5; i += 1) {
      expect(sanitizeString('a\u0001b\u0002c')).toBe('abc')
    }
  })
})

describe('sanitizeKey', () => {
  it('accepts dotted, dashed and underscored localization keys', () => {
    for (const key of ['verify.title', 'studio.upload-hint', 'errors.proof_invalid', 'A1', '0', '.', '-', '_', 'a..b']) {
      expect(sanitizeKey(key)).toBe(key)
    }
  })

  it('returns the key unchanged rather than rewriting it', () => {
    expect(sanitizeKey('Verify.Title_2')).toBe('Verify.Title_2')
  })

  it('rejects an empty key', () => {
    expect(sanitizeKey('')).toBeNull()
  })

  it('accepts a key of exactly the metadata limit and rejects one character more', () => {
    expect(sanitizeKey('k'.repeat(MAX_METADATA_LENGTH))).toBe('k'.repeat(MAX_METADATA_LENGTH))
    expect(sanitizeKey('k'.repeat(MAX_METADATA_LENGTH + 1))).toBeNull()
  })

  it('rejects keys with whitespace, markup, path, template or query characters', () => {
    const unsafe = [
      'verify title',
      ' verify',
      'verify\n',
      'verify\t',
      '<script>',
      'a"b',
      "a'b",
      'a/b',
      '../secrets',
      'a\\b',
      '${title}',
      '{{title}}',
      'a=b',
      'a&b',
      'a?b',
      'a#b',
      'a:b',
      'a;b',
      'a%20b',
      'a@b',
      'a+b',
      'a,b',
    ]
    for (const key of unsafe) {
      expect(sanitizeKey(key)).toBeNull()
    }
  })

  it('rejects keys containing control characters instead of stripping them', () => {
    expect(sanitizeKey('verify\u0000.title')).toBeNull()
    expect(sanitizeKey('verify\u007f')).toBeNull()
  })

  it('rejects non-ASCII letters, digits and look-alike characters', () => {
    for (const key of ['clé', 'ключ', '鍵', 'key٣', 'ｋｅｙ', 'kеy', 'key\u200b', 'key🔑']) {
      expect(sanitizeKey(key)).toBeNull()
    }
  })

  it('rejects non-string keys', () => {
    for (const value of NON_STRINGS) {
      expect(sanitizeKey(value)).toBeNull()
    }
  })
})

describe('isWithinSizeLimit', () => {
  it('accepts sizes from zero up to and including the limit', () => {
    expect(isWithinSizeLimit(0, 10)).toBe(true)
    expect(isWithinSizeLimit(10, 10)).toBe(true)
    expect(isWithinSizeLimit(11, 10)).toBe(false)
  })

  it('defaults to the artifact size limit', () => {
    expect(isWithinSizeLimit(MAX_ARTIFACT_SIZE_BYTES)).toBe(true)
    expect(isWithinSizeLimit(MAX_ARTIFACT_SIZE_BYTES + 1)).toBe(false)
  })

  it('rejects negative, NaN and infinite sizes', () => {
    expect(isWithinSizeLimit(-1, 10)).toBe(false)
    expect(isWithinSizeLimit(Number.NaN, 10)).toBe(false)
    expect(isWithinSizeLimit(Number.POSITIVE_INFINITY, 10)).toBe(false)
    expect(isWithinSizeLimit(Number.NEGATIVE_INFINITY, 10)).toBe(false)
  })

  it('treats negative zero as zero', () => {
    expect(isWithinSizeLimit(-0, 10)).toBe(true)
  })

  it('rejects sizes that are not numbers at runtime', () => {
    for (const value of ['5', null, undefined, {}, 5n]) {
      expect(isWithinSizeLimit(value as unknown as number, 10)).toBe(false)
    }
  })
})

describe('size validators', () => {
  it('validateArtifactSize enforces the 10 MiB artifact limit', () => {
    expect(validateArtifactSize(0)).toBe(true)
    expect(validateArtifactSize(MAX_ARTIFACT_SIZE_BYTES)).toBe(true)
    expect(validateArtifactSize(MAX_ARTIFACT_SIZE_BYTES + 1)).toBe(false)
    expect(validateArtifactSize(-1)).toBe(false)
  })

  it('validateProofSize enforces the 1 MiB proof limit', () => {
    expect(validateProofSize(MAX_PROOF_LENGTH)).toBe(true)
    expect(validateProofSize(MAX_PROOF_LENGTH + 1)).toBe(false)
    expect(validateProofSize(Number.NaN)).toBe(false)
  })

  it('validateWitnessDataSize enforces the 512 KiB witness limit', () => {
    expect(validateWitnessDataSize(MAX_WITNESS_DATA_LENGTH)).toBe(true)
    expect(validateWitnessDataSize(MAX_WITNESS_DATA_LENGTH + 1)).toBe(false)
    expect(validateWitnessDataSize(Number.POSITIVE_INFINITY)).toBe(false)
  })
})

describe('sanitizeMetadata', () => {
  it('keeps safe keys and string values', () => {
    expect(sanitizeMetadata({ 'label.title': 'Clip', locale: 'fr-FR' })).toEqual({
      'label.title': 'Clip',
      locale: 'fr-FR',
    })
  })

  it('returns a new object and does not mutate its input', () => {
    const input = { note: 'a\u0000b' }
    const result = sanitizeMetadata(input)
    expect(result).toEqual({ note: 'ab' })
    expect(result).not.toBe(input)
    expect(input).toEqual({ note: 'a\u0000b' })
  })

  it('strips control characters from string values and keeps localized text', () => {
    expect(
      sanitizeMetadata({ 'caption.ar': 'تم\u0007 التحقق', 'caption.ja': '検証\u001bに成功', note: 'a\r\nb' }),
    ).toEqual({ 'caption.ar': 'تم التحقق', 'caption.ja': '検証に成功', note: 'a\r\nb' })
  })

  it('converts numbers and booleans to strings', () => {
    expect(sanitizeMetadata({ count: 3, ratio: 0.5, negative: -1, enabled: true, hidden: false })).toEqual({
      count: '3',
      ratio: '0.5',
      negative: '-1',
      enabled: 'true',
      hidden: 'false',
    })
  })

  it('stringifies non-finite numbers as they are', () => {
    expect(sanitizeMetadata({ nan: Number.NaN, inf: Number.POSITIVE_INFINITY })).toEqual({
      nan: 'NaN',
      inf: 'Infinity',
    })
  })

  it('maps null and undefined values to empty strings', () => {
    expect(sanitizeMetadata({ empty: null, missing: undefined })).toEqual({ empty: '', missing: '' })
  })

  it('drops nested objects, arrays, functions and other non-primitive values', () => {
    expect(
      sanitizeMetadata({
        keep: 'yes',
        nested: { inner: 'x' },
        list: ['a', 'b'],
        fn: () => 'x',
        when: new Date(0),
        big: 1n,
        sym: Symbol('s'),
      }),
    ).toEqual({ keep: 'yes' })
  })

  it('returns an empty object for empty metadata', () => {
    expect(sanitizeMetadata({})).toEqual({})
  })

  it('rejects the whole object when any key is unsafe', () => {
    expect(sanitizeMetadata({ ok: 'fine', 'bad key': 'x' })).toBeNull()
    expect(sanitizeMetadata({ ok: 'fine', '<script>': 'x' })).toBeNull()
    expect(sanitizeMetadata({ ok: 'fine', 'clé': 'x' })).toBeNull()
  })

  it('rejects an unsafe key even when its value would have been dropped', () => {
    expect(sanitizeMetadata({ 'bad key': { nested: true } })).toBeNull()
  })

  it('rejects the whole object when a string value exceeds the metadata limit', () => {
    expect(sanitizeMetadata({ note: 'n'.repeat(MAX_METADATA_LENGTH) })).toEqual({
      note: 'n'.repeat(MAX_METADATA_LENGTH),
    })
    expect(sanitizeMetadata({ ok: 'fine', note: 'n'.repeat(MAX_METADATA_LENGTH + 1) })).toBeNull()
  })

  it('rejects null and non-object input', () => {
    for (const value of [null, undefined, 'text', 42, true]) {
      expect(sanitizeMetadata(value as unknown as Record<string, unknown>)).toBeNull()
    }
  })

  it('does not let a __proto__ key from parsed JSON pollute prototypes', () => {
    const parsed = JSON.parse('{"__proto__": {"polluted": "yes"}, "constructor": "c", "label": "ok"}') as Record<
      string,
      unknown
    >
    const result = sanitizeMetadata(parsed)
    expect(result).toEqual({ constructor: 'c', label: 'ok' })
    expect(Object.prototype.hasOwnProperty.call(result, '__proto__')).toBe(false)
    expect(({} as Record<string, unknown>).polluted).toBeUndefined()
    expect(Object.getPrototypeOf(result)).toBe(Object.prototype)
  })

  it('does not change the prototype of the result for a string __proto__ value', () => {
    const parsed = JSON.parse('{"__proto__": "x", "label": "ok"}') as Record<string, unknown>
    const result = sanitizeMetadata(parsed)
    expect(result).toEqual({ label: 'ok' })
    expect(Object.getPrototypeOf(result)).toBe(Object.prototype)
  })

  it('ignores inherited properties and reads only own enumerable keys', () => {
    const base = { inherited: 'x' }
    const child = Object.create(base) as Record<string, unknown>
    child.own = 'y'
    expect(sanitizeMetadata(child)).toEqual({ own: 'y' })
  })
})

describe('sanitizeProof', () => {
  it('returns hex proof strings unchanged', () => {
    const proof = 'ab'.repeat(256)
    expect(sanitizeProof(proof)).toBe(proof)
  })

  it('removes null bytes only', () => {
    expect(sanitizeProof('ab\u0000cd\u0000')).toBe('abcd')
  })

  it('keeps other control characters, unlike the text sanitizers', () => {
    expect(sanitizeProof('ab\u0001\u007fcd')).toBe('ab\u0001\u007fcd')
  })

  it('accepts a proof of exactly 1 MiB and rejects one character more', () => {
    expect(sanitizeProof('a'.repeat(MAX_PROOF_LENGTH))).toHaveLength(MAX_PROOF_LENGTH)
    expect(sanitizeProof('a'.repeat(MAX_PROOF_LENGTH + 1))).toBeNull()
  })

  it('rejects non-string proofs', () => {
    for (const value of [...NON_STRINGS, new Uint8Array([1, 2, 3])]) {
      expect(sanitizeProof(value)).toBeNull()
    }
  })
})

describe('sanitizeWitnessData', () => {
  it('strips control characters and keeps whitespace separators', () => {
    expect(sanitizeWitnessData('0x01\u0000,\t0x02\n')).toBe('0x01,\t0x02\n')
  })

  it('strips every control character the text sanitizer strips', () => {
    expect(sanitizeWitnessData(`w${STRIPPED_CHARS}d`)).toBe('wd')
  })

  it('accepts witness data of exactly 512 KiB and rejects one character more', () => {
    expect(sanitizeWitnessData('w'.repeat(MAX_WITNESS_DATA_LENGTH))).toHaveLength(MAX_WITNESS_DATA_LENGTH)
    expect(sanitizeWitnessData('w'.repeat(MAX_WITNESS_DATA_LENGTH + 1))).toBeNull()
  })

  it('rejects non-string witness data', () => {
    for (const value of NON_STRINGS) {
      expect(sanitizeWitnessData(value)).toBeNull()
    }
  })
})

describe('sanitizeInput', () => {
  it('strips control characters from user-facing text and keeps localized content', () => {
    expect(sanitizeInput('Bonjour\u0000 le monde\u007f 👋')).toBe('Bonjour le monde 👋')
  })

  it('behaves like sanitizeString for the same input and limit', () => {
    const inputs = ['', 'plain', `x${STRIPPED_CHARS}y`, 'a\tb\r\nc', '<b>bold</b>', '日本語']
    for (const input of inputs) {
      expect(sanitizeInput(input)).toBe(sanitizeString(input))
      expect(sanitizeInput(input, 3)).toBe(sanitizeString(input, 3))
    }
  })

  it('enforces the default 100 KiB limit and a custom limit', () => {
    expect(sanitizeInput('a'.repeat(MAX_INPUT_LENGTH))).toHaveLength(MAX_INPUT_LENGTH)
    expect(sanitizeInput('a'.repeat(MAX_INPUT_LENGTH + 1))).toBeNull()
    expect(sanitizeInput('abcd', 4)).toBe('abcd')
    expect(sanitizeInput('abcde', 4)).toBeNull()
  })

  it('rejects non-string input', () => {
    for (const value of NON_STRINGS) {
      expect(sanitizeInput(value)).toBeNull()
    }
  })
})

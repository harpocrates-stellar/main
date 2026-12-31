import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { describe, it, expect } from 'vitest'

const ORPHANED_TOP_LEVEL_DIRS = ['components', 'hooks', 'workers'] as const

function findOrphanedTopLevelDirs(frontendRoot: string): string[] {
  return ORPHANED_TOP_LEVEL_DIRS.filter((dir) =>
    fs.existsSync(path.join(frontendRoot, dir)),
  )
}

describe('frontend source layout hygiene', () => {
  it('has no orphaned top-level components/, hooks/ or workers/ directories outside src/', () => {
    const frontendRoot = path.resolve(__dirname, '..')
    expect(findOrphanedTopLevelDirs(frontendRoot)).toEqual([])
    expect(fs.existsSync(path.join(frontendRoot, 'src', 'components'))).toBe(true)
    expect(fs.existsSync(path.join(frontendRoot, 'src', 'hooks'))).toBe(true)
  })

  it('detects orphaned top-level directories when present in a workspace root', () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'frontend-layout-'))
    try {
      fs.mkdirSync(path.join(tmpRoot, 'components'))
      fs.mkdirSync(path.join(tmpRoot, 'hooks'))
      expect(findOrphanedTopLevelDirs(tmpRoot)).toEqual(['components', 'hooks'])
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true })
    }
  })
})

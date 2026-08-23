// Build the a-diff payload for one agent worktree: every change since the
// branch left its base (committed + staged + unstaged, vs the merge-base) plus
// untracked files — Conductor's diff panel, budgeted to fit ONE v1 frame.
// Read-only: nothing here mutates the repo. Failures degrade to stat-only rows
// (or a clean diff for a non-repo cwd) rather than erroring the round-trip.

import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { MAX_DIFF_FILES } from '../src/protocol'
import type { DiffPayload } from './peer'

const execP = promisify(execFile)

// One file's patch and the whole frame stay well under the 64KB v1 frame
// (sealed + base64 costs ~1.34×, so ~48KB of JSON is the ceiling).
const PATCH_FILE_MAX = 6000
const PATCH_TOTAL_MAX = 36_000
const UNTRACKED_MAX = 60 // don't stat a node_modules accident forever

interface FileRow {
  path: string
  plus: number
  minus: number
  patch?: string
  binary?: true
}

export async function buildDiff(cwd: string, baseRef?: string): Promise<DiffPayload> {
  const git = async (...args: string[]): Promise<string> =>
    (await execP('git', ['-C', cwd, ...args], { timeout: 20_000, maxBuffer: 16 * 1024 * 1024 })).stdout
  /** git that treats a non-zero exit as "here's the output anyway" (diff
   *  --no-index exits 1 on any difference by design). */
  const gitLoose = async (...args: string[]): Promise<string> => {
    try {
      return await git(...args)
    } catch (e) {
      const out = (e as { stdout?: string }).stdout
      return typeof out === 'string' ? out : ''
    }
  }

  try {
    await git('rev-parse', '--git-dir')
  } catch {
    return { files: [], clean: true } // not a git repo (tests, odd cwd) — nothing to show
  }

  // The base the branch grew from: the configured ref if it resolves, else the
  // usual suspects; merge-base keeps upstream drift out of the diff.
  let base: string | undefined
  for (const cand of [baseRef, 'origin/main', 'origin/master', 'main', 'master']) {
    if (!cand) continue
    try {
      await git('rev-parse', '--verify', '-q', `${cand}^{commit}`)
      base = cand
      break
    } catch {
      /* try the next candidate */
    }
  }
  let target = 'HEAD'
  if (base) {
    try {
      target = (await git('merge-base', base, 'HEAD')).trim() || 'HEAD'
    } catch {
      /* unrelated histories — fall back to HEAD (working-tree-only diff) */
    }
  }

  const files: FileRow[] = []
  // tracked changes vs the merge-base (committed on the branch + staged + unstaged)
  for (const line of (await gitLoose('diff', '--numstat', '-M', target)).split('\n')) {
    if (!line.trim()) continue
    const [plus, minus, ...rest] = line.split('\t')
    const path = rest.join('\t')
    if (!path) continue
    if (plus === '-' || minus === '-') files.push({ path, plus: 0, minus: 0, binary: true })
    else files.push({ path, plus: Number(plus) || 0, minus: Number(minus) || 0 })
  }
  // untracked files ride along as additions
  const untracked = (await gitLoose('ls-files', '--others', '--exclude-standard'))
    .split('\n')
    .map((s) => s.trim())
    .filter(Boolean)
    .slice(0, UNTRACKED_MAX)
  for (const path of untracked) {
    const numstat = (await gitLoose('diff', '--no-index', '--numstat', '--', '/dev/null', path)).trim()
    const [plus] = numstat.split('\t')
    if (plus === '-') files.push({ path, plus: 0, minus: 0, binary: true })
    else files.push({ path, plus: Number(plus) || 0, minus: 0 })
  }

  if (files.length === 0) return { files: [], clean: true, ...(base ? { base } : {}) }

  const kept = files.slice(0, MAX_DIFF_FILES)
  const more = files.length - kept.length

  // patches, in list order, while the frame budget lasts (stat-only after)
  let spent = 0
  const untrackedSet = new Set(untracked)
  for (const f of kept) {
    if (f.binary || spent >= PATCH_TOTAL_MAX) continue
    const raw = untrackedSet.has(f.path)
      ? await gitLoose('diff', '--no-index', '--', '/dev/null', f.path)
      : await gitLoose('diff', '-M', target, '--', f.path)
    if (!raw.trim()) continue
    const clamped = raw.length > PATCH_FILE_MAX ? raw.slice(0, PATCH_FILE_MAX) + '\n… (truncated)' : raw
    if (spent + clamped.length > PATCH_TOTAL_MAX) continue
    f.patch = clamped
    spent += clamped.length
  }

  return { files: kept, ...(base ? { base } : {}), ...(more > 0 ? { more } : {}) }
}

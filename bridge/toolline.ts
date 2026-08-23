// One tool call → one short human line for the phone's live activity card
// ("$ npm test", "Edit src/net.ts", "Search "fooBar""). Pure + unit-tested; the
// wire clamps lines to 200 chars (protocol MAX), we stay well under.

import { relative } from 'node:path'

const LINE_MAX = 160

/** Shorten an absolute path to project-relative when it's inside the project. */
function rel(p: string, projectDir?: string): string {
  if (projectDir && p.startsWith('/')) {
    const r = relative(projectDir, p)
    if (r && !r.startsWith('..')) return r
  }
  return p
}

function clamp(s: string): string {
  const one = s.replace(/\s+/g, ' ').trim()
  return one.length > LINE_MAX ? one.slice(0, LINE_MAX - 1) + '…' : one
}

/** The one-line label for a tool_use block. `projectDir` relativizes paths. */
export function toolLine(name: string, input: Record<string, unknown>, projectDir?: string): string {
  const str = (k: string): string | undefined => (typeof input[k] === 'string' && (input[k] as string).length > 0 ? (input[k] as string) : undefined)
  switch (name) {
    case 'Bash': {
      const cmd = str('command') ?? ''
      return clamp('$ ' + (cmd.split('\n')[0] ?? ''))
    }
    case 'Read':
    case 'NotebookRead':
      return clamp('Read ' + rel(str('file_path') ?? str('notebook_path') ?? '?', projectDir))
    case 'Edit':
    case 'MultiEdit':
    case 'NotebookEdit':
      return clamp('Edit ' + rel(str('file_path') ?? str('notebook_path') ?? '?', projectDir))
    case 'Write':
      return clamp('Write ' + rel(str('file_path') ?? '?', projectDir))
    case 'Glob':
      return clamp('Find ' + (str('pattern') ?? ''))
    case 'Grep':
      return clamp(`Search "${str('pattern') ?? ''}"`)
    case 'WebFetch': {
      const url = str('url')
      let host = url ?? ''
      try {
        if (url) host = new URL(url).host
      } catch {
        /* keep the raw string */
      }
      return clamp('Fetch ' + host)
    }
    case 'WebSearch':
      return clamp('Search web: ' + (str('query') ?? ''))
    case 'Task':
    case 'Agent':
      return clamp('Agent: ' + (str('description') ?? str('prompt')?.slice(0, 60) ?? ''))
    case 'TodoWrite':
      return 'Update todos'
    case 'ExitPlanMode':
      return 'Present plan'
    case 'AskUserQuestion':
      return 'Question for you'
    default:
      // MCP tools arrive as mcp__server__tool — show the tail, which is the verb.
      if (name.startsWith('mcp__')) {
        const parts = name.split('__')
        return clamp((parts[2] ?? name) + (parts[1] ? ` (${parts[1]})` : ''))
      }
      return clamp(name)
  }
}

/** The TodoWrite input → the phone's todo snapshot (loose states pass through). */
export function todoSnapshot(input: Record<string, unknown>): { text: string; state: string }[] {
  const raw = input['todos']
  if (!Array.isArray(raw)) return []
  const out: { text: string; state: string }[] = []
  for (const t of raw) {
    const o = t as Record<string, unknown>
    const text = typeof o['content'] === 'string' ? o['content'] : typeof o['subject'] === 'string' ? (o['subject'] as string) : ''
    const state = typeof o['status'] === 'string' ? o['status'] : 'pending'
    if (text) out.push({ text: text.slice(0, 200), state: state.slice(0, 16) })
  }
  return out.slice(0, 20)
}

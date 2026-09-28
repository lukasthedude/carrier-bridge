// Rendering helpers for Claude Remote agent chats. Pure + DOM-free so it unit-
// tests trivially and the bridge can share the fence logic (see bridge/chunk.ts).
//
// Agent replies are plain-text `msg` frames that may contain ```fenced``` code.
// We split them into text / code segments so the chat can render code in a
// monospace block — WITHOUT any markdown/HTML parsing. Every segment's text is
// still handed to the DOM as textContent (see ui.ts), so nothing here can ever
// inject markup: this only decides where the <pre> boxes go.

export interface MsgSegment {
  code: boolean
  text: string
  /** language tag after the opening fence (```ts → 'ts'), if any. Not rendered
   *  in v1, but kept so a reply split across frames can reopen its fence. */
  lang?: string
}

const OPEN_FENCE = /^```(.*)$/ // a line that starts a fence, capturing the tag
const CLOSE_FENCE = /^```\s*$/ // a bare ``` line closes it

/**
 * Split agent text into ordered text/code segments. Rules:
 *  - a line starting with ``` opens a code block (tag = the rest of the line);
 *  - a bare ``` line closes it; an unclosed fence runs to the end of the text;
 *  - text with no fences returns a single text segment;
 *  - empty text/code segments (the gaps around fences) are dropped.
 */
export function parseFences(text: string): MsgSegment[] {
  const lines = text.split(/\r?\n/)
  const out: MsgSegment[] = []
  let buf: string[] = []
  let inCode = false
  let lang: string | undefined

  const flush = (code: boolean) => {
    const joined = buf.join('\n')
    buf = []
    if (joined.trim() === '') return // a blank gap around a fence — skip it
    out.push({ code, text: joined, ...(code && lang ? { lang } : {}) })
  }

  for (const line of lines) {
    if (!inCode) {
      const m = OPEN_FENCE.exec(line)
      if (m) {
        flush(false)
        inCode = true
        const tag = m[1]!.trim()
        lang = tag.length > 0 && tag.length <= 32 ? tag : undefined
        continue
      }
    } else if (CLOSE_FENCE.test(line)) {
      flush(true)
      inCode = false
      lang = undefined
      continue
    }
    buf.push(line)
  }
  flush(inCode) // trailing text, or an unterminated code block
  return out
}

/** True if the text carries at least one fenced code block worth rendering. */
export function hasCode(text: string): boolean {
  return parseFences(text).some((s) => s.code)
}

// ---------- lightweight markdown for agent replies -------------------------
// Claude writes markdown; a chat bubble full of raw `**` and `##` is noise.
// This parses just the shapes Claude actually uses — headings, bullet/numbered
// lists, paragraphs, fenced code, and inline bold/`code` — into typed blocks
// the UI renders as DOM nodes (textContent only, never innerHTML). Anything
// unrecognized stays a plain paragraph, so nothing is ever lost.

export interface Span {
  text: string
  bold?: boolean
  code?: boolean
}

export type Block =
  | { type: 'p'; spans: Span[] }
  | { type: 'h'; level: 1 | 2 | 3; spans: Span[] }
  | { type: 'list'; ordered: boolean; items: Span[][] }
  | { type: 'code'; text: string; lang?: string }

/** Inline `code` and **bold** runs; code wins over bold, no nesting. */
export function parseInline(text: string): Span[] {
  const out: Span[] = []
  let plain = ''
  let i = 0
  const flush = () => {
    if (plain) {
      out.push({ text: plain })
      plain = ''
    }
  }
  while (i < text.length) {
    if (text[i] === '`') {
      const end = text.indexOf('`', i + 1)
      if (end > i + 1) {
        flush()
        out.push({ text: text.slice(i + 1, end), code: true })
        i = end + 1
        continue
      }
    }
    if (text.startsWith('**', i)) {
      const end = text.indexOf('**', i + 2)
      if (end > i + 2) {
        flush()
        out.push({ text: text.slice(i + 2, end), bold: true })
        i = end + 2
        continue
      }
    }
    plain += text[i]
    i++
  }
  flush()
  return out
}

export function parseBlocks(text: string): Block[] {
  const out: Block[] = []
  for (const seg of parseFences(text)) {
    if (seg.code) {
      out.push({ type: 'code', text: seg.text, ...(seg.lang ? { lang: seg.lang } : {}) })
      continue
    }
    let para: string[] = []
    let list: { ordered: boolean; items: string[] } | null = null
    const flushPara = () => {
      if (para.length) {
        out.push({ type: 'p', spans: parseInline(para.join('\n')) })
        para = []
      }
    }
    const flushList = () => {
      if (list) {
        out.push({ type: 'list', ordered: list.ordered, items: list.items.map(parseInline) })
        list = null
      }
    }
    for (const raw of seg.text.split('\n')) {
      const line = raw.trimEnd()
      if (!line.trim()) {
        flushPara()
        flushList()
        continue
      }
      const h = /^(#{1,3})\s+(.*)$/.exec(line)
      if (h) {
        flushPara()
        flushList()
        out.push({ type: 'h', level: h[1]!.length as 1 | 2 | 3, spans: parseInline(h[2]!) })
        continue
      }
      const bullet = /^\s*[-*•]\s+(.*)$/.exec(line)
      const numbered = /^\s*\d{1,3}[.)]\s+(.*)$/.exec(line)
      if (bullet || numbered) {
        flushPara()
        const ordered = !!numbered
        if (list && list.ordered !== ordered) flushList()
        if (!list) list = { ordered, items: [] }
        list.items.push((bullet ?? numbered)![1]!)
        continue
      }
      flushList()
      para.push(line)
    }
    flushPara()
    flushList()
  }
  return out
}

// ---------- what a still-running tool call IS -------------------------------
// A test suite, a build, an install: one tool call held open for minutes with
// nothing else on the wire. The phone shows a different indicator for those
// than for ordinary streaming, and it needs a word for what is happening. The
// input is the bridge's own display line (toolline.ts) — '$ npm test',
// 'Read src/net.ts' — so this stays a pure string classifier with no knowledge
// of tool schemas.

export type RunKind = 'tests' | 'checks' | 'install' | 'build' | 'cmd'

export interface RunHint {
  kind: RunKind
  /** the command itself (a shell line, minus the '$ '), else the raw line */
  text: string
}

// Tokens are matched WHOLE — 'latest' must not read as 'test', and 'gate' has
// to, because `npm run gate` is this repo's test suite. A typecheck is NOT a
// test run: it gets its own quieter word rather than a label that overstates.
const TEST_WORDS = new Set(['test', 'tests', 'gate', 'e2e', 'vitest', 'jest', 'mocha', 'pytest', 'playwright', 'cypress', 'rspec', 'phpunit', 'karma', 'tox', 'ctest'])
const CHECK_WORDS = new Set(['typecheck', 'lint', 'eslint', 'tslint', 'ruff', 'flake8', 'mypy', 'clippy', 'audit', 'format', 'prettier'])
const BUILD_WORDS = new Set(['build', 'compile', 'bundle', 'tsc', 'webpack', 'rollup', 'esbuild', 'make', 'cmake', 'gradle', 'xcodebuild'])
const PKG_MANAGERS = new Set(['npm', 'pnpm', 'yarn', 'bun'])

/** What a running tool line is doing, for the phone's "still going" indicator.
 *  A shell line ('$ …') is classified by its words; anything else is passed
 *  through as-is under 'cmd'. */
export function runHint(line: string): RunHint {
  const trimmed = line.trim()
  if (!trimmed.startsWith('$ ')) return { kind: 'cmd', text: trimmed }
  const cmd = trimmed.slice(2).trim()
  // `cd repo && npm test` — the last stage is the one doing the work, and it is
  // what a person would say out loud. Splitting on the CONNECTORS only (not on
  // a bare '|', which is part of one pipeline) keeps a pipeline whole.
  const stage = cmd.split(/&&|\|\||;/).map((s) => s.trim()).filter(Boolean).at(-1) ?? cmd
  const tokens = stage.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean)
  const words = new Set(tokens)
  // 'ci' is only an install right after a package manager: `npm ci` installs,
  // but `cat .github/workflows/ci.yml` is just a file read.
  const install = words.has('install') || (PKG_MANAGERS.has(tokens[0] ?? '') && tokens[1] === 'ci')
  // Tests win over the rest — `npm run build:test` is a test run. Install
  // before build: `bundle install` is an install, and 'bundle' also builds.
  const kind: RunKind = tokens.some((w) => TEST_WORDS.has(w))
    ? 'tests'
    : install
      ? 'install'
      : tokens.some((w) => CHECK_WORDS.has(w))
        ? 'checks'
        : tokens.some((w) => BUILD_WORDS.has(w))
          ? 'build'
          : 'cmd'
  return { kind, text: stage }
}

/**
 * A friendly model label for the chat header/picker, the way Anthropic writes
 * them: 'claude-fable-5' → 'Fable 5', 'claude-opus-4-8' → 'Opus 4.8',
 * 'claude-sonnet-4-5-20250929' → 'Sonnet 4.5'. Bare aliases title-case
 * ('opus' → 'Opus'); anything unrecognized falls back to the trimmed id.
 */
export function shortModel(id: string): string {
  let s = id.trim()
  if (!s) return id
  if (s.startsWith('claude-')) s = s.slice('claude-'.length)
  s = s.replace(/-\d{8}$/, '') // drop a trailing -YYYYMMDD snapshot date
  const parts = s.split('-')
  const family = parts[0] ?? ''
  if (!/^[a-zA-Z]+$/.test(family)) return s || id
  const version = parts.slice(1).join('.')
  if (version && !/^\d+(\.\d+)*$/.test(version)) return s || id // e.g. '3-5-sonnet' — leave as-is
  const name = family[0]!.toUpperCase() + family.slice(1)
  return version ? `${name} ${version}` : name
}

/** The glyph a live activity line wears in the agent chat's working block.
 *  Derived from the LINE, not the tool name: the accumulated log (net.ts
 *  mergeToolLog) keeps only lines, and every one of them was written by
 *  bridge/toolline.ts, whose prefixes are the vocabulary matched here. An
 *  unrecognized line (an MCP verb, a tool the bridge doesn't special-case)
 *  falls back to the neutral 'tool' dot rather than guessing. */
export type LiveGlyph = 'terminal' | 'read' | 'edit' | 'search' | 'agent' | 'plan' | 'ask' | 'todo' | 'tool'
export function liveGlyph(line: string): LiveGlyph {
  const s = line.trimStart()
  if (s.startsWith('$ ')) return 'terminal'
  if (s.startsWith('Read ')) return 'read'
  if (s.startsWith('Edit ') || s.startsWith('Write ')) return 'edit'
  if (s.startsWith('Search ') || s.startsWith('Find ') || s.startsWith('Fetch ')) return 'search'
  if (s.startsWith('Agent: ')) return 'agent'
  if (s === 'Present plan') return 'plan'
  if (s === 'Question for you') return 'ask'
  if (s === 'Update todos') return 'todo'
  return 'tool'
}

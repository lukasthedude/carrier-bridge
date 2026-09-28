// Deterministic runner for tests — no Claude login, no SDK. Behavior is keyed by
// a leading "verb:" in the task text so tests can drive every path:
//   echo: X        → result X
//   fail: X        → failed, result X
//   long: N        → an N-char result (exercises reply chunking)
//   progress: X    → emits one progress note, result X
//   ask: Q | A;B   → one question round-trip, result "answered: <answer>"
//   plan: MD       → hands the owner the plan artifact (onPlan), then the
//                    ExitPlanMode-shaped approval ask; result "planned: <answer>"
//   sleep: N       → wait N ms, interruptible (result "cancelled" if stopped)
//   tools: A;B | X → live snapshots (each tool run→ok, streaming text, todos),
//                    then result X (exercises the a-live path)
//   file: N | body → hands the owner a file named N with body as its bytes
//                    (the agent→phone file lane); result = the delivery note.
//                    `body` may be `x*40000` — a token repeated, so a multi-chunk
//                    file fits in a 4000-char task message
//   <anything>     → result "done: <text>"

import { guessMime } from './filewire'
import type { ClaudeRunner, RunContext, RunHandle, RunResult } from './runner'
import type { Task } from './state'

export class FakeRunner implements ClaudeRunner {
  run(task: Task, ctx: RunContext): { handle: RunHandle; done: Promise<RunResult> } {
    let cancelled = false
    let steered: string | null = null
    const handle: RunHandle = {
      interrupt: () => { cancelled = true },
      // steering a fake sleep finishes it immediately with the injected text —
      // deterministic proof the live run consumed the steer
      steer: (text: string) => { steered = text },
      setMode: () => {},
    }
    const done = this.exec(task, ctx, () => cancelled, () => steered)
    return { handle, done }
  }

  private async exec(task: Task, ctx: RunContext, isCancelled: () => boolean, getSteer: () => string | null): Promise<RunResult> {
    const t0 = Date.now()
    const fin = (ok: boolean, result: string): RunResult => ({ ok, result, costUsd: 0, durationMs: Date.now() - t0 })
    ctx.onSessionId(`fake-session-${task.project || 'default'}`)

    const m = /^(\w+):\s*([\s\S]*)$/.exec(task.text.trim())
    const verb = m?.[1]?.toLowerCase()
    const rest = m?.[2] ?? ''

    if (verb === 'echo') return fin(true, rest)
    // report the task's attached images (count + whether the files exist) —
    // how the integration test proves a-img slices became a real attachment
    if (verb === 'images') {
      const { existsSync } = await import('node:fs')
      const paths = task.images ?? []
      return fin(true, `images: ${paths.length} attached, ${paths.filter((p) => existsSync(p)).length} on disk`)
    }
    if (verb === 'file') {
      const [name, body] = rest.split('|')
      const fname = (name ?? 'note.txt').trim() || 'note.txt'
      const spec = (body ?? '').trim() || 'hello from the agent'
      const rep = /^(.+?)\*(\d+)$/.exec(spec)
      const bytes = new TextEncoder().encode(rep ? rep[1]!.repeat(Number(rep[2])) : spec)
      if (!ctx.onFile) return fin(false, 'this runner has no file lane')
      const r = await ctx.onFile({ name: fname, mime: guessMime(fname), bytes })
      return fin(r.ok, r.note)
    }
    if (verb === 'fail') return fin(false, rest || 'boom')
    if (verb === 'long') return fin(true, 'x'.repeat(Number(rest) || 9000))
    if (verb === 'progress') {
      ctx.onProgress('Working on it…')
      return fin(true, rest || 'done')
    }
    if (verb === 'ask') {
      const [q, opts] = rest.split('|')
      const options = (opts ?? 'Yes;No').split(';').map((s) => ({ label: s.trim() })).filter((o) => o.label)
      const answer = await ctx.onAsk([{ q: (q ?? 'Which?').trim(), options }])
      return fin(true, `answered: ${answer}`)
    }
    if (verb === 'plan') {
      ctx.onPlan?.(rest.trim() || '## Plan\n1. step one\n2. step two')
      const answer = await ctx.onAsk([{ q: 'Approve the plan and start building?', options: [{ label: 'Approve' }, { label: 'Keep planning' }] }])
      return fin(true, `planned: ${answer}`)
    }
    if (verb === 'sleep') {
      const ms = Number(rest) || 1000
      const start = Date.now()
      while (Date.now() - start < ms) {
        if (isCancelled()) return fin(false, 'cancelled')
        const s = getSteer()
        if (s !== null) return fin(true, `steered: ${s}`)
        await new Promise((r) => setTimeout(r, 25))
      }
      return fin(true, `slept ${ms}`)
    }
    if (verb === 'bg') {
      // Background work OUTLIVES the turn — that is the whole state under test:
      // the run finishes, and the count is still true afterwards. `bg 0` is how
      // a test says the watch landed.
      ctx.onBackground?.(Math.max(0, Number(rest) || 0))
      return fin(true, `background: ${rest.trim() || '0'}`)
    }
    if (verb === 'tools') {
      const [names, result] = rest.split('|')
      const tools: { name: string; line: string; state: 'run' | 'ok' | 'err' }[] = []
      for (const name of (names ?? 'Bash').split(';').map((s) => s.trim()).filter(Boolean)) {
        tools.push({ name, line: `${name} something`, state: 'run' })
        ctx.onLive?.({ tools: [...tools], todos: [{ text: 'first step', state: 'active' }] })
        await new Promise((r) => setTimeout(r, 40))
        tools[tools.length - 1]!.state = 'ok'
        ctx.onLive?.({ text: `working after ${name}…`, tools: [...tools], todos: [{ text: 'first step', state: 'active' }] })
        await new Promise((r) => setTimeout(r, 40))
      }
      return fin(true, (result ?? 'toolwork done').trim())
    }
    return fin(true, `done: ${task.text}`)
  }
}

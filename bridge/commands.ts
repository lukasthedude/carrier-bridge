// Parse a line the owner typed into a command or a task. A leading '/' marks a
// command; anything else is a task. Pure + unit-tested.

export type Command =
  | { kind: 'task'; text: string }
  | { kind: 'status' }
  | { kind: 'model'; model?: string }
  | { kind: 'cancel'; target?: string }
  | { kind: 'new' }
  | { kind: 'project'; name?: string }
  | { kind: 'queue'; text: string }
  | { kind: 'help' }
  | { kind: 'unknown'; name: string }

export function parseCommand(input: string): Command {
  const text = input.trim()
  if (!text.startsWith('/')) return { kind: 'task', text }
  const sp = text.search(/\s/)
  const name = (sp === -1 ? text : text.slice(0, sp)).slice(1).toLowerCase()
  const arg = sp === -1 ? '' : text.slice(sp + 1).trim()
  switch (name) {
    case 'status':
      return { kind: 'status' }
    case 'model':
      return arg ? { kind: 'model', model: arg } : { kind: 'model' }
    case 'cancel':
    case 'stop':
      return arg ? { kind: 'cancel', target: arg } : { kind: 'cancel' }
    case 'new':
    case 'reset':
      return { kind: 'new' }
    case 'project':
    case 'cd':
      return arg ? { kind: 'project', name: arg } : { kind: 'project' }
    case 'queue':
    case 'q':
      return arg ? { kind: 'queue', text: arg } : { kind: 'help' }
    case 'help':
    case '?':
      return { kind: 'help' }
    default:
      return { kind: 'unknown', name }
  }
}

/** True when a free-text line is a status GLANCE ("any progress?", "you there?",
 *  "hows it going") rather than a task. While a task runs the engine answers a
 *  check-in from its own state — it must never queue it, and never let the phone
 *  steer it into the live turn (that derails the run and, in quiet mode, swallows
 *  the reply — the "Yoo any progress" that got no answer). Deliberately tight and
 *  ANCHORED: a real task carries an object ("update THE TESTS"), a glance does
 *  not, so only short, whole-line, objectless phrases match. A false match just
 *  yields a status reply instead of a queued task — recoverable; the reverse
 *  (a glance burning a Claude turn or hijacking the run) is what hurt. Pure and
 *  unit-tested. */
export function isCheckIn(input: string): boolean {
  let s = input.trim().toLowerCase()
  if (!s || s.length > 40) return false // a glance is short; a task is not
  s = s.replace(/[?!.…]+$/g, '').trim() // trailing punctuation
  s = s.replace(/^(?:yo+|hey+|heya|hi+|hello|oi|psst|sup)[\s,]+/, '').trim() // a leading greeting
  s = s.replace(/\s+/g, ' ')
  if (!s) return false
  if (/^still (there|working|going|alive|on it|running|at it|busy)$/.test(s)) return true
  return CHECKIN_PHRASES.has(s)
}

const CHECKIN_PHRASES: ReadonlySet<string> = new Set([
  'progress', 'any progress', 'progress update', 'whats the progress', "what's the progress",
  'status', 'any status', 'update', 'any update', 'updates', 'any updates', 'news', 'any news',
  'eta', 'whats the eta', "what's the eta", 'time left', 'how much longer',
  'hows it going', "how's it going", 'how is it going', 'how goes it', 'how we doing',
  'hows it looking', "how's it looking", 'hows things', 'how are things', 'you good', 'u good',
  'you there', 'u there', 'you alive', 'u alive', 'you up', 'u up',
  'done', 'done yet', 'you done', 'u done', 'finished', 'finished yet', 'ready', 'ready yet',
  'almost done', 'whats happening', "what's happening", 'whats up', "what's up", 'wyd',
])

export const HELP_TEXT = [
  'Commands:',
  '/status — model, queue, what I’m doing',
  '/model [name] — list or switch model',
  '/cancel [id|all] — stop the running task (or all)',
  '/new — start a fresh session (forget context)',
  '/project [name] — list or switch project',
  '/queue <task> — queue a task while I’m waiting on you',
  'Anything without a leading / is a task.',
].join('\n')

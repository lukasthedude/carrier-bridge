// HTML → PDF on the Mac, for the agent's make_pdf tool: the owner asks for an
// explainer, a one-pager, an infographic, and a real PDF lands in their chat.
// Rendered with Chromium through playwright-core — already in node_modules for
// the e2e suite, and its browser cache (~/Library/Caches/ms-playwright) is on
// every machine that has ever run the gate. No pandoc, no wkhtmltopdf, no
// second toolchain. Offline by default: the HTML is the agent's own, and a
// stylesheet or font it reaches for on the web would stall the render (and
// leak the render to a CDN) for nothing — inline SVG and system fonts carry an
// infographic fine. `allowNetwork` opts a job back in.

import { existsSync, mkdirSync, readdirSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, isAbsolute, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { isPdf, pdfPageCount } from './filewire'

export interface PdfJob {
  /** the document, as a complete HTML page (inline CSS, inline SVG) */
  html?: string
  /** …or a path to one on disk (relative paths resolve against `cwd`) */
  htmlPath?: string
  cwd?: string
  /** where the PDF is written (created if needed) */
  out: string
  /** paper size unless the HTML's own `@page { size }` says otherwise */
  format?: 'A4' | 'Letter'
  landscape?: boolean
  /** one CSS length for all four margins (the HTML's `@page { margin }` wins
   *  when it declares one); omitted = Chromium's print default */
  margin?: string
  /** let the page fetch http(s) resources (fonts, images) — off by default */
  allowNetwork?: boolean
  timeoutMs?: number
}

export interface PdfResult {
  path: string
  bytes: Uint8Array
  pages: number | undefined
  ms: number
}

const DEFAULT_TIMEOUT_MS = 90_000

// Computed so a checkout without the (dev)dependency still parses this file.
const PW_SPECIFIER = ['playwright', 'core'].join('-')

type PlaywrightCore = typeof import('playwright-core')
type Browser = import('playwright-core').Browser

let pwPromise: Promise<PlaywrightCore> | null = null
function loadPlaywright(): Promise<PlaywrightCore> {
  pwPromise ??= import(/* @vite-ignore */ PW_SPECIFIER) as Promise<PlaywrightCore>
  return pwPromise
}

/** The one thing a failed render should tell the agent (and through it the
 *  owner): what is missing and the command that fixes it. */
export const PDF_SETUP_HINT = 'The Mac has no Chromium for rendering. In the bridge repo run:  npx playwright install chromium-headless-shell'

export async function renderPdf(job: PdfJob): Promise<PdfResult> {
  const t0 = Date.now()
  if (!job.html && !job.htmlPath) throw new Error('make_pdf needs `html` or `html_path`')
  let pw: PlaywrightCore
  try {
    pw = await loadPlaywright()
  } catch {
    throw new Error('playwright-core is not installed on the Mac. In the bridge repo run:  npm ci')
  }
  const browser = await launch(pw)
  const timeout = job.timeoutMs ?? DEFAULT_TIMEOUT_MS
  try {
    const context = await browser.newContext({ viewport: { width: 1240, height: 1754 }, deviceScaleFactor: 1 })
    const page = await context.newPage()
    page.setDefaultTimeout(timeout)
    page.setDefaultNavigationTimeout(timeout)
    if (!job.allowNetwork) await page.route(/^https?:\/\//, (route) => route.abort('blockedbyclient'))
    if (job.htmlPath) {
      const abs = isAbsolute(job.htmlPath) ? job.htmlPath : resolve(job.cwd ?? process.cwd(), job.htmlPath)
      if (!existsSync(abs)) throw new Error(`html_path not found: ${abs}`)
      await page.goto(pathToFileURL(abs).href, { waitUntil: 'load' })
    } else {
      await page.setContent(job.html ?? '', { waitUntil: 'load' })
    }
    // web fonts declared inline (data: URLs) and layout settle before print
    await page.evaluate(() => (document as Document & { fonts?: { ready: Promise<unknown> } }).fonts?.ready).catch(() => {})
    mkdirSync(dirname(job.out), { recursive: true })
    const buf = await page.pdf({
      path: job.out,
      format: job.format ?? 'A4',
      landscape: job.landscape === true,
      printBackground: true,
      preferCSSPageSize: true,
      ...(job.margin ? { margin: { top: job.margin, right: job.margin, bottom: job.margin, left: job.margin } } : {}),
    })
    const bytes = new Uint8Array(buf)
    if (!isPdf(bytes)) throw new Error('Chromium returned something that is not a PDF')
    return { path: job.out, bytes, pages: pdfPageCount(bytes), ms: Date.now() - t0 }
  } finally {
    await browser.close().catch(() => {})
  }
}

/** Launch Chromium. playwright-core's own resolver finds the build its version
 *  expects; when that build is missing (the cache holds an older one, which is
 *  exactly what a machine that last ran the gate months ago has) fall back to
 *  ANY cached headless shell / Chromium before giving up with the setup hint. */
async function launch(pw: PlaywrightCore): Promise<Browser> {
  try {
    return await pw.chromium.launch({ headless: true })
  } catch (e) {
    const exe = cachedChromium()
    if (!exe) throw new Error(`${PDF_SETUP_HINT} (${(e as Error).message.split('\n')[0]})`)
    try {
      return await pw.chromium.launch({ headless: true, executablePath: exe })
    } catch (e2) {
      throw new Error(`${PDF_SETUP_HINT} (${(e2 as Error).message.split('\n')[0]})`)
    }
  }
}

/** Any Chromium the Playwright cache holds — newest build first. Exported for
 *  the unit test's skip guard. */
export function cachedChromium(): string | null {
  const roots = process.env['PLAYWRIGHT_BROWSERS_PATH']
    ? [process.env['PLAYWRIGHT_BROWSERS_PATH']]
    : process.platform === 'darwin'
      ? [join(homedir(), 'Library', 'Caches', 'ms-playwright')]
      : [join(homedir(), '.cache', 'ms-playwright')]
  for (const root of roots) {
    let dirs: string[]
    try {
      dirs = readdirSync(root)
    } catch {
      continue
    }
    const builds = dirs
      .map((d) => ({ d, kind: d.startsWith('chromium_headless_shell-') ? 0 : d.startsWith('chromium-') ? 1 : -1, rev: Number(d.split('-').pop()) || 0 }))
      .filter((b) => b.kind >= 0)
      .sort((a, b) => a.kind - b.kind || b.rev - a.rev)
    for (const b of builds) {
      const base = join(root, b.d)
      // the layouts playwright-core's registry installs (mac arm64/x64, linux
      // x64/arm64, windows), plus the pre-CfT `Chromium.app` of older caches
      const candidates =
        b.kind === 0
          ? ['chrome-headless-shell-mac-arm64/chrome-headless-shell', 'chrome-headless-shell-mac-x64/chrome-headless-shell', 'chrome-headless-shell-linux64/chrome-headless-shell', 'chrome-linux/headless_shell', 'chrome-headless-shell-win64/chrome-headless-shell.exe']
          : ['chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing', 'chrome-mac-x64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing', 'chrome-mac/Chromium.app/Contents/MacOS/Chromium', 'chrome-linux64/chrome', 'chrome-linux/chrome', 'chrome-win64/chrome.exe']
      for (const c of candidates) {
        const p = join(base, c)
        if (existsSync(p)) return p
      }
    }
  }
  return null
}

/** A file name that is safe on disk and carries `.pdf`. */
export function pdfFileName(raw: string): string {
  let base = raw
    .replace(/\\/g, '/')
    .split('/')
    .pop()!
    .replace(/\.pdf$/i, '')
    // eslint-disable-next-line no-control-regex
    .replace(/[\x00-\x1f\x7f:*?"<>|]/g, '')
    .trim()
  if (!base) base = 'document'
  return base.slice(0, 120) + '.pdf'
}

/** `dir/name.pdf`, or `dir/name-2.pdf` … when that exists — a second draft
 *  never overwrites the first. */
export function uniquePath(dir: string, name: string): string {
  const dot = name.lastIndexOf('.')
  const stem = dot > 0 ? name.slice(0, dot) : name
  const ext = dot > 0 ? name.slice(dot) : ''
  let p = join(dir, name)
  for (let n = 2; existsSync(p) && n < 1000; n++) p = join(dir, `${stem}-${n}${ext}`)
  return p
}

/** Write scratch HTML next to the PDF so the owner (or a later turn) can see
 *  the source that produced it. Best-effort. */
export function keepHtmlBeside(pdfPath: string, html: string): void {
  try {
    writeFileSync(pdfPath.replace(/\.pdf$/i, '') + '.html', html)
  } catch {
    /* the PDF is the deliverable */
  }
}

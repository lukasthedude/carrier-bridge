# Claude Remote for Carrier

Turn a Mac you leave running into a **Claude Code agent you talk to from
[Carrier](https://thecarrier.org) on your phone**. Text it coding tasks —
"fix this bug", "add that feature" — and it works on your projects and reports
back, asking you to approve anything risky. The Mac does the work; your phone is
the remote. Everything is end-to-end encrypted, exactly like a normal Carrier
chat.

This repo is the piece that runs on your Mac — a small **bridge** process that
connects Carrier to Claude Code. Your phone drives it from Carrier's **CC** tab
(turn on **Settings → Claude Remote** first).

```
  phone (Carrier · CC tab)  ⇄  blind relay  ⇄  this bridge (your Mac)  ⇄  Claude Code  ⇄  Anthropic
```

The bridge is a full Carrier peer: it has its own identity and pairs with your
phone by pasting a code, just like adding a friend.

## What leaves your Mac (read this)

- **To the relay:** only end-to-end-encrypted frames. The relay sees two public
  keys, size, and timing — never content. A task, a reply, and an approval all
  look identical to any other message.
- **To Anthropic:** your task text and whatever files Claude reads in the
  project go to the Anthropic API under this Mac's own `claude` login — the same
  exposure as running `claude` in that repo yourself. Nothing more.
- **On disk** (`~/.carrier-bridge`, created `0700`; `identity.json` is `0600`):
  the agent's private key (it *is* the account), the paired phone's public key,
  the task queue text, and your config. No chat history is stored.

## What you need

- A Mac (or any always-on box) with **Node ≥ 20**.
- **Claude Code** installed and logged in — a Claude Pro/Max plan or API credits.
- The relay's **access code** — ask whoever invited you (Carrier is invite-only).
- Your phone with **Carrier on version 1.35 or newer** (it auto-updates; check
  Settings). Turn on **Settings → Claude Remote**.

## Setup

```bash
# 1) Install Node from nodejs.org (the .pkg installer), then in Terminal:
npm install -g @anthropic-ai/claude-code   # (sudo if it says permission denied)
claude                                       # sign in once, then /exit

# 2) Get this repo and its dependencies
git clone https://github.com/lukasthedude/carrier-claude-remote.git   # or download the ZIP
cd carrier-claude-remote
npm install

# 3) First run writes a config, then you edit it
npm start
```

Open `~/.carrier-bridge/config.json` (`open ~/.carrier-bridge/config.json`) and
set at least:

- `signupCode` — the relay access code you were given
- `name` — how the agent shows up on your phone
- `projects` — the folder(s) it may work on, e.g. `{ "site": "/Users/me/dev/site" }`.
  **On a Mac with [Conductor](https://conductor.build) you can leave this
  empty**: the first run imports every repo Conductor manages (and
  `npm start -- --import-conductor` adds new ones later, never overwriting one
  you set by hand).
- `defaultProject` — which one a bare task uses

Then run `npm start` again. It prints a **chat code and a QR**.

## Pair your phone

1. In Carrier: **Settings → Claude Remote** (on) → the **CC** tab → **Set up an
   agent** → **paste the code** (or scan the QR).
2. Compare the **safety number** the Terminal prints with the one on your phone
   (open the agent chat → ⋯ → **Verify safety number**). They must match.

The first phone to pair becomes the **owner** and is pinned forever; every other
sender is ignored. Re-pair with a different phone: `npm start -- --reset-owner`.

## Using it

Anything you send that doesn't start with `/` is a task; send several and they
queue. Commands:

| Command | Does |
|---|---|
| `/status` | model, queue, what it's doing |
| `/model [name]` | list or switch model (also from the model chip in the app) |
| `/cancel [id\|all]` | stop the running task, or all (also the Stop button) |
| `/new` | fresh session — forget earlier context |
| `/project [name]` | list or switch project |
| `/queue <task>` | queue a task while it's waiting on your answer |
| `/help` | this list |

When Claude needs a decision it asks in the chat as tappable options.

## Permissions (ask-on-risky)

`permissionMode` in the config controls autonomy:

- `default` *(recommended)* — auto-runs safe, project-local work (reads, edits
  in the project, `git status`, `npm test`); **asks your phone to approve**
  anything risky: `git push`, installs, deletes, network, `sudo`, or files
  outside the project.
- `acceptEdits` — as above, but file edits never ask.
- `bypassPermissions` — never asks (only on a machine you're fine handing over).
  The phone says so: the agent's settings sheet shows **Never asks** and its bar
  reads "Ready · never asks" — no approval chips or questions will ever come
  from that agent.

Your own `~/.claude` allow/deny rules still apply on top (deny always wins).

## Conductor: what mirrors, and the workspace browser

On a Mac with Conductor, the phone mirrors the desktop: the **24 most recently
worked-in** live workspaces (across all your projects; `mirrorLive` in the
config) appear as agents by themselves, renames and archives follow, and each
chat tails its desktop session so both screens read as one conversation. A
new desktop workspace appears within a second; the least recently touched
mirror that you never used from the phone makes room for it (the desktop keeps
it). Agents you spawned, opened or sent a task to from the phone are yours and
never swapped out. The 15 most recently archived workspaces (`mirrorArchived`)
park in the phone's Archived list.

`mirrorLive` goes up to **128** if you live in more workspaces than the default
24. Three things to know before you raise it: live agents take the roster's room
*before* archived ones park in it (a window of 128 leaves nothing for the
Archived list); new mirrors arrive at a dozen a minute rather than all at once,
since each one registers a fresh identity with the relay and that hourly ceiling
is shared with everyone else's signups; and the phone has to be on a build that
accepts 128 (an older app rejects an oversized roster and keeps the fleet it
last saw, so update the app first, then raise this).

Everything else — a Mac can hold hundreds — is under **＋ New agent → project →
Open a workspace**: the desktop's workspaces, live first and most recent first,
archived marked. Tap one and it opens where the desktop left off, history
included, and stays on the phone. The door only shows when the Mac has
workspaces to show.

## It updates itself

Once running, the bridge keeps itself current: every few hours it pulls this
folder from GitHub and restarts on the new code — only when the change reaches
the bridge, only while every agent is idle, never over local edits, and only
after the new version passes a boot check (a failure rolls back and the
running bridge stays up). You get one quiet line on the phone when it happens.
Turn it off with `"autoUpdate": false` in the config.

## Keep it running forever

- **Sleep:** a Mac that sleeps takes every agent offline (the phone's CC tab
  shows the Mac as *Offline · last seen …*). The bridge holds a `caffeinate`
  assertion while it runs — `keepAwake: "ac"` (the default) keeps the Mac
  awake while plugged in and lets a laptop on battery sleep normally;
  `"always"` keeps it awake on battery too; `"off"` leaves power alone. A
  closed laptop lid still sleeps it; System Settings → Displays → prevent
  sleeping while plugged in is the belt to this suspender.
- **Auto-start + restart:** edit the paths in `bridge/com.carrier.bridge.plist`,
  then `cp` it to `~/Library/LaunchAgents/` and
  `launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.carrier.bridge.plist`.
  Logs: `~/.carrier-bridge/bridge.log`.

## Troubleshooting

- **"turned this agent away (signup)"** — put the relay access code in
  `~/.carrier-bridge/config.json` → `signupCode`, then restart.
- **"Claude Agent SDK not installed"** — `npm install` in this folder again.
- **Re-pair / wrong phone** — `npm start -- --reset-owner`, then pair again.
- **See what it's doing** — `tail -f ~/.carrier-bridge/bridge.log`.
- **"the relay is not taking new accounts right now (reg-limit)"** — the relay
  caps NEW accounts per hour for everyone; a first boot that mirrors many
  workspaces mints one identity each and can meet it. Already-registered
  agents keep working; the rest retry every 5 minutes. Wait, or lower
  `mirrorLive`.
- **A workspace I'm working in isn't on the phone** — the mirror is a window
  of the most recent ones; the rest are under ＋ → project → *Open a
  workspace*. Raise `mirrorLive` (up to 128) to mirror more unasked.
- **The phone shows the Mac as Offline** — it's asleep or the bridge isn't
  running; the header says when it was last seen. See *Sleep* above.

## Config reference

See `config.example.json`. Everything defaults sensibly except `projects`,
`signupCode`, and `name`.

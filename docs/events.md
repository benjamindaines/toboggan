# Events and the worker socket

Two machine interfaces, so nothing has to read toboggan's human text to know what happened.

## Event stream (`BKT_EVENTS`)

Any command writes JSON lines when `BKT_EVENTS` is set (`src/events.rs`):

| value | where |
|---|---|
| `-` | standard output; the human text moves to standard error |
| `fd:N` | an open file descriptor (the browser uses `fd:3`, a pipe) |
| a path | that file, appended to |

```sh
BKT_EVENTS=- toboggan integrate --branch out a1b2 c3d4 | jq -c 'select(.event=="finished")'
```

Every command emits `started` first and exactly one `finished` last. Unknown `event` tags are to be
skipped; `started.version` is raised when an existing event changes shape.

| event | fields | emitted by |
|---|---|---|
| `started` | `version`, `command` | every command |
| `phase` | `phase` (`setup`, `baseline`) | sweep |
| `progress` | `done`, `total`, `sha`?, `label`? | sweep (per commit), integrate (per step) |
| `verdict` | `sha`, `status` (a results label) | sweep |
| `finished` | `outcome`, `reason`?, `summary`, `branch`?, `head`?, `report`? | every command |

`outcome`:

| outcome | meaning | `reason` |
|---|---|---|
| `ok` | did what was asked | `untested` (merge onto a moved base) |
| `nothing` | nothing to do | |
| `halted` | stopped at a problem in the work | `conflict`, `breaks`, `timeout`, `none_build` |
| `stopped` | stopped by the user; work so far kept | |
| `refused` | declined to start | `base_moved` |
| `failed` | an error; `summary` carries it | |

Commands that know their outcome report it (`run`, `integrate`, `squish`, `merge`); for the rest,
`cli::main` reports `ok` or `failed` from the return value.

The browser starts every child job with a pipe as fd 3 and `BKT_EVENTS=fd:3`. A job's progress
bar, its commit in hand and its verdict come from events; its text output is shown in the report
pane and is never parsed. A child that exits without `finished` is shown as failed.

## Worker control socket

The secure worker serves a Unix socket in Linux's abstract namespace (`src/control.rs`), named
after the repository (`toboggan-secure-<hash>`, the same name as its systemd unit when it has one).
No file is involved, so nothing goes stale and paths are not length-limited; the socket exists
exactly as long as the worker is serving. Only the worker's own user is answered (`SO_PEERCRED`).

One command per connection, a line of text; one reply, a line of JSON:

```sh
toboggan worker status    # {"version":1,"pid":…,"base":"…","line":"3/5 CVEs secured; idle","paused":false,"secured":3,"total":5,"in_shared_tree":false,"idle":true}
toboggan worker pause | resume | stop
```

`idle` is true while the worker builds nothing (idle and watching for work, or waiting for disk
space); the browser's `W` hint pulses only while it is false. `in_shared_tree` is true while the
worker sweeps in the shared work tree a foreground sweep also uses.

`toboggan worker` exits 1 when no worker answers. A worker that answers is running. The pid file
is still written, for scripts, but liveness never relies on it: a dead worker's pid can belong to
another process. SIGUSR1 (pause), SIGUSR2 (resume) and SIGINT (stop) still work and act through the
same functions as the socket.

## History

Before the `ipc-events` change the browser decided outcomes by matching phrases in a child's output (`" OK "`,
`OK:`, `HALTED`, `[interrupted]`, `--redo to rebuild`) and positions by parsing `[i/n] <sha>` and
`[integrate k/n]` lines, so rewording a message changed the browser's behaviour. The worker was
found through a pid file checked with `kill(pid, 0)` and steered with signals, which would pause or
stop an unrelated process that had reused a dead worker's pid; its status was a free-text file
that the worker itself parsed back for its secured count.

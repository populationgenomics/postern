# How a launch works

A walkthrough of what happens between `Sandbox.run()` and the last thread of a launch ending: who starts what, on
which thread, in what order, and why the order is what it is. Read it top to bottom once; after that the diagrams and
tables are the reference.

[`README.md`](../README.md) says what postern does and how to use it. [`CONTEXT.md`](../CONTEXT.md) defines the terms.
This document explains the mechanism. It names functions so that you can find them, and it does not replace their
docstrings.

## The cast

| Name | What it is |
| --- | --- |
| **controller** | The process that imports postern and launches guests. Trusted. |
| **guest** | The untrusted code, running in a sandbox that bubblewrap (`bwrap`) builds. |
| **launch** | One guest run: one bwrap, one sandbox, one command. |
| `Process` | The controller's object for one launch (`postern.Process`). Closing it ends the launch. |
| **hatch** | A way for the guest to reach something outside: a `GrpcHatch`, a `UnixSocketHatch` or a `TcpSocketHatch`. |
| **handler** | A callable a socket hatch names. postern calls it once per launch with that launch's `Handoff`. |
| `Handoff` | One launch's listening socket for one socket hatch, plus a control connection that says when the launch has ended. |
| **service** | A separate process that serves a socket hatch, taking each launch's listener over its control socket. |

Three small static C programs ship in the Linux wheel. Each exists because the step it does cannot be done safely from
a threaded Python process.

| Program | Source | Runs | Job |
| --- | --- | --- | --- |
| `postern-launch` | `_launch.c` | on the host, once per launch | Close stray descriptors, drop to `host_uid`, exec bwrap. |
| `postern-init` | `_init.c` | in the guest, as PID 1 | Reap orphans, forward signals, apply the resource limits, run the command. |
| `postern-listen` | `_listen.c` | on the host, once per launch with a TCP socket hatch | Join the guest's network namespace and open its ports there. |

## One rule: nothing is shared between two launches

A hatch object is configuration. It holds no socket, no thread and no server. Every launch makes its own of each, and
closing the launch's `Process` takes them all down.

| Made per launch | By |
| --- | --- |
| A directory for the launch's Unix sockets, mode 0700 | `Sandbox._serve_hatches` |
| A `grpc.Server`, its socket and its thread pool, for each `GrpcHatch` | `GrpcHatch.serving` |
| A listening Unix socket for each `UnixSocketHatch` | `Sandbox._serve_hatches` |
| A listening TCP socket in the guest's network namespace for each `TcpSocketHatch` | `postern-listen` |
| A `Handoff` and its control connection for each socket hatch | `handlers.handing` |
| The threads that accept and serve the launch's connections | a handler such as `on_thread` |

Two launches of one `Sandbox` therefore never share a socket, a server or a thread, and postern needs no lock between
them. Most of the ordering below follows from this rule: there is no "start the hatch" step that two threads could
race to do.

What two launches do share is what you gave the hatch. A `handle` function, a `choose` function, or a servicer added
with `add_servicer` is called by every launch, and by several at once.

There is one exception, a thread that starts every bwrap. It is the subject of
[the spawning thread](#the-spawning-thread).

## A launch with no hatch

Start with the simplest case, `Sandbox(profile).run(['true'])`.

```mermaid
sequenceDiagram
    participant C as caller's thread
    participant S as postern-start thread
    participant Q as postern-spawner thread
    participant L as postern-launch
    participant B as bwrap
    participant I as postern-init (PID 1)

    C->>S: Sandbox._start, wait for the result
    S->>S: checks, seccomp filter, bwrap command line
    S->>Q: _spawner.call(spawn)
    Q->>L: posix_spawn
    Q-->>S: pid, pidfd, stdout and stderr pipes
    L->>L: close stray descriptors, drop to host_uid
    L->>B: exec
    B-->>S: the init's pid, on --info-fd
    S->>S: _hold_init, open a pidfd on the init and check it is bwrap's child
    S-->>C: Process
    B->>B: build the sandbox
    B->>I: exec, as its last step
    I->>I: fork, child applies the rlimits and execs the command
    C->>C: communicate() reads the output, waits, closes
```

Step by step:

1. **`Sandbox._supervised`** builds the init's command line. Every entry point (`run`, `run_bash`, `run_python` and the
   `start*` forms) goes through it, so every guest runs under `postern-init`.
2. **`Sandbox._start`** runs the whole launch on a thread of its own, named `postern-start`, and the caller waits for
   it. The reason is interrupts. A `KeyboardInterrupt` reaches only the main thread, so a launch on another thread
   cannot be stopped half way, between "bwrap is running" and "a `Process` owns it". If the caller is interrupted while
   it waits, the `_Job` that carries the result is marked abandoned, and the `Process` is killed and closed as soon as
   it exists: by `postern-start` if the launch had not finished, by the caller if it had. A guest is never left running
   with no owner.
3. **`_spawn`** refuses to go on unless pidfds work here (`_require_init_control`) and `posix_spawn` does not fork
   (`_require_spawn_without_fork`). It makes the pipe bwrap reports on, and asks the spawning thread to start
   `postern-launch`.
4. **`postern-launch`** closes every descriptor the controller did not mean to pass, drops to `host_uid` if the profile
   sets one, and execs bwrap.
5. **bwrap** writes the init's pid to `--info-fd`. It does this as soon as it has created the guest's namespaces,
   *before* it mounts anything. Then it builds the sandbox and, as its last step, execs `postern-init`.
6. **`_hold_init`** opens a pidfd on that pid and checks in `/proc` that the process is bwrap's child. A pid can be
   recycled, and the pidfd is what the controller stops the guest through, so a pid it cannot vouch for is killed and
   the launch fails with `IsolationError`.
7. The **`Process`** goes back to the caller. `run()` is `start()` followed by `communicate()`, which reads the output,
   waits for the run to end and closes the `Process`.

For asyncio, `astart` runs the same `start` in the loop's executor and wraps the result in an `AsyncProcess`. A task
cancelled while it waits has its `Process` killed when it arrives, and closed on a `postern-discard` thread.

Note what the caller knows when `start()` returns: bwrap is running and the init's pid is held. It does not know that
the sandbox is built. For a launch with no hatch that does not matter. For a socket hatch it does, and the next
section is about that gap.

### The spawning thread

bwrap's `--die-with-parent` asks the kernel to kill bwrap when its parent dies, so that a controller that crashes
leaves no guest behind. On Linux the "parent" is the *thread* that created the process, not the process. If bwrap were
started from the caller's thread, or from `postern-start`, the guest would be killed the moment that thread finished.

So every bwrap is started from one thread that never exits, `postern-spawner` (`_Spawner`). It is the one piece of
state shared by all launches in a process: a thread, a queue of spawns in front of it, and a lock that guards starting
the thread. Only the `posix_spawn` call itself runs there. Waiting for bwrap, holding the init and calling handlers all
happen on the launch's own `postern-start` thread, so one slow launch does not hold up another.

The same thread blocks `SIGTERM` before it spawns. The mask is inherited through `postern-launch` and bwrap to the
init, where it keeps a `SIGTERM` sent in the first moments of the init's life pending until the init is ready to take
it. Without that, the kernel would drop the signal, as it does for a PID 1 with no handler.

### Why never `fork`

The controller is usually a threaded server. A `fork` there copies one thread into an address space the others were
using, and runs every `pthread_atfork` handler a library registered. gRPC registers one that can abort the child.

postern therefore starts bwrap and the port opener with `posix_spawn`, which runs no such handler, and a `to_stdio`
command with `subprocess`, which uses `vfork` on Linux. No Python runs in any child postern starts. What a fork was
needed for (closing descriptors, dropping privileges) `postern-launch` does after the exec, in a process with one
thread.

## A launch with socket hatches: the hold

A handler must be called at a precise moment: after the sandbox exists, and before the guest's command runs.

- Not before the sandbox exists, because a TCP socket hatch's port is opened *inside* the guest's network namespace,
  and because a handoff should mean "this launch's sandbox was set up".
- Not after the command starts, because the command may connect at once.

bwrap gives no signal for that moment. It reports the init's pid before it sets anything up, and nothing afterwards.
So the init provides one. bwrap execs `postern-init` as its last step. Given `--hold FD`, the init writes one byte to
that socket as soon as it runs, and then waits for one byte back before it starts the command.

```mermaid
sequenceDiagram
    participant C as caller's thread
    participant S as postern-start thread
    participant B as bwrap
    participant I as postern-init (PID 1)
    participant P as postern-listen
    participant H as handler

    C->>C: _serve_hatches, directory made, Unix sockets bound and restricted, gRPC servers started
    C->>S: Sandbox._start
    S->>B: start bwrap, passing the init its side of the hold socket
    B-->>S: the init's pid
    B->>B: build the sandbox
    B->>I: exec
    I-->>S: one byte on the hold, meaning the sandbox is built
    Note over I: waits, command not started
    S->>P: run, with the init's pid and pidfd (TCP socket hatches only)
    P->>P: join the guest's network namespace, open each port
    P-->>S: the listening sockets, by SCM_RIGHTS
    S->>H: handing(handler, listener, token), once per socket hatch
    H-->>S: returns
    S->>I: one byte on the hold, meaning go
    I->>I: fork, child execs the command
    S-->>C: Process
```

What happens before bwrap starts, on the caller's thread (`Sandbox._serve_hatches`):

1. A directory is made for the launch, mode 0700 and owned by the controller.
2. Each hatch that needs a Unix socket gets one bound in it. A `GrpcHatch` binds its own by entering
   `GrpcHatch.serving`, which also starts that launch's server. A `UnixSocketHatch` gets a plain listening socket.
3. Each socket is made mode 0600 and, if the profile sets `host_uid`, owned by that uid: the one uid that must connect.
4. Only then, and only if bwrap will run at another uid than the controller, is the directory opened to traversal
   (0711). The order matters: no socket is reachable before it is restricted.
5. Each socket is bound into the guest read-only (`Sandbox._hatch_wiring`). Connecting needs no write to the mount, and
   a writable bind would let a guest that owns the socket change its mode.

A `TcpSocketHatch` has nothing to prepare here. Its port does not exist until the guest's network namespace does.

What happens once the init's byte arrives, on the `postern-start` thread (`_hand_off`):

1. If there are TCP socket hatches, **`postern-listen`** is run through `postern-launch`. It opens
   `/proc/<pid>/ns/net`, checks through the init's pidfd that the pid still names the init, joins the guest's network
   namespace, opens one listening socket per port, and sends them back over a socket pair. It is a separate program
   because joining a user namespace requires a single-threaded process, and it runs at bwrap's uid because
   `/proc/<pid>/ns` is ptrace-gated and only that uid owns the guest.
2. For each socket hatch, in the order the hatches were given, the handler is called through `handlers.handing` with
   that hatch's listener and the launch's token.
3. The init is sent its byte, and starts the command.

Three things can go differently, and each fails in a defined way:

| What happens | Result |
| --- | --- |
| bwrap cannot build the sandbox (a missing required bind, a namespace it may not create) | No init starts, so the hold closes with no byte. No handler is called. The launch reports bwrap's status and error like any other. |
| A handler raises | The launch fails with that exception, unchanged. The guest is killed and the command never runs. |
| The init is killed while it is held | With a TCP socket hatch, `postern-listen` finds it gone and no handler is called. Otherwise the handlers are called and the answering byte goes nowhere. Either way the launch is returned, and ends as a killed one does. |

## The handoff

`handlers.handing(handler, listener, token, name=..., guest_port=...)` is the one place a handler is called. It is a
context manager: entering it calls the handler, and leaving it ends the launch for that handler.

On entry it makes a socket pair, the **control connection**, and builds a `Handoff` from the listener, one end of the
pair, the token, and the hatch's name or guest port. It keeps the other end. Then it calls `handler(handoff)`.

```text
controller                                   whoever serves the hatch
----------                                   ------------------------
handing() keeps one end  ---- control ---->  Handoff.control
                                             Handoff.listener   <---- the guest connects here
```

The control connection carries no data. It exists to be hung up. When the launch's `Process` is closed, `handing`
shuts its end down, and whoever holds the `Handoff` sees `Handoff.control` become readable. That is the only signal
that a launch has ended. A guest's namespace going away does not close a listening socket that another process holds,
so without the signal a server would hold every launch's listener for ever.

Three rules about a `Handoff` are worth knowing:

- **Ownership.** Once the handler has returned, the handoff is the handler's. It closes it, or gives it to something
  that will. postern closes a handoff only if its handler raised.
- **`Handoff.accept()`** waits on both sockets at once. It returns the next connection, or `None` once the control
  connection has hung up or the handoff was closed. `Handoff.accept_connections()` wraps that as a context manager
  giving an iterator, and closes the handoff on the way out.
- **`Handoff.close()` is safe against an `accept()` in another thread.** A blocked `poll` does not wake when a
  descriptor is closed under it, and the descriptor's number can be reused by an unrelated socket. So `close()` shuts
  the control connection down, which does wake the poll, and frees the two descriptors only once no `accept()` is
  using them.

`handing` hangs up with `shutdown()` followed by `close()` (`_hang_up`), not `close()` alone. A close drops one
process's descriptor. If the controller has forked, the child holds a copy, and the other end would see nothing until
the child exits. A shutdown acts on the socket itself.

## The handlers

A handler is any callable that takes a `Handoff`. The four that ship cover the places a connection can be served.

### `on_thread(handle)`: a function per connection

```mermaid
sequenceDiagram
    participant S as postern-start thread
    participant A as accept thread
    participant W as connection thread
    participant G as guest

    S->>A: on_thread's handler starts it, then returns
    loop until the launch has ended
        A->>A: take a slot (at most max_conns)
        G->>A: connect
        A->>A: Handoff.accept()
        A->>W: start, with the connection
        W->>W: handle(connection, launch_token)
        W->>W: close the connection, give the slot back
    end
```

The handler itself does almost nothing: it creates a `_Connections`, which starts the accept thread
(`postern-<hatch>-accept`), and returns, so the launch is not held up.

The accept thread takes a slot from a semaphore *before* it accepts. This is how the cap works: at `max_conns`
connections it stops accepting, and further connections wait in the kernel's backlog, where they cost the controller
nothing. A queue of accepted connections would instead be a queue of descriptors that the guest could grow at will.

Each connection is served on its own thread (`postern-<hatch>-conn`). When `handle` returns, postern closes the
connection, so there is no cleanup for `handle` to forget. If `handle` raises, that connection is dropped, the failure
is logged, and the hatch keeps serving. A guest that resets its connection is not a fault in `handle`, and is logged at
DEBUG only.

All of these threads are daemons. A launch nobody closed does not keep the interpreter from exiting.

### `to_stdio(argv)` and `to_stdio_of(choose)`: a command per connection

These use the same accept thread and connection threads as `on_thread`. What differs is what a connection thread does
(`_stdio.Commands.serve`):

```mermaid
sequenceDiagram
    participant W as connection thread
    participant X as command
    participant G as guest

    W->>W: choose(stream) returns Process(argv), or None to refuse
    W->>X: start, with the connection as its stdin and stdout
    G->>X: bytes, straight through the kernel
    X->>G: bytes
    X->>X: exits
    W->>W: sees the exit, without reaping yet
    W->>X: SIGKILL to the command's process group, then reap
    W->>W: close the connection
```

- `to_stdio(argv)` is `to_stdio_of` with a `choose` that always answers with the same command.
- The connection *is* the command's stdin and stdout. No byte passes through Python, and half-close works as it does
  on any socket.
- The command is started in a process group of its own. When it exits, postern kills the whole group before reaping
  the leader. A background child the command left behind would otherwise hold the guest's connection open.
- The thread waits for the command *without reaping it* until it has signalled the group. A group id is only safe to
  signal while the leader's pid is still allocated, and reaping releases the pid.

`handlers.Process` here is a description of a command to run for one connection. It is not `postern.Process`, the
running guest.

### `to_service(path)`: another process

```mermaid
sequenceDiagram
    participant S as postern-start thread (controller)
    participant R as Receiver.serve (service)
    participant T as launch thread (service)
    participant H as handler (service)

    S->>R: connect to the control socket, send one message with the hatch, the token, and the listener by SCM_RIGHTS
    S->>S: close its own copy of the listener, keep the connection
    R->>R: check the message and the socket it carried
    R->>T: start a thread for the launch
    T->>H: handing(handler, listener, token)
    Note over T: waits on the control connection
    S->>T: the launch is over, so the control connection hangs up
    T->>H: leave handing, connections shut down, threads joined
```

`to_service` moves the listener out of the controller. Its handler connects to the service's control socket, an
`AF_UNIX` `SOCK_SEQPACKET` socket, and sends one message with the listening socket attached. A seqpacket message
arrives whole or not at all, so a handoff cannot be half received. The controller then closes its copy of the
listener and keeps only the connection, which is now the launch's control connection to the service.

In the service, a `Receiver` listens on that socket. It can be used two ways:

- **`Receiver.serve(handler)`** does for a service what `Sandbox` does for a controller. For each handoff it starts a
  thread, and that thread calls the handler through the same `handing`, then waits for the control connection to hang
  up. So `on_thread`, `to_stdio` and `to_stdio_of` behave identically in a service: the same cap, the same closing of
  each connection, the same teardown. Ending a launch is one code path in both processes.
- **`Receiver.receive()`** returns one `Handoff` to a service that wants its own accept loop or event loop. That
  service owns the handoff and must close it when `Handoff.control` hangs up.

Two limits are easy to miss:

- `to_service`'s `timeout` covers reaching the control socket, not the service doing anything. A connection waits in
  the socket's backlog, so a service that listens and never receives fails no launch until that backlog is full.
- The token says which launch a handoff belongs to. It is not a credential: anything that can reach the control socket
  can send any token. Who may reach the socket is decided by its mode (0600) and its directory.

## The gRPC hatch

A `GrpcHatch` serves each launch itself, so it has no handler and no handoff. `GrpcHatch.serving(socket_path, token)`
is entered on the caller's thread before bwrap starts. It builds a `grpc.Server` with a thread pool of its own
(`postern-grpc` threads), registers the servicers, binds the socket in the launch's directory and starts serving.

- An interceptor refuses every method that is not in the hatch's allowlist with `PERMISSION_DENIED`.
- A servicer added with `add_servicer` is one object for every launch, called from each launch's pool. One added with
  `add_servicer_factory` is made per launch from the launch's token.
- The guest dials `unix:$POSTERN_HATCH`.

Nothing waits on the hold for a gRPC hatch. The socket exists before bwrap starts and is bound into the sandbox with
the rest of it.

## Ending a launch

Everything a launch started is recorded on one `contextlib.ExitStack`, called `resources` in the code. It passes to
the `Process`, and `Process.close()` unwinds it.

```mermaid
sequenceDiagram
    participant C as closing thread
    participant I as postern-init and the guest
    participant K as handing (each socket hatch)
    participant A as accept and connection threads
    participant V as service
    participant R as gRPC server

    C->>I: SIGTERM to the init through its pidfd, SIGKILL after 1 s
    I-->>C: bwrap exits and is reaped
    Note over I: every guest connection now reads EOF
    C->>C: mark the run stopped
    C->>K: leave handing, last hatch first
    K->>A: hang up the control connection
    K->>A: stop accepting, shut down open connections, stop the commands
    A-->>K: threads joined, up to 5 s
    K->>V: hang up the service's control connection
    C->>R: stop, abort calls in flight, join the pool, up to 5 s
    C->>C: remove the launch's socket directory
```

The order is deliberate:

1. **The guest is stopped first.** Once the init is gone, the kernel has closed every connection the guest held, so
   everything serving the guest reads end-of-stream and most of it finishes without being told to.
2. **The run is marked stopped** before the hatches are released. A second `close()` from another thread waits only
   for this point. That matters when the second caller is one of the launch's own threads, for instance a `handle`
   that closes its own launch: if it waited for the whole close, the close would be waiting for it.
3. **Each socket hatch is ended**, in the reverse of the order the hatches were given. The control connection is hung
   up, then whatever the handler registered is run. For `on_thread`, `to_stdio` and `to_stdio_of` that is
   `_Connections.end`: stop accepting, shut down every connection still open, end the commands behind them, and wait
   for the threads. For `to_service` it is hanging up the connection to the service.
4. **Commands are ended together.** Every command's group gets `SIGTERM`, they share one `grace` period, and what is
   left is killed and reaped. The guest decides how many commands are running, so the wait must not grow with them.
5. **Each gRPC server is stopped**, its calls in flight aborted and its pool joined.
6. **The directory is removed.**

Every wait is bounded, and a thread that outlives its bound is logged at WARNING and left behind:

| Wait | Bound |
| --- | --- |
| The guest, after `SIGTERM` | 1 s, then `SIGKILL` |
| A socket hatch's commands | `grace` (5 s by default), shared by all of them |
| A socket hatch's threads | 5 s |
| A gRPC hatch's server and servicer methods | 5 s |

The bounds add up across a launch's hatches, one hatch after another.

## When a launch fails part way

The rule is that every resource has exactly one owner at every moment, and the owner changes hands at defined points.

| Moment | What exists | Who cleans it up |
| --- | --- | --- |
| `_serve_hatches` raises | Some sockets and servers | `_supervised` closes `resources` on the caller's thread. |
| The `postern-start` thread cannot be started | Sockets and servers, no bwrap | `_start` closes `resources`: no thread was started, so no launch will. |
| Anything raises on `postern-start` | Possibly bwrap and an init | That thread kills what it started and closes `resources` itself. |
| The caller is interrupted while waiting | A launch still in progress | The launch carries on. Its `Process` is killed and closed when it arrives, or its failure cleans up as above. |
| A handler raises | bwrap, a held init, earlier handoffs | The launch is killed. `handing` closes that handler's handoff, and closing `resources` ends the earlier ones. |
| A listener was bound and its handler was never called | A listening Unix socket | `_close_unhanded`, the first thing registered on `resources`. |

Once `postern-start` has begun, `resources` belongs to that thread until the `Process` exists. The caller never closes
it from its own thread after that point, because the launch may be using it.

## Threads at a glance

| Thread | How many | Lives | Does |
| --- | --- | --- | --- |
| `postern-spawner` | one per process | for ever | Each `posix_spawn` of `postern-launch` for bwrap. |
| `postern-start` | one per launch | until the `Process` is returned | The launch, including every handler call. |
| `postern-discard` | one per `astart` cancelled while starting | until that launch is closed | Closes a `Process` whose asyncio task stopped waiting for it. |
| `postern-<hatch>-accept` | one per launch and socket hatch | until the launch ends | Accepts connections, at most `max_conns` at once. |
| `postern-<hatch>-conn` | one per connection | until the connection is done | Runs `handle`, or waits for the command. |
| `postern-grpc_0`, `postern-grpc_1`, and so on | up to `max_workers` per launch and `GrpcHatch` | until the launch ends | Servicer methods. |
| `postern-<hatch>-launch` | one per launch, in a service | until the launch ends | `Receiver.serve`'s call of the handler, and its wait for the hang-up. |

A handler runs on `postern-start`, not on the thread that called `run()`. It must return promptly, because the guest's
command is waiting for it, and it must not fork.

## Locks, and forking

There are a few locks, all of them guarding bookkeeping on one object: the counters that make `Handoff.close()` and
`Receiver.close()` safe against a blocked `accept`, the table of live connections in `_Connections` and
`_stdio.Commands`, and the state of a `Process`. None is held while waiting for a guest, a command or a thread to
finish. Each belongs to a single launch or, for a `Receiver`, a single control socket; the spawning thread's is the
only one a whole process shares.

Forking is where locks and threads go wrong, so the rules are worth stating together:

- **postern never forks the controller.** See [Why never `fork`](#why-never-fork).
- **A controller that forks itself** gets a child that can launch: `os.register_at_fork` gives the child a fresh
  spawning thread, lock and queue (`_Spawner.reset_after_fork`). Without it, a fork taken while another thread held
  the lock would leave it held in the child for good.
- **That is all postern can repair.** A fork copies every descriptor and every object. Fork only while no launch is
  running and no hatch is serving. A child forked across a running launch holds that launch's pipes, control sockets
  and `Process`, and closing that `Process` in the child kills the parent's guest.
- **A `Popen` you hand to `Process.from_popen`** forks the controller if it has a `preexec_fn`, a `user=`, a `group=`
  or `extra_groups=`. `preexec_fn` also runs Python in the child. Prefer a wrapper command such as `prlimit` or
  `setpriv` in `argv`.

## Where to read next

| To understand | Read |
| --- | --- |
| The launch path | `Sandbox._supervised`, `Sandbox._start`, `_spawn` and `_hand_off` in `src/postern/_sandbox.py` |
| The hold | `hold()` in `src/postern/_init.c`, and `_init_runs` |
| Opening a guest's ports | `src/postern/_listen.c`, and `_open_ports` |
| A handoff and its handlers | the module docstring of `src/postern/handlers.py`, then `handing` and `_Connections` |
| A command per connection | the module docstring of `src/postern/_stdio.py`, then `Commands.serve` |
| A service | `Receiver.serve` and `_serve_launch` in `src/postern/handlers.py` |
| The gRPC hatch | `GrpcHatch.serving` in `src/postern/grpc.py` |
| Closing | `Process.close` and `Process._release` in `src/postern/_process.py` |

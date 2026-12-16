# postern — domain glossary

The shared vocabulary for postern. Reviews and design discussions should use these
names for the domain and structural terms (module, interface, depth, seam,
adapter) for the shape — e.g. "the **Hatch** seam", not "the gRPC service".

The founding metaphor: a *postern* is the small guarded gate through an
otherwise sealed wall. Guest code runs behind a sealed wall (no network, no
filesystem, no capabilities) and reaches the outside world only through the
gates the host opens.

## Core terms

- **Guest** — the untrusted, host-supplied Python code run inside the sandbox.
  It is the thing the wall exists to contain. It sees only `/workspace`, a
  read-only base system and its hatches; nothing of the host.

- **Controller** — the process that embeds postern: it builds each **Sandbox**
  and launches the guest. Trusted, and the holder of what the guest must not
  reach: its environment, its descriptors, its credentials. Usually a threaded
  server, at any uid, root included. A **GrpcHatch**'s servicers run in it. The
  *host* is the side of the wall it is on, the namespaces outside the sandbox,
  which holds other processes too: a **service** a socket hatch is handed to
  is one.

- **Guest uid, host uid** — the two uids every guest process has. `guest_uid` is
  the one inside the sandbox's user namespace, which the guest sees (`65534` by
  default). `host_uid` is the one in the host's, which the kernel checks against
  a host file's owner. bwrap maps the first onto its own real uid, so the host
  uid is the uid bwrap runs as: the controller's own, unless a root controller
  sets `SandboxProfile(host_uid=...)` and the **launcher** drops bwrap to it.
  `host_gid` is the gid such a drop gives. Setting `host_uid` always asks for the
  drop, which also sets the gid and clears the supplementary groups, and only
  root can do that: a profile that sets it raises under any other controller,
  one whose own uid it names included.

- **Sandbox** — the sealed wall. One bubblewrap-launched process with the
  hardened profile: empty network namespace (no egress), surgical read-only
  filesystem, `--cap-drop ALL`, `--new-session` and a seccomp denylist. Runs a
  guest via `run` (an argv), `run_bash` (a shell script) or `run_python` (Python
  code), all three under the guest init. The security-critical module.

- **SandboxProfile** — the description of a sealed wall: workspace, rootfs,
  interpreter, extra read-only binds, stubs, env, and the seccomp/rlimit knobs.
  Defaults are the secure baseline; `with_venv` is the common variant that binds
  a prepared environment. A profile is a value — no side effects until a Sandbox
  runs it.

- **Hatch** — a gate through the wall: a socket the guest connects to and the
  host serves, the guest's only kind of channel to the outside. The security
  boundary is not a permission flag but *what the hatch exposes*. Three kinds,
  all given as `hatch=` and all configuration: every launch serves a hatch
  afresh, and two launches share nothing of it. A `GrpcHatch` serves the launch
  itself (`LaunchHatch`: `serving(socket_path, launch_token)`). A
  `UnixSocketHatch` (`ListenerHatch`) and a `TcpSocketHatch` are **socket
  hatches**: postern makes the listener and a **handler** serves it.

- **GrpcHatch** — the gRPC adapter of the Hatch seam. Serves host-provided
  servicers over a Unix domain socket bound into the sandbox, gated by a method
  **allowlist**. The servicer runs in the controller; the guest calls
  it with a generated stub over `unix:$POSTERN_HATCH`. Configuration only: each
  launch gets a `grpc.Server`, listener and thread pool of its own, which its
  **Process** stops, waiting up to 5 seconds for the servicer methods still
  running. A servicer is one object for every launch, or made per
  launch by a factory called with the launch token. Requires the `grpc` extra.

- **Socket directory** — where a launch's Unix sockets are bound, a `GrpcHatch`'s
  and a `UnixSocketHatch`'s alike: one directory per launch under `TMPDIR`, the
  controller's, mode 0700. Each socket in it is `<name>.sock`, mode 0600 and
  owned by the guest's **host uid**, and bound into the guest read-only. Only
  when bwrap drops to another uid is the directory opened to traversal (0711),
  once its sockets are restricted. Removed when the launch's **Process** is
  closed.

- **UnixSocketHatch** — a named Unix socket in the guest (`name`, `handler`): a
  raw byte stream, one socket per resource, so a sandbox carries several
  (`$POSTERN_HATCH_<NAME>`). Each launch binds it in the **socket directory**
  before bwrap starts. Stdlib-only.

- **TcpSocketHatch** — a TCP port on the guest's loopback (`guest_port`,
  `handler`). Per launch postern opens the port inside the guest's network
  namespace from the host (the **port opener**, `postern-listen`, `_listen.c`),
  once bwrap has set the sandbox up. For tools that speak TCP and cannot dial a
  Unix socket. Stdlib-only.

- **Handler** — what serves a socket hatch: a callable postern calls once per
  launch with that launch's **handoff**, after bwrap has set the sandbox up and
  before the guest's command starts (the init's `--hold`), on the thread the
  launch runs on. It returns promptly; raising fails the launch unchanged; a
  launch bwrap cannot set up calls none. `postern.handlers` ships three, named
  for where a connection is served: `to_service` (another process), `to_stdio`
  and `to_stdio_of` (a command per connection, the connection as its stdin and
  stdout), `on_thread` (a function per connection, on a thread). The last
  three serve in the controller, or in a service through `Receiver.serve`. No byte passes through postern or the guest.

- **Handoff** — one launch's listener for one socket hatch (`Handoff`): the
  listening socket, the hatch's name or guest port, the **launch token**, and a
  control connection that hangs up when the launch ends. Whatever takes one
  owns it and closes it: the handler it is called with, or a **service** (the
  process `to_service` hands a listener to, over its **control socket**), which
  takes its own from a `Receiver`. `Receiver.serve(handler)` gives each to a
  handler and ends it with the launch, as the controller does. Closing the launch's **Process** hangs up
  the control connection, and for a shipped handler stops accepting, shuts down
  open connections, reaps their commands, and waits up to 5 seconds for the
  launch's threads.

- **Launch token** — up to 256 bytes the caller gives a launch
  (`launch_token=`): a name for the launch, not a credential. Every handler
  receives it with the launch's listener, and a `GrpcHatch` servicer factory is
  called with it.

- **Allowlist** — the capability grant. The exact `/package.Service/Method`
  names the guest may call through the hatch; everything else is
  `PERMISSION_DENIED`. Whatever a listed method can reach (a database, a
  credentialed API, a compute backend), the guest reaches only through that
  method's typed shape — never directly.

- **Workspace** — the guest's writable world: one host directory bound
  read-write at `/workspace` (the guest cwd). Persists for the Sandbox's
  lifetime and is readable from the host between runs (the seam a future
  checkpoint/restore **Store** would sit behind). An ephemeral workspace is a
  private temp dir removed on `close()`. The `Workspace` *accessor*
  (`Sandbox.accessor()`) is also the reference-closed host-side handle to that
  directory — see **reference-closure**.

- **Reference-closure** — the invariant that every path the guest can create in
  the workspace resolves, in *any* namespace (including the host's, including
  after the sandbox exits), only to a target within the workspace, or it fails.
  The guest can plant escaping references (a symlink to `/proc/self/environ`,
  `root -> /`, a FIFO) that are inert in the jail but turn the host into a
  confused deputy when it reads/tars/restores the tree. postern enforces closure
  with a **confined root** — `Workspace` (the capability, modelled on Go's
  `os.Root`) and `WorkspacePath` (its `pathlib`-like facade) — which resolves
  every component with `O_NOFOLLOW` and never exposes a dereferenceable host
  path. A sticky world-writable workspace and
  `reference_closed_filter` (for stock `tarfile`) are the supporting defenses.

- **Rootfs** — a curated base directory bound as the guest's `/usr`, `/lib`, …
  *instead of* the host's, hiding the host userland entirely. Assembled at
  image-build time (never a runtime container engine). `None` binds the host's
  own system dirs — convenient for dev, exposes the host userland read-only.

- **Init** — PID 1 of the guest's namespace, and the entrypoint for every run: it
  forks, the child applies `RLIMIT_NPROC` and `RLIMIT_AS` and then `exec`s the
  work, and the init reaps the namespace, forwards signals and propagates the
  work's exit status. It is the **C init** (`_init.c`), a static program: no
  interpreter needed, signals forwarded to the whole process group, contract in its
  argv (`--nproc`, `--as`, `--hold`, `-- argv...`). With `--hold` it tells the host
  that it runs, which is how a launch with a socket hatch learns that bwrap has set the
  sandbox up, and starts the work only once the host answers. The Linux wheels carry it, built by
  `setup.py` and stamped with the postern version `verify()` checks it against;
  an editable install builds it with `python -m postern.build_init --in-place`.
  Without it a launch raises. Never configurable: its argv contract is postern's
  own and changes with postern.

- **Launcher** (`postern-launch`, `_launch.c`) — the static program every bwrap
  is started through, with `posix_spawn` rather than `fork`, so no library's
  `pthread_atfork` handler runs. It closes the descriptors bwrap should not
  inherit, drops to `host_uid`/`host_gid` by number when asked, and execs bwrap.
  Always the one installed with postern, never configurable: it runs on the host
  as the controller. It also starts the port opener, at bwrap's uid.

- **Process** — a run in progress, from `Sandbox.start*` (`AsyncProcess` from
  `astart*`, for asyncio). Its output is one merged stream of
  `(stream, bytes)`, never separate readers (draining one would stall the guest
  on the other); it stops gracefully (`terminate`: SIGTERM to the init through a
  pidfd, a kill after the grace), including when its `with` block is left early.
  It owns the run's hatches until closed. `run*` is `start*` plus `communicate`.

- **Shim** (`_guest.py`) — the stdlib-only Python that runs `run_python`'s code
  in the guest, as the init's child. The host↔shim handshake rides two env vars
  (`POSTERN_CODE`, `POSTERN_AS`).

- **Stubs** — importable modules injected at `/run/postern/stubs` (on the
  guest's `PYTHONPATH`). Lets one shared rootfs carry the heavy base while the
  per-service gRPC stubs are bound in selectively, kept in lockstep with the
  hatch allowlist.

- **Log split** — `WARNING` is evidence about the host (a handler that raised, a
  leaked subprocess, an off-allowlist method); `DEBUG` is everything a guest can
  drive at its own rate. A per-event line on a guest-reachable path is an
  amplifier the guest controls, so which level a site gets is a security decision.
  A guest-derived value reaches a record only wrapped in `_log.Guest` — a
  handler's traceback included, which is why no guest-reachable site uses
  `exc_info`.

## Layering

The bare **Sandbox** is a Linux + bubblewrap primitive with no third-party and no
cloud dependency. **GrpcHatch** lives behind the `grpc` extra; **UnixSocketHatch**
and **TcpSocketHatch** are stdlib. Consumers inject *policy* — which servicers,
which allowlist, which handler, which profile — not isolation mechanics.

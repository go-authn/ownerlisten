# ownerlisten

A local listener that only one account can connect to: the user that runs the
program, or one uid / SID chosen by the caller.

```go
ln, err := ownerlisten.Listen(addr, ownerlisten.Options{
    OnRefuse: func(err error) { log.Print(err) },
})
if err != nil { ... }
for {
    c, err := ln.Accept() // only the allowed account gets here
    ...
}

c, err := ownerlisten.Dial(ctx, addr) // the client side
```

`addr` is an absolute socket path on Unix and `\\.\pipe\NAME` on Windows.

## Checks

| | Unix | Windows |
|---|---|---|
| Endpoint | directory `0700` made by `Listen` (opened `O_NOFOLLOW`, never repaired: a directory that is a symlink, has the wrong owner or a mode other than `0700` is refused), socket `0600` | named pipe, protected DACL `D:P(A;;GA;;;<SID>)`, first instance only, `PIPE_REJECT_REMOTE_CLIENTS` (go-winio v0.6.4, `pipe.go`) |
| Stale endpoint | a dead socket is replaced, a live one is `ErrInUse`, a non-socket is `ErrUnsafePath` | a pipe name that exists is `ErrInUse` |
| After `Accept` | peer uid from the kernel ([peercred](https://github.com/go-authn/peercred)) must equal the principal | client token SID ([peercred](https://github.com/go-authn/peercred), `PipeClientSID`) must equal the principal |
| Unidentifiable peer | refused | refused |
| `Dial` | the server's uid must be the caller's or root | no server check (see risks) |
| Other OS | `ErrUnsupported` | |

A refused connection is closed and reported to `Options.OnRefuse`; `Accept`
keeps serving. `Authorize(conn, opts)` makes the same check on a connection
you accepted yourself.

## Errors

All refusals are `*RefusedError`. Test with `errors.Is`:

| Error | Meaning |
|---|---|
| `ErrRefused` | any refused connection |
| `ErrWrongPeer` | the peer is identified and is somebody else (`Got`, `Want`) |
| `ErrUnidentified` | the system could not say who the peer is |
| `ErrInvalidPrincipal` | the principal is not a uid / user name (Unix, a different one needs root) or a string SID (Windows) |
| `ErrUnsafePath` | relative path, symlinked or open directory, non-socket at the address, bad pipe name |
| `ErrInUse` | somebody listens there already |
| `ErrUnsupported` | no way to identify a peer on this OS |

## Open risks

- Windows `Dial` cannot check who created the pipe. A process that took the
  name before the server started can talk to a client. Start the server
  first, at boot, under its own account, and use a name only it uses.
- Unix: the socket is bound under a process-wide `umask(0177)` held for the
  `bind` call only; the directory is `0700`, so nobody else can reach it
  meanwhile.
- A same-user attacker is the allowed account by definition: this package
  separates accounts, not processes of one account.

## Migration notes

- theca (`session/pipesid.go`, `session/pipe_windows.go`): `validSID`,
  `pipeSDDL`, `authorizeSID` and the `ListenPipe` call become
  `ownerlisten.Listen(name, Options{})` and `Authorize`.
- claimward (`pkg/helper/listen_*.go`, `peer_*.go`): the socket-directory
  checks and the peer check map directly. Its group model (root:group `0660`,
  SYSTEM + Administrators + group SDDL) is not a single-owner listener and
  stays outside this package.

## Bibliography

CreateNamedPipe (`FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`),
SDDL ACE strings, `unix(7)`, `SO_PEERCRED`, `LOCAL_PEERCRED`.

BSD-3-Clause.

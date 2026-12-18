
<p align="center">
  <pre align="center">
  ███╗   ██╗ ██████╗ ██╗  ██╗████████╗ ██████╗ ██████╗
  ████╗  ██║██╔═══██╗╚██╗██╔╝╚══██╔══╝██╔═══██╗██╔══██╗
  ██╔██╗ ██║██║   ██║ ╚███╔╝    ██║   ██║   ██║██████╔╝
  ██║╚██╗██║██║   ██║ ██╔██╗    ██║   ██║   ██║██╔══██╗
  ██║ ╚████║╚██████╔╝██╔╝ ██╗   ██║   ╚██████╔╝██║  ██║
  ╚═╝  ╚═══╝ ╚═════╝ ╚═╝  ╚═╝   ╚═╝    ╚═════╝ ╚═╝  ╚═╝
  </pre>
  <b>Early-Beta Tor-native · P2P · Minimal metadata · No server · No compromise</b><br>
  A serverless, encrypted messaging tool for those who need it most.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/lang-C23-blue" />
  <img src="https://img.shields.io/badge/platform-Linux-lightgrey" />
  <img src="https://img.shields.io/badge/memory-ASan%2FUBSan%20clean-brightgreen" />
  <img src="https://img.shields.io/badge/crypto-Noise%20XX%20%2B%20libsodium-blueviolet" />
  <img src="https://img.shields.io/badge/status-experimental-orange" />
  <img src="https://img.shields.io/badge/license-GPL--3.0-green" />
</p>



## What is Noxtor?

Noxtor is a **Linux-exclusive, terminal-based messaging tool** built for
activists, journalists, and individuals under censorship.

It routes all traffic through **Tor**, uses the **Noise XX handshake**
(with forward secrecy) for end-to-end encryption, and requires
**no central server** not even for key exchange.

DEVNOTE: I'm sorry, the codebase has grown so much, it's hard to add new features.
I'm looking at the refactor or stability ux side instead. I finally started adding features, but I will add it piece by piece, at least a week, except for critical security patches, there will be no commits.

> **⚠️ Early Stage:** Core messaging works and has been tested against
> non-official Noise XX (Cacophony) test vectors. Security hardening is
> still in progress. **This project has NOT been independently audited.**

---

## Why not Signal?

| | Signal | Noxtor |
|---|---|---|
| Central server | ✅ Required (prekey server) | ❌ None |
| Metadata | Knows who talks to whom | Zero metadata by design |
| Phone number | Required | Not required |
| Censorship resistance | Limited | Tor + obfs4 + Snowflake |
| Key exchange | Server-mediated | Direct P2P (Noise XX) |
| Trust model | Trust Signal Inc. | Trust the code only |

Signal is great for most people. Noxtor is for those who **can't afford
to trust any server** not even Signal's.

---

## Quick Start

```bash
# Install dependencies (Debian/Ubuntu)
sudo apt install gcc-14 libsodium-dev libsqlite3-dev libseccomp-dev tor obfs4proxy

# Build and run
git clone https://github.com/Hakan4178/noxtor-cli
cd noxtor-cli && make clean && make release
./noxtor-cli
```

> Also works experimentally on **Termux** (Android/ARM).

---

## Architecture

```
┌──────────┐         Tor Onion Service         ┌──────────┐
│  Alice   │◄──────────────────────────────────►│   Bob    │
│ noxtor   │   Noise XX Handshake (libsodium)   │ noxtor   │
│          │   Forward Secrecy · No Prekeys     │          │
└──────────┘         No Server. Ever.           └──────────┘
```

---

## Features

- 🧅 **Tor-native P2P** — All traffic routed through Tor onion services
- 🔐 **Noise XX + libsodium** — Forward-secret E2E encryption, verified
  against Cacophony test vectors
- 🕳 **Memory hygiene** — Critical keys and data are wiped from RAM
  immediately after use
- 👻 **Ghost mode** — Disable SQLite entirely (known gap: incoming file
  transfers still write to `downloads/` in ghost mode)
- 🛡️ **Seccomp sandboxing** — Three-stage seccomp policy blocks TCP, UDP,
  raw sockets, NETLINK, clone, and dangerous syscalls. From stage 3 on,
  `socket()` is **allow-listed**: only `AF_UNIX` may be created, every
  other address family is killed at the kernel level — all network I/O is
  restricted to AF_UNIX (Tor control, SOCKS, peer connections only)
- ✊️ **Censorship evasion** — obfs4 and Snowflake bridge support
- 🧪 **Fuzz-tested parsers** — External-input parsers covered by 10 AFL++
  targets (see `docs/FUZZING.md`)
- 📏 **C23 · ASan/UBSan · -fanalyzer** Zero errors across all
  sanitizers

---

## Security

```
🔴 THIS SOFTWARE HAS NOT BEEN AUDITED.
   Do not rely on it in life threatening situation yet.
```

Security researchers are warmly invited to review the codebase.
Please report vulnerabilities responsibly.

**What has been done:**
- Noise XX implementation passes Cacophony test vectors ✅
- 0 errors under ASan / UBSan / -fanalyzer ✅
- All parsers handling external input have been fuzz-tested ✅
  (10 AFL++ targets; see `docs/FUZZING.md`)
- Sensitive memory is actively wiped after use ✅
- Handshake claim is signed with the onion Ed25519 key and the
  public key is recovered from the v3 address (checksum enforced);
  outbound connections additionally require the claim to equal the
  dialed target, peer identity is no longer self-asserted ✅

> **⚠️ Breaking (protocol):** the handshake claim payload is now
> `[0x01 | onion(62) | sig(64)] = 127 bytes`. Older builds sending the
> legacy 63-byte payload are **not** interoperable and are disconnected
> cleanly at handshake (hard cut — beta decision, no legacy code path).

**What hasn't been done yet:**
- Independent third-party audit
- QR support
- Automatic kernel < 5.15 fallback (startup aborts on unsupported kernels
  unless `--allow-unsandboxed-fs` is explicitly given)
- Group Chat


### Seccomp Policy (Three-Stage)

Noxtor uses a three-stage seccomp policy that progressively restricts
system calls as the process matures:

| Stage | When | What's blocked |
|---|---|---|
| 1 | Early constructor (before `main`) | `process_vm_readv`, `ptrace`, `io_uring`, `userfaultfd`, `perf_event_open` |
| 2 | After Tor hidden service | `fork`, `execve`, `mount`, `reboot`, `socket(AF_INET/AF_INET6/AF_NETLINK/AF_PACKET/...)`, dangerous `prctl` options |
| 3 | Event loop start | `clone` (all), **`socket()` allow-list: only `AF_UNIX`**, `symlink`, `link`, `chmod`, `chown` |

**After stage 3:**
- **`socket()` is allow-listed** — any address family other than `AF_UNIX`
  is killed at the kernel level (`SIGSYS`). This closes the whole class at
  once instead of enumerating families (upstream `seccomp(2)` recommends an
  allow-list over a deny-list, which must be updated for every new
  syscall/family).
- All network I/O is restricted to **AF_UNIX only** (Tor control, SOCKS, peer connections)
- The process cannot create new threads or processes
- Core dumps are impossible (`PR_SET_DUMPABLE=0`)


**Residual risk:** stage 2 closes `AF_INET`/`AF_INET6`/`AF_NETLINK`/
`AF_PACKET`, but the allow-list itself starts at stage 3 during the Tor
bootstrap window the remaining niche families (`AF_PPPOX`, `AF_TIPC`,
`AF_IB`, …) are still creatable.

---

## Trust Note

The terminal emulator you run Noxtor in is also part of your attack
surface. Use a trusted, open-source terminal or run Noxtor directly
in a **Linux TTY** for maximum isolation.

---

## Requirements

| Dependency | Purpose |
|---|---|
| GCC 14+ | C23 compilation |
| Linux Kernel | Native platform |
| libsodium-dev | Cryptographic primitives |
| libsqlite3-dev | Local message storage |
| libseccomp-dev | Syscall sandboxing |
| tor | Onion routing |
| obfs4proxy | Bridge / DPI evasion (optional; obfs4 transport only) |
| snowflake | Censorship circumvention (optional; Snowflake transport only) |

---

## Contributing

Contributions are welcome especially in these areas:

| Area | Difficulty |
|---|---|
| Parser fuzzing (expand coverage, find crashes) | 🟢 Good first issue |
| obfs4 / Snowflake integration & testing | 🟡 Help wanted |
| Threat model review | 🔴 Security expertise |

---

## License

GPL-3.0


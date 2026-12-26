<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.svg">
  <img alt="KWinSock — Synchronous WSK socket interface for Windows drivers" src="docs/assets/hero-dark.svg" width="100%">
</picture>

<br>

![Language](https://img.shields.io/badge/C-KMDF%20%2F%20WSK-06B6D4?style=flat-square)
![Platform](https://img.shields.io/badge/Windows-x86%20%2F%20x64-0078D6?style=flat-square)
![Link](https://img.shields.io/badge/link-Netio.lib-3B82F6?style=flat-square)
[![License](https://img.shields.io/badge/license-GPL--3.0-blue?style=flat-square)](#license)

<p>
  <strong>Give your Windows kernel driver synchronous socket access over Winsock Kernel (WSK)</strong><br>
  Wraps asynchronous WSK 1.0 IRP lifecycles, MDL buffer locking, and DNS resolution into clean POSIX/Winsock-style <code>Ks*</code> C functions, accompanied by HTTP (<code>llhttp</code> / <code>http_parser</code>) and TCP server examples.
</p>

<p>
  <a href="#features">Features</a> ·
  <a href="#wsk-architecture">WSK Architecture</a> ·
  <a href="#api-reference">API Reference</a> ·
  <a href="#usage-example">Usage Example</a> ·
  <a href="#build--demo-modes">Build &amp; Demo Modes</a> ·
  <a href="#project-structure">Project Structure</a>
</p>

</div>

---

## Features

- **Synchronous `Ks*` Socket API**: Eliminates manual IRP completion boilerplate by pairing each `KSOCKET` with a reusable `KSOCKET_ASYNC_CONTEXT` (`KEVENT` + `IRP` via `IoAllocateIrp` / `IoReuseIrp`).
- **Full TCP & UDP Support**: Covers connection sockets (`WSK_FLAG_CONNECTION_SOCKET`), listening sockets (`WSK_FLAG_LISTEN_SOCKET`), datagram sockets (`WSK_FLAG_DATAGRAM_SOCKET`), and kernel DNS resolution (`KsGetAddrInfo` / `KsFreeAddrInfo`).
- **Safe MDL Buffer Wrapping**: `KsSendRecvTcp` and `KsSendRecvUdp` allocate an MDL (`IoAllocateMdl`), lock pages inside a `__try/__except` guard (`MmProbeAndLockPages`), wait for WSK completion, and clean up (`MmUnlockPages` / `IoFreeMdl`).
- **Built-in Kernel Networking Demos ([`KWinSock/Main.c`](KWinSock/Main.c))**:
  - **HTTP Client Mode (`_CLIENT_MODE 1`)**: Performs an HTTP/1.1 `GET` request from Ring 0, parses responses using embedded **`llhttp` v4.0.0** (`USING_HTTP_PARSER 0`) or Joyent **`http_parser` v2.9.4** (`USING_HTTP_PARSER 1`), and streams the response body to disk via `ZwWriteFile`.
  - **TCP Server Mode (`_CLIENT_MODE 0`)**: Listens on port `9095`, computes the MD5 digest ([`MD5.c`](KWinSock/MD5.c)) of incoming data, and replies with the uppercase hex hash.

---

## WSK Architecture

Every `Ks*` operation bridges the asynchronous Winsock Kernel (`WskProvider.Dispatch`, WSK v1.0) into a blocking kernel call:

```mermaid
flowchart LR
    A["Driver Caller (Ks* API)"] --> B["KSOCKET_ASYNC_CONTEXT (KEVENT + Reusable IRP)"]
    B --> C["MDL Lock (IoAllocateMdl / MmProbeAndLockPages)"]
    C --> D["WskProvider.Dispatch (Netio.lib / WSK 1.0)"]
    D -->|"STATUS_PENDING"| E["KeWaitForSingleObject(CompletionEvent)"]
    D -->|"IRP Complete"| F["KspAsyncContextCompletionRoutine"]
    F -->|"KeSetEvent + STATUS_MORE_PROCESSING_REQUIRED"| E
    E --> G["IoStatus.Information + MmUnlockPages / IoFreeMdl"]
```

---

## API Reference

All public interfaces are declared in [`KWinSock/WskSocket.h`](KWinSock/WskSocket.h) and implemented in [`KWinSock/WskSocket.c`](KWinSock/WskSocket.c).

### Lifecycle & Address Resolution

| Function | Signature / Role |
| :--- | :--- |
| `KsInitialize` | Registers the WSK client (`WskRegister`, version `1.0`) and captures the provider NPI (`WskCaptureProviderNPI` with `WSK_INFINITE_WAIT`) |
| `KsDestroy` | Releases the provider NPI (`WskReleaseProviderNPI`) and deregisters the WSK client (`WskDeregister`) |
| `KsGetAddrInfo` | Resolves a `PUNICODE_STRING` hostname and service/port into `PADDRINFOEXW*` via `WskGetAddressInfo` |
| `KsFreeAddrInfo` | Releases an `ADDRINFOEXW` list via `WskFreeAddressInfo` |

### Socket Creation, Connection & I/O

| Function | Role |
| :--- | :--- |
| `KsCreateSocket` | Allocates a `KSOCKET` (`PagedPool`, tag `'  sK'`) and invokes `WskSocket` with custom `WSK_FLAG_*` flags |
| `KsCreateConnectionSocket` | Wrapper for `KsCreateSocket(..., WSK_FLAG_CONNECTION_SOCKET)` |
| `KsCreateListenSocket` | Wrapper for `KsCreateSocket(..., WSK_FLAG_LISTEN_SOCKET)` |
| `KsCreateDatagramSocket` | Wrapper for `KsCreateSocket(..., WSK_FLAG_DATAGRAM_SOCKET)` |
| `KsBind` | Binds a listening/local socket to a `PSOCKADDR` (`WskBind`) |
| `KsAccept` | Accepts an incoming connection (`WskAccept`) and returns a newly allocated `PKSOCKET` |
| `KsConnect` | Binds an ephemeral local `AF_INET` (`INADDR_ANY:0`) address and connects to `RemoteAddress` (`WskConnect`) |
| `KsSend` / `KsRecv` | Sends / receives TCP buffers via `KsSendRecvTcp` (`WskSend` / `WskReceive`), returning transferred byte count |
| `KsSendTo` / `KsRecvFrom` | Sends / receives UDP datagrams via `KsSendRecvUdp` (`WskSendTo` / `WskReceiveFrom`) |
| `KsCloseSocket` | Closes the underlying `PWSK_SOCKET`, frees its IRP, and releases the `KSOCKET` pool allocation |
| `htonl` / `htons` / `ntohl` / `ntohs` | Inline byte-order conversion helpers backed by `RtlUlongByteSwap` / `RtlUshortByteSwap` |

---

## Usage Example

The snippet below mirrors the client workflow in [`KWinSock/Main.c`](https://github.com/MMitsuha/KWinSock/blob/master/KWinSock/Main.c):

1. **Initialize the WSK client & provider NPI** ([`Main.c#L554`](https://github.com/MMitsuha/KWinSock/blob/master/KWinSock/Main.c#L554)):

   ```c
   NTSTATUS ntStatus = KsInitialize();
   ```

2. **Resolve the target host & port** ([`Main.c#L602`](https://github.com/MMitsuha/KWinSock/blob/master/KWinSock/Main.c#L602)):

   ```c
   ADDRINFOEXW Hints = { 0 };
   Hints.ai_flags |= AI_CANONNAME;
   Hints.ai_family = AF_UNSPEC;
   Hints.ai_socktype = SOCK_STREAM;                              // TCP mode
   UNICODE_STRING NodeName = RTL_CONSTANT_STRING(L"example.com");
   UNICODE_STRING Port = RTL_CONSTANT_STRING(L"80");
   PADDRINFOEXW Result = NULL;

   ntStatus = KsGetAddrInfo(&NodeName, &Port, &Hints, &Result);
   ```

3. **Create a TCP connection socket & connect** ([`Main.c#L615`](https://github.com/MMitsuha/KWinSock/blob/master/KWinSock/Main.c#L615), [`Main.c#L651`](https://github.com/MMitsuha/KWinSock/blob/master/KWinSock/Main.c#L651)):

   ```c
   PKSOCKET Socket = NULL;
   ntStatus = KsCreateConnectionSocket(&Socket, AF_INET, SOCK_STREAM, IPPROTO_TCP);
   ntStatus = KsConnect(Socket, Result->ai_addr);
   ```

4. **Send, receive, and clean up**:

   ```c
   ULONG Length = 0;
   ntStatus = KsSend(Socket, SendBuffer, sizeof(SendBuffer), 0, &Length);
   ntStatus = KsRecv(Socket, RecvBuffer, sizeof(RecvBuffer) - 1, 0, &Length);

   KsCloseSocket(Socket);
   KsFreeAddrInfo(Result);
   KsDestroy();
   ```

---

## Build & Demo Modes

### Prerequisites

- **Visual Studio 2019** + **Windows Driver Kit (WDK) 10** (`WindowsKernelModeDriver10.0`, targeting Windows 7 Desktop x86/x64)
- Link against `Netio.lib` (already configured in [`KWinSock/KWinSock.vcxproj`](KWinSock/KWinSock.vcxproj))

### Building & Integrating

- **As a library in your own driver**: Copy [`KWinSock/WskSocket.h`](KWinSock/WskSocket.h) and [`KWinSock/WskSocket.c`](KWinSock/WskSocket.c) into your KMDF/WDM project and add `Netio.lib` to Linker Additional Dependencies.
- **Demo driver**: Open [`KWinSock.sln`](KWinSock.sln) and build `Release | x64` or `Release | Win32`. Toggle demo modes at the top of [`KWinSock/Main.c`](KWinSock/Main.c):
  - `#define _CLIENT_MODE 1` — HTTP client download demo (`0` switches to TCP port `9095` MD5 echo server)
  - `#define USING_HTTP_PARSER 0` — uses `llhttp` (`1` switches to `http_parser`)
- Prebuilt sample driver binaries (`KWinSock_x64.sys`, `KWinSock_x86.sys`) and archive (`KWinSock.7z`) are included in the repository root.

---

## Project Structure

```text
KWinSock/
├── KWinSock.sln                     # Visual Studio solution (x86 / x64)
├── KWinSock_x64.sys / _x86.sys      # Prebuilt demo drivers
├── KWinSock.7z                      # Bundled archive
└── KWinSock/
    ├── WskSocket.h / WskSocket.c    # Core Ks* synchronous WSK wrapper library
    ├── Main.c                       # HTTP client & TCP MD5 server demo DriverEntry
    ├── MD5.h / MD5.c                # Kernel-compatible MD5 implementation
    ├── llhttp/                      # Embedded llhttp v4.0.0 HTTP parser
    ├── HTTP_Parser/                 # Embedded Joyent http_parser v2.9.4
    └── KWinSock.vcxproj
```

---

## Contact & License

- **Telegram Group**: [https://t.me/miyamimitsuha](https://t.me/miyamimitsuha)

### License

> This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
>
> This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.
>
> You should have received a copy of the GNU General Public License along with this program. If not, see <https://www.gnu.org/licenses/>.

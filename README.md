# homebase

[![CI](https://github.com/tjameswilliams/ai-homebase/actions/workflows/ci.yml/badge.svg)](https://github.com/tjameswilliams/ai-homebase/actions/workflows/ci.yml)

One gateway for all your inference providers. Register each provider once on
a machine you own, point every agent harness and app at the gateway, and keep
the real API keys in one place.

homebase is a self-hosted passthrough proxy written in Rust, built to sit on
a private network such as a [Tailscale](https://tailscale.com) tailnet. It
does not translate between API formats: a request is forwarded to the
provider as the client sent it, and the answer comes back as the provider
sent it, streaming included. That keeps it out of the way of anything a
provider or a harness adds later, and makes it work for speech, images and
other inference as well as chat.

```
  Claude Code ──┐                       ┌── OpenAI
  Codex ────────┤                       ├── Anthropic
  opencode ─────┼────►  homebase  ─────►├── DeepSeek, Moonshot, Z.ai, OpenRouter
  your scripts ─┘                       └── any OpenAI-compatible or custom server,
                                            hosted or on your own hardware
     callers hold a gateway key      only homebase holds the provider keys
```

## Why

- **Set each provider up once.** Harnesses get a gateway address and a
  gateway key. Adding, replacing or rotating a provider key happens in one
  place and no harness has to be touched.
- **Provider keys stay on one machine.** They are stored encrypted, are never
  shown again after they are entered, and are only ever sent to the addresses
  they were entered for.
- **See what you have left.** Prepaid balance and token usage for every
  provider, in one table.
- **Nothing in the way.** Streams are not buffered, requests to a provider's
  own address are not parsed, and a client that disconnects cancels the
  request at the provider.

## Status

Version 0.1. It runs on Linux and macOS.

| Works and is tested | Planned |
|---|---|
| Streaming proxy for the OpenAI and Anthropic formats and for custom APIs, including WebSockets | |
| Provider registry, encrypted key store, client keys with roles | |
| Usage metering, request log, prepaid balances | |
| Command line, full-screen terminal interface, admin API | |
| MCP server, so agents can read balances and usage and manage providers | |
| Service installation (systemd, launchd), Tailscale Serve setup | |
| Approval of sensitive changes with a passkey | |
| Status page in a browser, and a page for entering a provider key | |
| Desktop window with the views and actions of the terminal interface, in the release packages since 0.5.0 | |
| Proxying remote MCP servers that take a fixed key, each reached only by the client keys it was granted to; shown in the terminal interface, the desktop window and the status page, and to agents. Since 0.6.0 | |
| Client keys limited to some providers and models, switched off and on, and given an expiry; usage reported for one key; limits on the requests, tokens and money a key may use; client keys granted only some tools of a proxied MCP server; WebSocket sessions of a key whose model matters, read message by message; a key's scope and limits shown in the terminal interface and the desktop window. Since 0.7.0 | |
| The log as JSON, figures for a monitoring system at `/api/v1/metrics`, and the address each request came from in the request log. Since 0.8.0 | |
| A container image of the gateway, and the master key kept wrapped by a key in AWS KMS. Since 0.8.0 | |
| Amazon Bedrock as a provider with no stored key: each request is signed with the AWS credentials of the place the gateway runs in. Since 0.9.0 | |
| A new secret for a client key, which keeps its scope, limits, grants and usage; the secret it had can go on working for a set time. Since 0.9.0 | |
| opencode told by the gateway which proxied MCP servers its client key was granted. Not yet released | |

Until a passkey is enrolled, the command line, the terminal interface, the
desktop window and an agent holding an `admin` key apply every change
directly. See
[Approving sensitive changes](#approving-sensitive-changes).

Besides the mock provider the tests use, it has been run against hosted
providers with real keys, in both the OpenAI and the Anthropic format.
Balance reading has been checked against the live DeepSeek and Moonshot
services; OpenRouter and the generic JSON reader are tested only against
answers in the documented shape. The command line and the admin API may
still change between versions.

## What it does

- Routes `/<provider>/...` to a registered provider by path prefix.
- Swaps the caller's gateway key for the provider's key. Provider keys never
  reach clients, and the client key never reaches a provider.
- Forwards request and response bodies as untouched byte streams: SSE, chunked
  audio, large uploads and WebSockets pass through without buffering,
  re-encoding or compression.
- Cancels the upstream request when the client disconnects.
- Forwards only the paths that belong to each API surface, so a provider's own
  management endpoints are not exposed.
- Passes provider errors, status codes and headers through unmodified. Errors
  the gateway itself produces carry an `x-homebase-error` header.
- Adds, changes, disables and removes providers while running. Streams in
  flight are not interrupted.
- Stores provider keys encrypted. A key can be set and replaced, never read
  back: the API shows its last four characters and a fingerprint.
- Lists each provider's models, tests that a provider answers, and prints
  ready-to-paste settings for Claude Code, Codex and OpenAI-compatible clients.
- Counts what each request used (tokens, characters of speech, seconds of
  audio transcribed, images), and keeps a log of requests (never of prompts
  or answers) to report usage from.
- Shows each provider's prepaid balance, and always says whether the figure
  came from the provider or is the gateway's own estimate.
- Serves all of this to agents as an MCP server, with the tools on offer
  decided by the role of the key the agent holds, and no tool that touches
  a key or says who may reach what.
- Proxies remote MCP servers that take a fixed key, at `/mcp/<name>`: the
  server's key stays on the gateway, and a client key reaches only the
  servers it was granted. opencode
  [finds those servers by itself](#opencode-finds-them-by-itself).
- Limits a client key to the providers and models an administrator names,
  and lets the key be switched off, switched back on, or given a date after
  which it stops. See [Limiting a key](#limiting-a-key).
- Limits how many requests, how many tokens or how much money a client key
  may use in a minute, an hour, a day or a month. See
  [Limits on use](#limits-on-use).

## Install

**macOS**, with [Homebrew](https://brew.sh) (it also works on Linux):

```bash
brew install tjameswilliams/tap/homebase
```

**Debian 12 and Ubuntu 22.04 or later**, on amd64 and arm64, from the
project's apt repository:

```bash
sudo curl -fsSLo /etc/apt/keyrings/homebase.asc https://tjameswilliams.github.io/ai-homebase/apt/key.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/homebase.asc] https://tjameswilliams.github.io/ai-homebase/apt stable main" |
  sudo tee /etc/apt/sources.list.d/homebase.list
sudo apt update
sudo apt install homebase
```

The repository's signing key has the fingerprint
`CE59 A5EB 6C71 D621 009F  2193 1CF5 ED1B 2A3B 4F2C`.

Both install the `homebase` command and start nothing: no service runs
until you [ask for one](#running-as-a-service). `brew upgrade` and
`apt upgrade` bring new versions.

The [desktop window](#desktop-window) comes with release 0.5.0 and later.
Homebrew installs it with the gateway, as the `homebase-desktop` command
and, on macOS, as `Homebase.app`. With apt it is a package of its own, so
that a server gets the gateway without a window program:

```bash
sudo apt install homebase-desktop
```

**Anything else**: each
[release](https://github.com/tjameswilliams/ai-homebase/releases) has both
programs as a tarball for macOS and Linux (glibc 2.35 or later), on Intel
and Arm. Or build them, with Rust 1.90 or later and a C compiler:

```bash
git clone https://github.com/tjameswilliams/ai-homebase
cd ai-homebase
cargo install --locked --path crates/homebase   # installs the `homebase` command
cargo install --locked --path crates/desktop    # installs `homebase-desktop`
```

## Quick start

```bash
homebase serve
```

With no config file the gateway listens on `127.0.0.1:8787` and keeps its
registry under the per-user state directory. In a second terminal:

```bash
homebase templates                                  # built-in provider descriptions:
                                                    # anthropic, bedrock, deepseek, moonshot, openai,
                                                    # openrouter, zai
homebase provider add deepseek --template deepseek
homebase provider set-key deepseek                  # prompts; the key is not echoed
homebase provider test deepseek
homebase provider models deepseek
homebase client add laptop                          # prints a gateway key once
homebase connect deepseek --harness claude-code     # settings to paste
```

Any OpenAI-compatible server is a provider too, hosted or local:

```bash
homebase provider add local --openai-url http://127.0.0.1:8100/v1 --first-byte-timeout 1200
```

`homebase --help` lists every command; all of them accept `--json`.

To keep it running, see [Running as a service](#running-as-a-service); to
use it from your other machines, see
[Reaching it from your tailnet](#reaching-it-from-your-tailnet).

## Pointing clients at it

A provider has one or more *surfaces*. The gateway picks the surface from the
request path, so one provider name serves every format it supports.

| Client format | Base URL to configure | Example request path |
|---|---|---|
| OpenAI Chat Completions | `http://127.0.0.1:8787/<provider>/v1` | `/<provider>/v1/chat/completions` |
| OpenAI Responses (Codex) | `http://127.0.0.1:8787/<provider>/v1` | `/<provider>/v1/responses` |
| Anthropic Messages (Claude Code) | `http://127.0.0.1:8787/<provider>` | `/<provider>/v1/messages` |
| Model listing | either of the above | `/<provider>/v1/models` |
| Anything else (a `raw` surface) | `http://127.0.0.1:8787/<provider>` | every path under the base URL |

Use a gateway client key wherever the client asks for an API key.
`homebase connect <provider>` prints these settings filled in.

### One address for every provider

A client that discovers models by itself (opencode, for one) can be given a
single base URL, `http://127.0.0.1:8787/v1`, instead of one per provider.

- `GET /v1/models` lists the models of every enabled provider, each named
  `<provider>/<model>`. A provider registered later is in the next answer; a
  provider that cannot be reached is left out and named in the
  `x-homebase-skipped` response header. Each provider's list is remembered
  for five minutes.
- A request to `/v1/chat/completions`, `/v1/responses`, `/v1/messages` or any
  other JSON endpoint goes to the provider its `model` names, exactly as if
  it had been sent to `/<provider>/v1/...`. The gateway shortens the `model`
  value to the provider's own name for it and changes nothing else in the
  body.
- An upload sent as a multipart form (`/v1/audio/transcriptions`,
  `/v1/images/edits`) is routed the same way, by its `model` field.

To find the model the gateway reads the request body before forwarding it
(up to 64 MiB), so this address is for JSON requests and for uploads of that
size. Responses stream as they do everywhere else. Send larger uploads,
bodies of any other kind and WebSocket connections to the provider's own
prefix.

A client key that is [limited](#limiting-a-key) is shown only the models it
may use in `GET /v1/models`, and a provider it may not reach is not asked.

## Usage and balances

```bash
homebase usage                         # the last 24 hours, by provider and model
homebase usage --since 7d --by provider,day
homebase usage --requests              # the most recent requests, one per line
homebase usage --client ci --since 7d  # what one client key used
homebase balance                       # every provider's balance and its source
```

### What is counted

Every request is logged when its answer ends: time, provider, client key
name, [the address it came from](#where-a-request-came-from), method, path,
status, size, duration and, when the answer says so, the model and token
counts. Prompts, answers and keys are never logged. The log is kept for 90
days (`request_log_days` in the config file; 0 keeps it for ever).

Token counts come from the provider's own usage figures in the answer, for
the OpenAI formats (Chat Completions and Responses) and the Anthropic format,
streamed or not, compressed or not. They are read from a copy: the bytes the
client receives are exactly the provider's, and a reader that cannot keep up
is dropped rather than slowing the stream (that request is then logged without
usage). Four counts are kept and never overlap: input, input read from a
cache, input written to a cache, and output.

Some answers carry no usage, and `homebase usage` says how many:

- A streamed Chat Completions answer only reports usage when the client asks
  for it (`stream_options: {"include_usage": true}`). Most harnesses do. The
  gateway does not add the option, because that would change the request.
- A transcription is only measured when the provider's answer gives the
  length of the audio, or the upload is in a format the gateway can measure
  (see below).
- A WebSocket session is only metered on the OpenAI format, and only when
  its events are in a shape the gateway knows (see below).
- Answers and sessions on a `raw` surface are logged as requests but not
  metered.

Speech, transcription and images are not counted in tokens, so on the OpenAI
format each has a count of its own:

| Request | What is counted | Where it is read |
|---|---|---|
| `/v1/audio/speech` | characters of `input` | the request |
| `/v1/audio/transcriptions`, `/v1/audio/translations` | seconds of audio | the answer: `usage.seconds`, or `duration` in the `verbose_json` format; failing that, the uploaded file itself |
| `/v1/images/generations`, `/v1/images/edits`, `/v1/images/variations` | images: `n`, or one | the request |

These answers do not name a model, so the model is read from the request
too. Many servers answer a transcription with the text alone. The gateway
then measures the recording as it is uploaded, without keeping it: WAV, FLAC,
MP3, Ogg (Vorbis or Opus) and MP4 (`.m4a`, `.mp4`, `.mov`) files, told apart
by how they start and not by their names. A file in another format (WebM,
raw AAC), or one that does not say how long it is (a FLAC or MP4 file written
to a pipe), is logged without a length: the gateway does not guess. A
measured length is what the file says of itself, which is right for honest
uploads but can be understated by a client that writes its own file headers;
where that matters, use a provider that reports the length in its answer.
What a request asks for is only counted when the provider answers with
success. Where one of these answers also reports tokens (some models are
billed that way), the tokens are counted as usual. The request is read as it
streams past, the same way answers are: nothing is held back, an upload is
never kept, and a request in a shape the gateway does not know is logged
without a count.

A WebSocket session (`/v1/realtime`, or `/v1/responses` in WebSocket mode)
is relayed byte for byte, and metered from what the provider sends on it:

| Event | What is counted |
|---|---|
| `response.done` (Realtime) | the response's input, cached input and output tokens |
| `response.completed`, `response.incomplete`, `response.failed` (Responses) | the same, under the model the response names |
| `conversation.item.input_audio_transcription.completed` | what transcribing the session's input used, in tokens or in seconds of audio |

A session can last an hour and hold many responses, so it is logged when it
ends, with the sum of what its responses used. It is logged once for each
model it used: a voice session that also transcribes what it hears is two
requests in the log, one under the session's model and one under the
transcribing model, because the provider bills the two at different prices.
The session's model is the one the provider names when the session opens,
or failing that the `?model=` of the request. A session that ends without
asking for anything is logged as having used nothing. One whose events are
in another shape, or which the gateway cannot follow (a WebSocket extension
other than `permessage-deflate`), is relayed all the same and counted among
the requests without readable usage.

Two things to know when pricing a voice model. Its token counts include
audio tokens, which providers price well above text tokens, and the gateway
has one input and one output price per model: set them for the kind of
token the model mostly uses, and read the cost as rougher than usual. And a
session is not in the log until it ends, so neither is its cost.

### What it cost

Cost is an estimate worked out from what was counted and prices you set, by
the provider's own model names. Tokens and characters are priced per million,
audio per minute, images each:

```bash
homebase provider price deepseek deepseek-flash --input 0.28 --output 1.10 --cache-read 0.03
homebase provider price deepseek '*' --input 1 --output 2   # every other model
homebase provider price openai tts-1 --characters 15
homebase provider price openai whisper-1 --audio-minute 0.006
homebase provider price openai dall-e-3 --image 0.04
homebase provider price deepseek                             # show them
```

The figures above are placeholders: there is no built-in price list, so copy
each provider's current one. Prices are stored as exact decimals. A figure
you leave out counts as free, but only beside one that applies: a price with
no figure for anything a request used does not cost it, so a price for
tokens never passes speech or images off as free. Requests whose model has
no such price are counted and reported as missing from the cost, not
guessed. Where a provider reports the cost of a request itself (OpenRouter
does), that figure is used instead, in the provider's price currency (USD
unless you set another). Changing a price re-prices the whole log.

### Balances

Each balance carries its source, and an estimate is never shown as if it
were the provider's figure:

| Source | Meaning | Shown as |
|---|---|---|
| from provider | read from the provider's balance endpoint with its own key | `12.34 USD`, with when it was read; `(old)` once it is over 45 minutes old or the last read failed |
| estimate | a balance you entered, less the metered cost since then | `~41.20 USD est.`, with what was entered, what was subtracted and how many requests could not be costed |
| no balance | declared as having nothing to run out of (`--balance none`) | `none` |
| not known | the provider reports none here and none was entered | `?` |

The DeepSeek, Moonshot and OpenRouter templates say where the balance is
read. Any other provider that answers with JSON can be described by pointer:

```bash
homebase provider update acme --balance json --balance-url https://api.acme.example/v1/credit \
  --balance-amount /data/remaining --balance-currency USD
```

The balance address must be one the provider's key is already sent to; the
gateway refuses to send a key anywhere else. Balances are read when a key is
entered, every 15 minutes, and within a minute of traffic; `homebase balance
refresh [name]` reads now.

For a provider that reports no balance with an ordinary API key (OpenAI,
Anthropic and Z.ai among them), enter what its website shows:

```bash
homebase balance set zai 25.00 USD     # as of now; --at 2026-12-01 or --at 2h for earlier
homebase balance clear zai
```

The estimate is that figure less the metered cost since, so it is only as
good as the prices you set, and it knows nothing of spending that did not go
through the gateway. Enter the balance again after a top-up.

After upgrading from a version without balances, providers that were added
from the DeepSeek or Moonshot template start reading their balance by
themselves; the audit log records this with the actor `upgrade`. The upgrade
adds tables to the registry database, which an older homebase then refuses
to open, so a copy of the database as it was is left beside it as
`homebase.db.before-v2`.

## For agents: the MCP server

The gateway is also an [MCP](https://modelcontextprotocol.io) server, at
`/mcp` on the same address, so an agent can answer "which provider is nearly
out of credit?" or register a provider for you.

```bash
homebase client add my-agent --role read   # a key for the agent
homebase mcp connect                       # the settings to paste
```

`homebase mcp connect` prints the command for Claude Code and for opencode,
and the address and header for any other client: Streamable HTTP with
`Authorization: Bearer <client key>`. An agent on the same machine as the
gateway can skip the key and go through the admin socket:

```bash
claude mcp add homebase -- homebase mcp stdio --role read
```

### What an agent can do

The role of the key decides which tools the agent is offered:

| Role | Tools |
|---|---|
| `read` | `get_status`, `list_providers`, `get_provider`, `list_models`, `get_balances`, `get_usage`, `list_requests`, `get_client_settings`, `list_templates`, `get_audit_log`, `list_mcp_servers`, `get_mcp_server` |
| `operate` | also `test_provider`, `refresh_balance`, `set_provider_enabled`, `test_mcp_server`, `set_mcp_server_enabled` |
| `admin` | also `register_provider`, `update_provider`, `set_price`, `set_starting_balance`, `remove_provider`, `register_mcp_server`, `update_mcp_server`, `remove_mcp_server` |

The tools with `mcp_server` in their names are about the
[MCP servers the gateway proxies](#proxying-mcp-servers), not about this
one. `list_mcp_servers` says for each what a person still has to do before
it can be called: enter its key, or grant it to a client key.

A tool above the key's role is neither listed nor callable. `homebase mcp
stdio` asks for `read` unless told otherwise with `--role`; that keeps an
agent from changing things by accident, but an agent that can run commands
on the gateway's machine can run `homebase` itself, so it is not a barrier.
Changes made through MCP are marked `(mcp)` in the audit log.

Give everyday agents a `read` key. An agent acts on whatever it reads, and a
web page or a file can tell it to do things you did not ask for. With an
`admin` key it can carry them out, unless a passkey is enrolled: then
`remove_provider`, a `register_provider` or `update_provider` that sends
requests somewhere new, and the same three for a proxied MCP server, are
not made. The tool answers that the change is
waiting and gives the page where you approve it. See
[Approving sensitive changes](#approving-sensitive-changes).

### What an agent cannot do

- **Touch a provider key.** No tool takes, returns or changes one, and
  results leave out even the last characters and fingerprint that the admin
  API shows a person. After registering a provider, the agent is told to ask
  you to run `homebase provider set-key <name>` in your own terminal. Do not
  paste keys into a conversation. No tool hands out a link to the
  [page where a key is entered](#entering-a-key-in-a-browser) either.
- **Touch the key of a proxied MCP server**, in the same way: it is entered
  with `homebase mcp set-key <name>`.
- **Redirect a key.** Moving a provider or a proxied MCP server to another
  host leaves its key unusable there until you enter it again, the same as
  everywhere else.
- **Decide who reaches a proxied MCP server.** An agent can register one,
  and it is then reachable by nobody: no tool grants a server to a client
  key or takes a grant away. That is `homebase client grant`, by a person.
  Otherwise an agent told to by something it read could add a server and
  hand itself, or every other agent, the way to it.
- **Hear from a proxied MCP server through a check.** `test_mcp_server`
  reports that the server answered, how many tools it has and how long it
  took, or what kind of failure it was, in the gateway's words. What the
  server itself said is in the gateway's log, not in the result.
- **Create or remove client keys**, or change the gateway's address.
- **Approve a change.** No tool, and no call in the admin API, approves one.

Balances come with their source, and the server's instructions tell the
agent to say when a figure is an estimate and that an unknown balance is not
zero.

### Protocol

The server speaks the current MCP revision (2026-07-28), which has no
sessions, and the older ones that begin with an `initialize` handshake. It
is built on the official Rust SDK, [`rmcp`](https://crates.io/crates/rmcp),
pinned to an exact version. It answers with plain JSON, offers no event
stream to listen on, and does not use OAuth: the client key is the
credential, as it is for inference.

## Proxying MCP servers

Apart from being an MCP server itself, the gateway can stand in front of
other people's: a remote MCP server that takes a fixed key, or none. Register
it once, enter its key once, and give each harness the gateway's address for
it. The harness holds a gateway key; the server's key stays on the gateway,
as a provider's does.

```bash
homebase mcp add notes https://mcp.example.com/mcp   # where the server is
homebase mcp set-key notes                           # prompted, never shown again
homebase client add my-agent --mcp notes             # a key that may reach it
homebase mcp connect notes                           # the settings to paste
```

The server is then at `/mcp/notes` on the gateway. `homebase mcp connect
notes` prints the command for Claude Code and for opencode; any other client
is given that address, Streamable HTTP, and `Authorization: Bearer <client
key>`. (`homebase mcp connect` with no name, and `homebase mcp stdio`, are
about the gateway's [own MCP server](#for-agents-the-mcp-server).)

- **One address, one server.** A request to `/mcp/<name>` goes to the
  registered address exactly, with the caller's query string, and the answer
  comes back as the server sent it, event streams included. The gateway does
  not change the messages, reads them only for a key that was
  [granted some of a server's tools](#some-tools-of-a-server), and does not
  merge several servers behind one address. Nothing is served below
  `/mcp/<name>/`.
- **The key is swapped.** The caller's gateway key (`Authorization: Bearer`
  or `x-api-key`) is removed, and the server's stored key is sent as
  `Authorization: Bearer <key>`. `--auth-header` changes that: `x-api-key`,
  `none`, or the name of another header that carries the bare key.
- **A client key reaches a server only if it was granted it.** Existing keys
  reach none. `homebase client grant <client> <server>...` adds servers,
  `homebase client revoke` takes them away, and `all` means every server,
  including ones added later. A grant has nothing to do with the key's
  role: an `inference` key with a grant can call that server and still
  cannot see the registry. Keyless access on loopback never reaches an MCP
  server.
- **One key for each server.** Everyone whose client key was granted a
  server acts there as the owner of its stored key. Two people who should
  act as themselves register the server twice, under two names, each with
  its own key and granted to a different client key.
- **Servers that sign each person in with OAuth are not proxied.** homebase
  does not store, forward or act on OAuth tokens. Add such a server to each
  harness directly, as before, so that each person signs in as themself.
  Servers started as a local command (stdio) and the older HTTP+SSE
  transport are not proxied either.

### opencode finds them by itself

opencode can be signed in to the gateway once, and is then told which MCP
servers its client key was granted. Save the key on the machine opencode runs
on, and sign in with the gateway's address:

```bash
mkdir -p ~/.config/homebase
(umask 077; cat > ~/.config/homebase/client.key)   # paste the client key, then Ctrl-D
opencode auth login http://127.0.0.1:8787
```

Do that on each machine with an opencode of its own. Nothing is added to its
configuration file, and nothing there has to change later: a server that is
registered and granted to the key appears in opencode, and one that is
revoked, disabled or removed goes away. opencode asks again every ten
minutes, or at once after `opencode reload`.

- **The sign-in runs a command the gateway names.** That is how opencode signs
  in to any address of this kind. The gateway's command is always the same one:
  it prints `$HOMEBASE_CLIENT_KEY` if opencode was started with it, and
  `~/.config/homebase/client.key` otherwise. opencode keeps the key it was
  given, so sign in again after the key is replaced.
- **What is served.** `/.well-known/opencode` needs no key and names no server.
  `/.well-known/opencode/config` needs a client key, of any role, and holds the
  enabled servers that key was granted, without the key itself or any server's
  own address.
- **Addresses are the one opencode signed in to**, so each machine can use the
  address that works from where it is. A proxy in front has to pass `Host` on
  and set `X-Forwarded-Proto`, as Tailscale Serve does.
- **A server granted [in part](#some-tools-of-a-server)** is listed like any
  other. opencode sees all of its tools, and can call only those granted.

This was tried with opencode 2.6.7. Its documentation does not describe the
mechanism, so a later version may change it.

### Some tools of a server

A grant can be for some of a server's tools: `<server>/<tool>`, where `*`
in the tool stands for any run of characters. A key may have several such
grants for one server.

```bash
homebase client grant ci 'notes/search*' notes/read_note
homebase client revoke ci 'notes/search*'    # that grant, as it was written
homebase client revoke ci notes              # everything granted there
homebase client grant ci notes               # the whole server again
```

A key granted a whole server is forwarded as before, unread. For a key
granted some tools, the gateway holds each message the key posts to that
server, up to 1 MiB, reads it, and sends on the same bytes or nothing:

- **A tool call goes on only if the tool's name matches a grant.** A call
  to another tool is answered by the gateway, as a JSON-RPC error to that
  call (`-32602`, the code a server gives for a tool it does not have),
  with status 200 and `x-homebase-error: mcp_tool_not_granted`. A harness
  reads that as one tool failing, where an HTTP error would read as the
  server being down.
- **`resources/read`, `resources/subscribe` and `prompts/get` do not go
  on.** They hand back what the server holds without being tools. They
  are answered the same way, with `-32601` and `mcp_method_not_granted`.
- **Everything else goes on**, the handshake and the listings included.
  The answer to `tools/list` is not filtered: the key sees every tool the
  server offers, and can call only its own.
- **What cannot be judged is refused**, with `invalid_request` and status
  400: a message that says `method`, `params` or the tool's `name` twice,
  a tool call whose parameters are not an object that names the tool, a
  body that is not JSON, and `Mcp-Method` or `Mcp-Name` headers that say
  something other than the message does, since a server may go by them.
  A message over 1 MiB is refused with `body_too_large`, and a compressed
  one, or a request that is not `POST`, `GET` or `DELETE`, with
  `scope_not_enforceable`.

The gateway checks the name a call carries. What a tool does once called
is the server's business, so a tool that runs other tools, or takes a
command as an argument, is as wide as the server makes it. Calls that were
refused never reach the request log; the first is written to the audit log
with the tool's name, and then at most one every ten minutes for each key
and server.

Narrowing a grant to some tools is done at once. Adding a tool, loosening
a pattern, or going back to the whole server lets the key do more with the
server's key, and once a passkey is enrolled it
[waits for approval](#approving-sensitive-changes) as any grant does. A
pattern counts as no wider only when the key already has that pattern, or
when it is a plain name that a pattern the key has already matches.

### Checking and changing a server

```bash
homebase mcp list
homebase mcp show notes
homebase mcp test               # every server, or one by name
homebase mcp update notes --server-url https://mcp.example.com/v2/mcp
homebase mcp disable notes      # and enable
homebase mcp clear-key notes
homebase mcp remove notes       # with its key and every grant of it
```

`homebase mcp test` connects to a server as an MCP client would, in the
current protocol style or the older one, whichever the server speaks, and
says whether it answered, whether it accepted the stored key and how many
tools it offers. `homebase doctor` does the same for every enabled server.
A failure is reported in the gateway's own words and never in the server's;
the gateway's log has the rest.

A stored key is bound to the address it was entered for, as a provider's
is: after a move to another host, port or scheme the gateway refuses to
send it until it is entered again. Once a passkey is enrolled, registering
a server, moving it, replacing its key and granting it to a client key
[wait for approval](#approving-sensitive-changes).

Each forwarded call is a line in the request log (`homebase usage
--requests`), under the server's name: when, which client key, the status,
the size of the answer, and what the call was for, as in `POST tools/call
search`. That is the JSON-RPC method and, for a tool call, the tool's name,
taken from the `Mcp-Method` and `Mcp-Name` request headers when the client
sends them and otherwise read from the message as it passes (up to 1 MiB).
Arguments and results are never kept. These lines are left out of the usage
totals. A call refused because the key was
not granted the server is written to the audit log instead, once in ten
minutes for each client key and server.

The connect and first-byte timeouts work as they do for a provider. The idle
timeout (300 seconds unless set) cuts the answer to a call that goes silent;
a stream the client opens with `GET` to listen for the server's own messages
is silent by design and is left open.

## Terminal interface

```bash
homebase tui
```

A full-screen interface for everything the CLI does, meant for the machine
the gateway runs on, including over SSH. It takes the same `--socket` and
`--url` flags as every other command; with a system service it needs the
same access to the admin socket (`sudo homebase tui`, or membership of the
`homebase` group). From another machine on the tailnet, give it the
gateway's address and a client key with the role `read` (to look) or `admin`
(to change things): `HOMEBASE_TOKEN=<key> homebase --url https://<gateway> tui`.

| View | Shows | Keys |
|---|---|---|
| 1 Providers | each provider, its key state, balance, last check and request count; details, usage and models of the selected one | `a` add, `e` edit, `s` set key, `x` delete key, `space` on/off, `t` test, `T` test all, `m` models, `b` read the balance now, `B` enter a starting balance, `c` client settings, `d` remove |
| 2 Usage | requests, tokens, characters, audio, images and estimated cost by provider and model | `p` today, 24 hours, 7 days or 30 days |
| 3 Client keys | each key, its role, whether it works, and what it may use and reach; for the selected one its expiry and note, its rules for providers and models, and each of its [limits](#limits-on-use) with what is used, what is left and when the count starts again | `a` create (the key is shown once), `e` choose the MCP servers it reaches, `d` remove |
| 4 Activity | requests as they finish (with token counts in a wide window), and changes, since the interface was opened | |
| 5 Audit log | who changed what, with the selected entry in full | |
| 6 Status | version, uptime, addresses, open access, key storage, whether approvals are on | |
| 7 Approvals | changes waiting for a passkey, each with the page to approve it on, and what became of earlier ones | `d` take back a waiting change |
| 8 MCP servers | each [proxied MCP server](#proxying-mcp-servers), its key state, last check and calls; the address, the client keys that reach it and the check of the selected one | `a` add, `e` edit, `s` set key, `x` delete key, `space` on/off, `t` check, `T` check all, `c` client settings, `d` remove |

In the Providers list an estimated balance is marked `~`, an old reading
`old`, and the detail pane spells out where the figure comes from.

In the Client keys view, here and in the desktop window, what a key has
used under its limits is read for the key that is selected, and again within a few seconds of requests
finishing, so the figures move while it is watched. A limit that is used up
says so, and so does one that answers went by without being counted. The
view shows a key's rules, expiry and limits; they are changed with
`homebase client scope`, `enable`, `disable`, `expire`, `limit` and
`unlimit`.

`tab` or `1`-`8` switches view, `?` lists the keys of the view it is
pressed on, `q` quits. In a window too narrow for them the view titles lose
their numbers, which go on working. Changes made
elsewhere (the CLI, another terminal, the API) appear by themselves, because
the interface follows the gateway's event feed.

Once a passkey is enrolled, a change that has to wait for one is not made:
the interface goes to the Approvals view and shows the address to open in a
browser. The tab counts what is waiting, as in `7 Approvals (2)`, and a
change approved or denied elsewhere moves down the list by itself. Nothing
is approved from the terminal.

A provider's or MCP server's key typed or pasted into the key dialog is
never drawn: the dialog shows only how many characters it holds. Removing a
provider, an MCP server, a client key or a stored key asks first, and only
`y` confirms. Enter keys in
a terminal you opened yourself, not in one an agent is driving.

The interface needs a window of at least 70 x 16.

## Desktop window

```bash
homebase-desktop                              # installed with release 0.5.0 or later
cargo run --release -p homebase-desktop       # or from a checkout of this repository
```

On macOS, Homebrew also installs it as `Homebase.app`, which
`open "$(brew --prefix homebase)/Homebase.app"` starts and the Dock can
keep; the release tarballs for macOS hold the same app. On Linux,
`apt install homebase-desktop` adds it to the applications menu.

A window with the views of the terminal interface: providers with their
keys' last characters, balances and checks, usage by provider and model for
a day, a week or a month, client keys with what each may use and reach and
what the selected one has used of its [limits](#limits-on-use), activity as
it happens, the audit log, the gateway's status, the changes waiting for
approval, and the proxied MCP servers. It follows the gateway's event feed,
so it stays current by itself.

It does what the terminal interface does, with a button where that has a
key:

| Where | Buttons |
|---|---|
| Providers | Add a provider (from a template, or by giving its addresses), Check all |
| The selected provider | Check, List its models, Connect a harness, Read balance now or Enter a balance, Store or Replace the key, Delete the key, Enable or Disable, Edit, Remove |
| Client keys | New client key, MCP servers for the selected key, Remove |
| Approvals | Open the approval page, Copy the link, Take back this change |
| MCP servers | Add an MCP server, Check all |
| The selected MCP server | Check, Connect a harness, Store or Replace the key, Delete the key, Enable or Disable, Edit, Remove |

Both interfaces are drawn from the same logic in `crates/app-state`, so
they ask the same questions, refuse the same answers and say the same
things. Some of what that means in the window:

- A button is offered only where it can work. A provider, MCP server or
  client key the config file declares has no buttons that change it, and a
  provider that
  reports its own balance is not offered a place to type one.
- Removing a provider, an MCP server or a client key, deleting a key and
  taking back a change each ask first.
- A provider's or MCP server's key is typed into a box that shows a dot for
  each character.
  The window never displays it and gives nothing to copy from that box.
  While it is being typed the key is in the program's memory, as it is in
  the terminal interface's. The window overwrites its own copies and keeps
  no undo history for that box; the toolkit it is drawn with may leave
  freed copies behind until the program exits.
- A new client key is shown once, with a button that copies it.
- With a passkey enrolled, a change the gateway keeps for approval is not
  made: the window goes to it in Approvals and says so. **Open the approval
  page** opens that page in your browser, where the passkey is asked for as
  always. The window cannot approve anything.
- Escape leaves a dialog and enter in a text box confirms it. A click
  beside a dialog does nothing, so a slip does not throw away what was
  typed.

Started with nothing else to go by, it shows the gateway on this machine.
When there is none it says so and asks for one: the admin socket of a
gateway on this machine, or the address of one elsewhere with a client key.
**Change gateway**, beside the address at the top, asks again at any time,
and so does **Connect to another gateway** when the one it was showing
cannot be reached.

```bash
homebase-desktop                                   # the last gateway, else the one here, else it asks
homebase-desktop --socket /run/homebase/homebase.sock
homebase-desktop --url https://<gateway>           # with the key kept for it, else it asks
HOMEBASE_TOKEN=<key> homebase-desktop --url https://<gateway>
```

What the form does with what it is given:

- It tries the gateway before it leaves the form, and says why it was not
  let in: nothing answered (after 15 seconds at most), the key is not one
  of the gateway's, or the key may only call providers. What was typed
  stays.
- The client key is typed into a box that shows dots, as a provider key is.
  With **Keep the key in this computer's keychain** ticked, a key the
  gateway accepts is kept in the login keychain on macOS and in the Secret
  Service (GNOME Keyring, KWallet) on Linux, under the gateway's address,
  and used the next time. Unticked, a key kept for that address is taken
  away and the key is asked for each time. A key is never written to a
  file.
- The gateway it connected to is remembered in
  `~/Library/Application Support/homebase-desktop/gateway.json` on macOS
  and `~/.config/homebase-desktop/gateway.json` on Linux: the socket's path
  or the address, and whether the key is kept. Delete the file to forget
  it. A gateway named on the command line or in `HOMEBASE_SOCKET` or
  `HOMEBASE_URL` comes before it.
- An address that starts with `http://` and is not this machine gets a
  warning that the key crosses the network unencrypted unless something
  else protects the connection, as a tailnet does. It is your call; the
  form does not refuse it.
- On a machine without a working keychain the key cannot be kept; the form
  says so, and connects once the box is unticked.

It reads no config file, so a gateway whose socket is somewhere unusual has
to be named once, in the form or with `--socket`. With a system service it
needs the same access to the admin socket as every other command. At an
address, the client key's role decides what the gateway lets the window do:
`read` to look, `operate` to check and switch providers too, `admin` for
everything. The buttons are all there whatever the role; what the gateway
refuses is said at the bottom of the window.

What to know before relying on it:

- The Mac app is signed ad hoc and not notarized: no Apple developer
  account stands behind it. A copy that Homebrew installed, or that `tar`
  unpacked in a terminal, opens normally. One that came through a browser
  and Finder may be stopped by Gatekeeper until you allow it in System
  Settings, under Privacy & Security.
- A key kept in the macOS keychain belongs to the exact program that put it
  there. Every release, and every build from source, is a different program
  to macOS, so after an upgrade it may ask for your login password before
  it hands the key over; the form waits for that.
- On Linux the window needs X11 or Wayland and OpenGL; the Debian package
  depends on the libraries for both. It was run under X11 with software
  rendering on Ubuntu 24.04 (arm64), installed from its package, and
  clicked and typed through there: the connect form, a check, switching a
  provider off, the add dialog. It has not been run under Wayland, and not
  on a Linux desktop a person sits at.
- Keeping a key was tried with a made-up key against the real macOS
  keychain and against GNOME Keyring on Ubuntu, not against KWallet. A
  Linux session without a keyring service cannot keep one, and the form
  says so.
- The automated tests drive the program's own window code against a
  running gateway without a window on a screen: they click and type through
  the tree a screen reader gets, with a stand-in for the keychain. On
  macOS the packaged app was opened and stayed up, but nobody has yet
  clicked through the window there.

## Who may call it

| Caller | Inference | Proxied MCP servers | Admin API and the gateway's MCP server |
|---|---|---|---|
| Loopback, while no client key exists | allowed without a key | refused | refused |
| Any address, with a client key | allowed | the servers the key was granted | by the key's role |
| Non-loopback listener, while no client key exists | refused | refused | refused |
| The admin socket (local file, mode 0660) | not served there | not served there | full access |

Client keys have a role: `inference` (proxy only), `read` (also view the
registry), `operate` (also test, enable and disable providers) or `admin`
(everything). Creating the first client key ends keyless access. Which
[proxied MCP servers](#proxying-mcp-servers) a key reaches is a separate
list, set by an administrator, and no role includes any.

A caller can ask for less than its key allows by sending
`x-homebase-role: read` (or `operate`). The header can lower a role and
never raise one.

### Limiting a key

A new client key may send inference to every provider and model. An
administrator can name what it may use instead, change that at any time,
and stop the key without removing it:

```bash
homebase client add ci --allow openai/gpt-5*,local --expires 90d --note "build machine"
homebase client show ci                      # rules, state, expiry, last use
homebase client scope ci --add anthropic/claude-haiku-* --remove local
homebase client scope ci --add all           # everything again
homebase client disable ci                   # refused until: homebase client enable ci
homebase client expire ci 2027-06-30         # or 12h, 30d, never
homebase client note ci "moved to the new runner"
```

A rule is a provider, which gives every model there, or
`<provider>/<model>`, where `*` in the model stands for any run of
characters. `all` is every provider and model, including providers added
later. A key reaches only what a rule names, and a key with no rules
reaches nothing. Rules are about inference: a key's role and the
[proxied MCP servers](#proxying-mcp-servers) it reaches are set separately.
A change takes effect on the next request and is written to the audit log.
What is already under way is not interrupted: a stream or a WebSocket
session that began before a key was switched off runs to its end, and so
does a browser session on the status page that was signed in with a link
the key asked for, which only reads and ends within twelve hours.

#### A new secret for a key

A key that has leaked, or is simply old, is given a new secret. The key
stays the same key: its name, role, rules, expiry, note, limits and what
has been counted under them, the MCP servers it reaches and its usage
history. Only what a client sends changes.

```bash
homebase client rotate ci                    # the new key, printed once; the old one stops now
homebase client rotate ci --keep-old 24h     # the old one works for a day more: 30m, 24h, 7d
homebase client show ci                      # when it was rotated, and whether the old one is still used
homebase client rotate ci --end-old          # stop the old one before its time
```

- **Without `--keep-old`** the secret the key had is refused from the next
  request on, as an unknown key. This is the one for a leak.
- **With `--keep-old`** both secrets are the key until the time is up, at
  most 30 days, so clients can be moved one at a time. Requests made with
  either count as the same key's, under the same limits.
  `homebase client show` gives the first characters of the old secret, when
  it stops, and when it was last presented, to within a few seconds, so you
  can see when nothing uses it any more.
- **Only one earlier secret is kept.** Rotating again while an old one
  still works stops that one, and keeps the secret just replaced only if
  `--keep-old` is given again.
- **A key that is switched off or has expired** can be rotated, and stays
  off or expired.
- **A key declared in the config file** has its secret there, and is
  changed there.

A rotation is written to the audit log. The new key is shown once and kept
only as a hash, like the first. Rotating an `admin` key
[waits for a passkey](#approving-sensitive-changes) once one is enrolled,
and the new key is then shown on the approval page: a new secret for an
administrator's key is a new way in as an administrator. Whoever holds a
key cannot rotate it without the `admin` role.

A key given a whole provider is checked by the address alone, and its
requests pass through unread as every request always has. A key given only
some of a provider's models is different: the model is in the body, so the
gateway reads each request that key sends to that provider before
forwarding it. For those requests:

- The body is held in memory, up to 64 MiB, and then sent on as the same
  bytes. Responses stream as they do everywhere else.
- The request must name exactly one model, as the top-level `model` of a
  JSON body or the `model` field of a multipart form, and that model must be
  allowed. A top-level `models` list, which some providers read as models to
  fall back on, is held to the same rules.
- What the gateway cannot judge it refuses: a compressed request body, a
  body of any other kind, a provider's custom (raw) API, a WebSocket
  session at an address other than the two below, and any request that
  names no model, such as a batch. Listing the provider's models, and
  fetching or cancelling a stored response, are let through.

#### WebSocket sessions

Over a WebSocket the model is named by the client as the session goes, so
for such a key the gateway reads what the client sends in the session too.
Each message is held until it is whole (up to 64 MiB), read, and sent on as
the same bytes; what the provider sends back is relayed as ever. Two kinds
of session can be read, on the OpenAI format:

- **Realtime** (`/v1/realtime?model=...`). The address has to name the
  session's model, once and plainly, and the key has to be allowed it. In
  the session, every string under a member called `model`, anywhere in a
  message, has to be an allowed model as well. That is where a client names
  the model that transcribes what the session hears, so a key that is to
  use transcription needs that model too.
- **Responses** (`/v1/responses` as a WebSocket). Every message asks for a
  response, and is held to the rule a request to that address is: exactly
  one top-level `model`, which is allowed. A message that leaves the model
  to an earlier response or a stored prompt is not sent.

A message that breaks the rule ends the session, and nothing of it reaches
the provider. The client is sent an `error` event in the API's own shape,
with the name of the refusal as its `code`, and the session is closed with
status 1008 and that name as the reason (1009 for a message that is too
large). A message that is not text, or not a JSON object, ends it the same
way. So that messages arrive as they were written, the gateway does not
pass on the client's offer to compress them (`permessage-deflate`) for
these sessions; a session of any other key is relayed unread, offer and
all.

| Refused with | Status | Meaning |
|---|---|---|
| `client_key_disabled`, `client_key_expired` | 401 | the key was switched off, or its expiry has passed |
| `provider_not_granted` | 403 | no rule names this provider; a provider that does not exist reads the same to such a key |
| `model_not_granted` | 403 | the provider is allowed, this model is not |
| `model_not_named` | 403 | the request names no model, or more than one, where the gateway can read it |
| `scope_not_enforceable` | 403 | the model cannot be known for a request, or a WebSocket session, of this kind |
| `limit_not_enforceable` | 403 | what the request uses cannot be read, and a limit on tokens or cost covers it |
| `usage_not_requested` | 400 | a streamed request that would not say what it used, under such a limit |
| `rate_limited`, `limit_reached` | 429 | a limit is used up; `Retry-After` says for how long |
| `body_too_large` | 413 | the body is larger than the gateway will read |

The gateway checks the name a request carries. A provider that lets a
request reach another model by some other means (a stored prompt, a saved
assistant, a router's own settings) is outside what the gateway can see, so
give a key a whole provider only where every model there is acceptable.
A refusal for a provider or a model is written to the audit log, at most
once every ten minutes for each key and provider. A key declared in the
configuration file takes its rules from `allow` there.

### Limits on use

A key can be held to so many requests, so many tokens or so much money in a
period. The periods are fixed and in UTC: the minute, the hour, the day
from midnight, the calendar month. A short period gives a rate, a long one
a budget.

```bash
homebase client limit ci --requests 60 --per minute
homebase client limit ci --tokens 2000000 --per day --for openai
homebase client limit ci --cost 50 --per month              # --currency USD
homebase client limit ci --cost 5 --per day --for 'openai/gpt-5*'
homebase client limits ci                    # used, left, when each starts again
homebase client unlimit ci tokens --per day --for openai    # or --all
```

`--for` takes a rule as `homebase client scope` does: a provider, or
`<provider>/<model>`; without it a limit covers everything. A key may have
several limits, and a request has to pass every one that covers it. Setting
a limit the key already has changes its amount and keeps what was counted;
a limit that is removed and set again starts from nothing. Limits are about
inference: calls to proxied MCP servers are not counted.

| Limit on | Counts | Counted |
|---|---|---|
| `--requests` | requests the gateway lets through | when a request is let through, so the limit is exact |
| `--tokens` | input, output and cache tokens, summed | when an answer ends |
| `--cost` | the provider's own figure for a request where it gives one, and otherwise the [prices set for the provider](#what-it-cost) | when an answer ends |

A key that has used up a limit is refused with status 429 and a
`Retry-After` header that says how many seconds are left in the period. The
refusal is named `rate_limited` for a limit by the minute or the hour, and
`limit_reached` for one by the day or the month.

Tokens and money are known only when an answer ends, so a key that reaches
such a limit is refused from its next request on, and the requests it had
under way finish and are counted. It can therefore pass the limit by as
much as those requests use. A limit on requests by the minute, on the same
key, bounds that.

A limit can only count what the gateway can read, and it refuses rather
than lose count:

- **A limit on tokens or cost** makes the gateway read the key's requests
  to Chat Completions (and the older Completions), which report what a
  streamed answer used only when asked. A streamed request without
  `"stream_options": {"include_usage": true}` is refused with
  `usage_not_requested`, status 400. Other requests of the key are not
  read. On a provider's custom (raw) API the gateway reads no usage at all,
  so the key is refused there with `limit_not_enforceable`; a limit on
  requests works anywhere.
- **A limit for some models** (`--for <provider>/<model>`) makes the gateway
  read every request the key sends to that provider, to find the model,
  as for a key that [may use only some models](#limiting-a-key): a request
  there has to name its model, and so does a
  [WebSocket session](#websocket-sessions).
- **A WebSocket session** is checked when it opens, and what it used is
  counted when it closes, so a long session can pass a limit on tokens or
  cost by all that it uses. It is one request. Where the gateway reads the
  session, for a key whose model matters, it does better: what each model
  used is counted under the limits on that model, and in a Responses
  session each message is a request, checked and counted as it is read
  (opening the session is not one more). A message that finds a limit
  used up ends the session with `rate_limited` or `limit_reached`.
- **An answer that could not be counted** (it carried no usage the gateway
  could read, or nothing prices it in the limit's currency) has already
  been given. `homebase client limits` shows how many there were in the
  period, under NOT COUNTED, so that a limit which is not seeing a key's
  use does not read as one that is holding it. A limit on cost is only as
  good as the prices: set them for the models the key may use.
  `homebase doctor` warns of each provider and model that a key's limit on
  cost covers and that has no price in the limit's currency.

What is counted is kept by the gateway apart from the request log, and
written to the database every second, so a limit holds across a restart
and does not depend on how long the log is kept. Changing a price changes
what later requests are counted as, not what a limit has counted already.
Reaching a limit is written to the audit log, at most once every ten
minutes for each limit. A key declared in the configuration file takes its
limits from `[[clients.limits]]` there.

The admin socket is how the CLI reaches a gateway on the same machine.
Whoever can open that file is an administrator, so never forward it to a
network.

Two pages under `/ui` are served to anyone who can reach the listener,
without a key: the page that approves one change, and the page that enrols
one passkey. Each is reached by a link that cannot be guessed, and the first
does nothing without a passkey.

## Approving sensitive changes

A client key, the admin socket and a tailnet identity all say which machine
or account is asking. An agent running there passes every one of them. A
passkey that checks your fingerprint, face or PIN is proof that a person was
present, so the changes that could hand a key to someone else, lock you out
or make a new administrator can be made to wait for one.

Approvals are off until a passkey is enrolled. Enrol the first on the
machine the gateway runs on:

```bash
homebase passkey add phone --at https://gateway.example.ts.net
```

It prints a link that works once, for fifteen minutes. Open it on the device
the passkey will live on. `--at` is the address you open the gateway at in a
browser, and the passkeys belong to it from then on: browsers only use
passkeys over HTTPS with a name, such as the one `homebase tailnet setup`
gives the gateway, or on `http://localhost:<port>` on the machine itself.
Without `--at` the gateway's public URL is used. The first passkey cannot be
asked for with a client key over the network, whatever its role.

From then on these wait, whoever asks: the command line, the terminal
interface, the admin API, the admin socket or an agent over MCP.

| Waits for a passkey | Applied at once |
|---|---|
| A provider with addresses of its own, rather than a built-in template's | A provider from a built-in template |
| A change that sends a provider's requests, or its balance check, to an address it did not use before | Switching a provider on or off, timeouts, prices, paths on the same address |
| Replacing or deleting a provider key | Entering a provider's first key |
| Removing a provider | Starting balances |
| Creating a client key with the `admin` role, or giving one a new secret | Client keys with any other role, their new secrets, removing a client key, and stopping the secret a key had before it was rotated |
| Registering a proxied MCP server, or moving one to another host, port or scheme | Switching one on or off, its timeouts, how its key is sent |
| Replacing or deleting an MCP server's key, and removing the server | Entering an MCP server's first key |
| Granting an MCP server to a client key, or more of its tools | Taking a grant away, or narrowing one to some tools |
| Enrolling or removing a passkey | The address clients are told to use |

A change that waits is not made. The command line prints what was asked for
and the page to approve it on, and exits with status 3; the terminal
interface shows the same in its Approvals view; the admin API answers `202`
with the same; an agent is told it is not done and to tell you. The page shows what would change, who asked and when. Approving asks
for the passkey; the gateway checks the answer itself, for that one change,
and only then makes it. A new `admin` client key is shown on that page, once,
to whoever approved it. A change nobody approves in a day is given up.

```bash
homebase pending list            # what is waiting, and where to approve it
homebase pending withdraw <id>   # take one back
homebase passkey list
homebase passkey add laptop      # waits for an existing passkey, then gives a link
homebase passkey remove phone    # waits too; removing the last turns approvals off
homebase passkey reset           # every passkey is lost: remove them all
```

Enrol a second passkey on another device. If every passkey is lost, nothing
that waits can be approved, a passkey's own removal included. The way back
is `homebase passkey reset`, on the machine the gateway runs on:

```bash
sudo homebase passkey reset      # a system install on Linux
homebase passkey reset           # a gateway that runs as you
```

It does not ask the gateway, which could only answer that the change has to
wait. It writes to the gateway's database, so it works for whoever may write
that file and for nobody else: not for a client key, and not for a program
that can only open the admin socket. It removes every passkey, gives up the
changes that were waiting, and leaves a line in the audit log. The gateway
need not be stopped. Approvals are off afterwards, until a passkey is
enrolled again, at the old address or a new one. It asks before doing
anything; `--yes` skips the question, and `--state-dir` names the folder
when the gateway keeps its state somewhere unusual.

What this does and does not protect:

- It stops a program that holds an `admin` key, or can open the admin
  socket, from making these changes alone. It does not stop the changes in
  the right-hand column: such a program can still switch providers off or
  create a client key that spends money.
- It does not stop a program that can write the database, which is also
  what `homebase passkey reset` takes. On a Linux system install that is
  root or the `homebase` user. On an install that runs as you, a program
  running as you can do it.
- A passkey answers only to the address it was enrolled at, so a page
  somewhere else cannot obtain an approval, and an answer cannot be used for
  another change or a second time.
- The tests drive these pages with a passkey implemented in software. With
  a real passkey it has been tried once, on a Mac at `http://localhost`:
  enrolling, then approving a moved address, a replaced key and an `admin`
  client key. It has not yet been tried from a phone, or at a tailnet
  HTTPS address.
- `homebase passkey reset` is tested against a running gateway's database
  as the user who owns it. Running it with `sudo` on a system install has
  not been tried.

## Status page

`/ui/` on the gateway's address shows, in a browser, what `homebase status`,
`balance` and `usage` show at a terminal: each provider with its key's last
characters, balance and the last 24 hours of use, each
[proxied MCP server](#proxying-mcp-servers) with its address, the state of
its key and the client keys that reach it, the changes waiting for approval
with a link to approve each, and the gateway's own settings. It
reloads every half minute while it is in view.

The page never takes a client key. A browser is signed in one of two ways:

- **With a passkey** enrolled for approvals, at the address it was enrolled
  at. This is the way to open the page from a phone.
- **With a link** from the machine the gateway runs on:

  ```bash
  homebase web                     # prints a link; add --at https://... to name the address
  ```

  The link works once, for fifteen minutes, and whoever opens it first is
  the one signed in. Asking for one takes the `read` role.

Either way the browser stays signed in for twelve hours, or until you sign
out, the gateway restarts, or (for a passkey) that passkey is removed. A
signed-in browser reads; it cannot change a provider, a client key or a
setting, and it does not see a key. Approving a change still asks for the
passkey each time.

### Entering a key in a browser

A provider's key can be typed into a page instead of a terminal, which is
how to enter one from a phone:

```bash
homebase provider key-page deepseek   # prints a link, for an `admin` caller
```

A browser signed in with a passkey gets the same page from the **Enter key**
or **Replace key** button beside each provider; one signed in with a link
does not. The page names the provider and the addresses its key will be sent
to, and has one field. The key goes from the page to the gateway and is
sealed there, by the same rule as `provider set-key`: a first key is stored
at once, and one that replaces another waits for a passkey when approvals
are on. The link works for one key, within fifteen minutes.

What to know before relying on these pages:

- Links are only made for an HTTPS address or for this machine
  (`http://localhost`, `127.0.0.1`), because the link and the session cookie
  would otherwise cross the network in the clear. `homebase web --at
  http://10.0.0.5:8787` is refused.
- A link is the whole permission. Anyone who obtains a key-page link in its
  fifteen minutes can enter a key for that provider. They cannot read the
  one that is there or change where it is sent; with no passkey enrolled
  they can replace it.
- Anyone who can reach the gateway can see the sign-in page, and from it
  whether a passkey is enrolled. Nothing else is shown before signing in.
- Sessions and unused links are kept in memory, so a restart signs every
  browser out. At most 32 browsers are signed in at once; the oldest gives
  way.
- A provider declared in the configuration file takes its key from there,
  and has no key page.
- The tests drive these pages as a browser would, with a passkey
  implemented in software. In a real browser they have been tried on a Mac
  at `http://localhost`, with a link and with a simulated passkey: signing
  in, entering a first key, and replacing it through an approval. Signing
  in with a real passkey, from a phone, or at a tailnet HTTPS address has
  not been tried.

## Where keys live

Provider keys are sealed with AES-256-GCM under a master key and stored in the
registry database. The master key comes from, in order:

1. [a key in AWS KMS](#a-key-in-aws-kms), when `HOMEBASE_MASTER_KEY_KMS_KEY`
   names one;
2. a systemd credential (`homebase service install` sets this up, encrypted
   with the TPM or the host key where systemd 250 or later is present);
3. the file named by `HOMEBASE_MASTER_KEY_FILE`;
4. `master.key` in the state directory, created on first start with mode 0600.

The last option keeps the master key beside the database it protects. That
stops a key from being read through the API or out of a database copy alone,
but not from a backup that holds both files.

### A key in AWS KMS

```bash
HOMEBASE_MASTER_KEY_KMS_KEY=alias/homebase   # a key id, an alias or an ARN
```

With this set, the master key is nowhere on disk. The state directory holds
`master.key.kms`, the master key as KMS wrapped it, which only KMS can turn
back and only for a caller the KMS key's policy allows. Each start is one
call to KMS, which CloudTrail records, and a start that KMS refuses is no
start: the gateway says who refused and why, and exits.

- **A new gateway** asks KMS to make the key (`GenerateDataKey`), uses it,
  and keeps only the wrapped form.
- **A gateway that has a master key** keeps it, since what is stored was
  sealed under it: KMS wraps the one it has (`Encrypt`). The copy it had is
  left where it was, and the log and `homebase doctor` say so, and how to
  remove it, until it is removed. Remove it once the gateway has started
  without complaint: for a key file that is deleting the file, and for a
  service it is [a command](#removing-the-services-own-copy).
- **Every later start** asks KMS to unwrap it (`Decrypt`), naming the KMS
  key, so a file wrapped under another key is refused.

Credentials and the region come from where the AWS SDK finds them: the role
of the instance, of an ECS task or of an EKS pod, the environment, or a
profile. The gateway stores none. A key named by its ARN is asked for in the
ARN's region; otherwise set `AWS_REGION`. Every call carries the encryption
context `homebase=master-key`, so the role needs no more than this:

```json
{
  "Effect": "Allow",
  "Action": ["kms:Decrypt", "kms:GenerateDataKey", "kms:Encrypt"],
  "Resource": "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
  "Condition": {
    "StringEquals": { "kms:EncryptionContext:homebase": "master-key" }
  }
}
```

`GenerateDataKey` is used by the first start of a new gateway and `Encrypt`
by the first start of one that had a key; after that `Decrypt` is enough.
To recover the provider keys elsewhere you need the database, the wrapped
file and the use of the KMS key: back up the first two together, and keep
the KMS key from being deleted.

In a container the setting is an environment variable. For a gateway
installed as a service it goes in the unit's environment (`sudo systemctl
edit homebase`, then `Environment=HOMEBASE_MASTER_KEY_KMS_KEY=...` under
`[Service]`).

#### Removing the service's own copy

A service installed with `homebase service install` was given its master key
as a systemd credential, which the unit names. Deleting that file by hand
leaves a unit that systemd will not start. Once the service has been
restarted with the KMS key set:

```bash
sudo homebase service remove-key --dry-run   # show every step, change nothing
sudo homebase service remove-key
```

It takes the credential out of the unit, restarts the service, and deletes
the copy only after the service has started without it. It refuses unless
the wrapped key is there and the running gateway says its master key came
from KMS, since the copy is otherwise the only way to what is stored. If the
service does not start, the unit is put back as it was and the copy stays.

The command comes with 0.9.0. From then on the key is
only in `/var/lib/homebase/master.key.kms`, and
`homebase service install`, run again for an upgrade, makes no new key and
names no credential. The master key itself does not change, so one written
down when the service was installed still reads the stored keys.

This has been run end to end against a stand-in that speaks KMS's protocol
and checks how each call is signed, with the real AWS SDK in the gateway.
Under the systemd unit it has been run in an Ubuntu 24.04 virtual machine
(systemd 255) against a simpler stand-in: wrapping the key a service had,
unwrapping it at later starts, removing the service's copy, a removal that
fails because KMS refuses, and installing again afterwards. It has not yet
been run against AWS itself. The SDK adds about 8 MB to the binary.

A stored key is bound to the addresses it was entered for. If a provider's
base URL is later changed to a different host, port or scheme, the gateway
refuses to send the key there until the key is entered again. Changing where a
provider points therefore cannot be used to capture its key.

The key of a proxied MCP server is sealed and bound to its address in the
same way.

Client keys are stored as SHA-256 hashes and shown once, when created.

### No key at all: Amazon Bedrock

A provider can sign each request in place of sending a stored key. The one
way of signing there is, `aws-sigv4`, is AWS Signature Version 4 with the
credentials the AWS SDK finds where the gateway runs: the role of an
instance, of an ECS task or of an EKS pod, the environment, or a profile.
The gateway stores none of them, and `provider set-key` is refused for such
a provider.

```bash
homebase provider add bedrock --template bedrock --aws-region eu-west-1
homebase provider test bedrock
```

The template registers the two formats Bedrock's runtime serves that the
gateway already routes, at `us-east-1` unless a Region is given:

| Format | Clients point at | Model named as |
|---|---|---|
| OpenAI Chat Completions and Responses | `http://127.0.0.1:8787/bedrock/v1` | `openai.gpt-oss-120b-1:0` and the like |
| Anthropic Messages | `http://127.0.0.1:8787/bedrock` | `us.anthropic.claude-sonnet-5` and the like |

Clients sign in to the gateway with their client key as for any provider,
and scope, limits and metering apply as for any provider. What differs:

- **Every request to it is held in memory before it is sent.** The
  signature covers a hash of the body, so the first byte cannot go until
  the last has come. The limit is 64 MiB a request, and a larger one is
  answered 413 by the gateway. The bytes sent are the bytes received.
- **A request is signed only for an address at AWS** (`*.amazonaws.com`,
  `*.api.aws`, `*.amazonaws.com.cn`) or on the machine itself, and over
  `https` unless it is the machine itself. The role's session token travels
  in a header of every signed request, so it goes nowhere else.
- **One provider is one Region**, read from its address. For two Regions,
  register two providers. `aws_region` and `aws_service` say them outright
  where the address does not, as with an endpoint of your own.
- **It lends what the role may do** to every client key that may reach the
  provider. With a passkey enrolled, adding such a provider or turning
  signing on waits for approval, and `homebase doctor` names each one.
- **AWS's refusals reach the client as AWS wrote them.** One that says
  access is denied names the role, and with it the account number.
- **There is no model listing.** Bedrock's runtime has none, so `provider
  models bedrock` and the list at `/v1/models` show nothing for it.

The role needs `bedrock:InvokeModel`, and
`bedrock:InvokeModelWithResponseStream` for streamed answers:

```json
{
  "Effect": "Allow",
  "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
  "Resource": [
    "arn:aws:bedrock:*::foundation-model/*",
    "arn:aws:bedrock:*:111122223333:inference-profile/*"
  ]
}
```

Narrowing `Resource` to particular models limits every client key at once,
whatever the gateway's own rules allow. In a config file:

```toml
[providers.bedrock]
sign = "aws-sigv4"

[providers.bedrock.openai]
base_url = "https://bedrock-runtime.us-east-1.amazonaws.com/openai/v1"

[providers.bedrock.anthropic]
base_url = "https://bedrock-runtime.us-east-1.amazonaws.com/anthropic"
```

Bedrock's own format (`/model/<id>/invoke` and `converse`, which Claude
Code's Bedrock mode and the AWS SDKs speak) can be reached through a `raw`
surface on the same address, signed the same way. Nothing is counted there
and a key limited to some models is refused it, as on any `raw` surface.

**None of this has been run against AWS.** The signing is that of AWS's
own SDK, and matches the example AWS publishes. The tests drive the real
program against a stand-in that works every signature out again by hand,
from the request as it arrived, and refuses what does not match. What only
a request to Bedrock can show is still open: that Bedrock takes a signature
on the Anthropic Messages route, that its answers report usage in the shapes
the gateway reads, how AWS reads a path with `:` or `/` in a model id, and
what `provider test` gets back from an endpoint with no model listing.

## Running as a service

```bash
homebase service install --dry-run     # show every step, change nothing
sudo homebase service install          # Linux: systemd unit, starts at boot
homebase service install               # macOS: LaunchAgent, starts at login
sudo homebase service install --system # macOS: LaunchDaemon, starts at boot
homebase doctor                        # check the installation
```

On Linux this creates a `homebase` system user, generates the master key and
installs a sandboxed unit
([`packaging/systemd/homebase.service`](packaging/systemd/homebase.service)).
A binary installed with apt is run where it is, `/usr/bin/homebase`, so
`apt upgrade` restarts the service on the new version; any other copy is
first copied to `/usr/local/bin`, and upgrading means running
`sudo homebase service install` again with the new binary. The same goes for
macOS after a `brew upgrade`.
The master key is printed once so it can be written down: without it the
stored provider keys cannot be recovered on another machine. To let your own
account use the CLI without `sudo`, add it to the `homebase` group.

`homebase service uninstall` removes the service and leaves the registry and
keys in place. So does `apt remove homebase`; `apt purge homebase` also
deletes the registry, the config and the master key.

Checked in an Ubuntu 24.04 virtual machine (systemd 255, arm64): the service
starts on its own after a reboot with its providers and keys intact, a frozen
process is killed and restarted by the watchdog after 30 seconds, and
`systemd-analyze security homebase.service` reports an exposure level of
**1.3 (OK)**. That machine had no TPM, so the master key was sealed with the
host key only.

On macOS the login service (LaunchAgent) has been installed on one Mac:
upgrading in place restarts it onto the new binary, and a killed process is
restarted by launchd within a few seconds. A start at login after a real
reboot, and the boot-time `--system` variant, have not been exercised.

## Reaching it from your tailnet

The gateway listens on loopback. To use it from other machines on a
[Tailscale](https://tailscale.com) network, let Tailscale Serve terminate
HTTPS on the machine's tailnet name and forward to it:

```bash
homebase client add laptop        # a key for the machine that will call in
sudo homebase tailnet setup       # add --dry-run to see the one command it runs
homebase tailnet status
```

`setup` runs `tailscale serve --bg --https=<port> http://127.0.0.1:<port>`
(the gateway's own port unless `--https-port` says otherwise), records the
resulting `https://<machine>.<tailnet>.ts.net:<port>` address so that
`homebase connect` prints it, and checks that it answers. `homebase tailnet
remove` undoes it. It refuses to proceed when:

- no client key exists, because Serve delivers tailnet requests to the
  gateway from loopback;
- Tailscale is older than 1.104.4, which fixed several Serve security bugs;
- the port already serves something else, or is published with Funnel;
- the tailnet has no HTTPS certificates, or the gateway is not on loopback.

Independently of that, the gateway never applies its keyless loopback
allowance to a request that carries reverse-proxy headers (`X-Forwarded-*`,
`Forwarded`, `Tailscale-*`), refuses Funnel traffic outright, and removes
those headers, including your Tailscale login, before forwarding to a provider.

## In a container

[`Dockerfile`](Dockerfile) builds an image with the `homebase` binary and
nothing else: no shell, no package manager, and a user that is not root.
Releases push it for amd64 and arm64 as `ghcr.io/tjameswilliams/homebase`.

```bash
docker build -t homebase .
docker run -d --name homebase -p 8787:8787 \
  -v homebase:/var/lib/homebase --stop-timeout 130 homebase
docker exec homebase homebase client add laptop    # then use it as anywhere
docker exec homebase homebase doctor
```

- **Administration** is `docker exec <container> homebase ...`, which
  reaches the admin socket inside the container, or `homebase --url` from
  elsewhere with a client key of the `admin` role.
- **Listening.** The container serves `0.0.0.0:8787`. A gateway that
  listens beyond loopback refuses every inference request until a client
  key exists, so a new container is closed, not open.
- **State** is `/var/lib/homebase`: the database and, unless
  [a KMS key is named](#a-key-in-aws-kms), the master key. It must be a
  volume on a local disk. The database is SQLite in write-ahead mode, which
  does not work on a network filesystem, and it is one database for one
  process: run one container on it.
- **Stopping.** The gateway lets streams under way finish for up to two
  minutes, so give it that long to stop.
- **The log** is [JSON](#the-log-as-json) on stderr. Other settings come
  from the environment (`HOMEBASE_MASTER_KEY_KMS_KEY`, `HOMEBASE_LOG`) or
  from a config file mounted in and named by `HOMEBASE_CONFIG`.

On AWS that means an EC2 instance, or ECS on EC2, with the state on an EBS
volume and snapshots for backup; not Fargate with EFS. In front of it, an
Application Load Balancer or Tailscale provides TLS:

- Raise the load balancer's idle timeout from its 60 seconds: the gateway
  allows a provider 300 seconds to start answering and 300 seconds of
  silence in a stream.
- Use `/healthz` as the health check, and list the load balancer's subnets
  in [`trusted_proxies`](#where-a-request-came-from) so that the request
  log names the sender and not the load balancer.
- Give the instance or task a role that may use the KMS key, and
  [Bedrock](#no-key-at-all-amazon-bedrock) if it is a provider. Under Docker on
  a plain EC2 instance the container reaches the instance's role only if the
  instance metadata hop limit is 2; an ECS task gets its own role without
  that.

The image has been built and run in a Linux virtual machine. It has not
been run on AWS, and nothing here has been tested behind a load balancer.

## Watching it

For a gateway that someone other than its owner has to keep an eye on: a log
a collector can read, figures a monitoring system can collect, and the
address behind each request.

### The log as JSON

The gateway writes its log to stderr, as lines of words. With
`log_format = "json"` in the config file, `HOMEBASE_LOG_FORMAT=json` in its
environment or `homebase serve --log-format json` (the last wins, then the
environment), each line is one JSON object, with what it says under names of
its own:

```json
{"timestamp":"2026-12-28T04:23:42.268354Z","level":"INFO","message":"request finished","provider":"openai","surface":"openai","client":"ci","remote":"100.64.0.7","method":"POST","path":"/v1/chat/completions","status":200,"bytes":157,"ms":812,"completed":true,"model":"gpt-5","input_tokens":12,"output_tokens":5,"target":"homebase::ledger"}
```

`request finished` is the line to build on: one for each request sent on,
written when its answer has ended, with everything the request log records
and, where prices are set, `cost` and `currency`. A request the gateway
answered itself (a key it did not know, a provider the key may not reach, a
limit used up) is the line `answered without a provider`, with the `kind` of
answer, its `status`, the first part of the address asked for and the
address it came from. Neither line ever holds a prompt, an answer or a key.
A gateway that cannot start says so in the same format, as one line with the
level `ERROR`. `HOMEBASE_LOG` sets how much is written, as before (`info` by
default; `debug`, or `homebase=debug` and the like).

### Figures for a monitoring system

`GET /api/v1/metrics` answers in the Prometheus text format. It is part of
the admin API, so it is never open: a collector on the network sends a
client key with the `read` role as a bearer token, and on the gateway's own
machine `homebase metrics` prints the page through the admin socket.

```bash
homebase client add prometheus --role read
```

```yaml
scrape_configs:
  - job_name: homebase
    metrics_path: /api/v1/metrics
    authorization:
      credentials_file: /etc/prometheus/homebase.key
    static_configs:
      - targets: ["gateway.example.ts.net:8787"]
```

| Figure | What it counts |
|---|---|
| `homebase_requests_total{provider,surface,client,status}` | requests sent on that have ended, by the status the client was given. A call to a proxied MCP server has the surface `mcp` and the server's name as `provider` |
| `homebase_requests_cut_short_total{provider,surface,client}` | of those, the ones whose answer did not arrive whole |
| `homebase_requests_open` | requests sent on that have not ended, sessions included |
| `homebase_request_duration_seconds{provider,surface}` | a histogram of how long requests took, to the last byte; a session counts for as long as it was open |
| `homebase_response_bytes_total{provider,surface,client}` | bytes of answers passed back |
| `homebase_tokens_total{provider,client,model,kind}` | tokens the answers reported; `kind` is `input`, `output`, `cache_read` or `cache_write`, which never overlap |
| `homebase_cost_total{provider,client,model,currency}` | what requests cost, by the provider's own figure or the [prices set for it](#what-it-cost) |
| `homebase_own_answers_total{kind,status}` | answers the gateway gave itself on the network listener: `invalid_client_key`, `provider_not_granted`, `model_not_granted`, `rate_limited`, `upstream_unreachable` and the rest |
| `homebase_limit_amount`, `homebase_limit_used`, `homebase_limit_uncounted` `{client,rule,metric,period,currency}` | each [limit](#limits-on-use) on a client key, what is counted under it in its current period, and the answers that could not be counted |
| `homebase_request_log_left_out_total` | finished requests the request log had no room for |
| `homebase_build_info{version}`, `homebase_start_time_seconds` | the version, and when the gateway started |

The counters are kept in memory and start from nothing when the gateway
does, as a collector expects. Totals that outlast a restart are in the
request log, behind `homebase usage`. The limit figures are the exception:
they are the counts the limits themselves are kept by, which are stored. A
client key's name is a label, so the page says which keys exist and how much
each uses; that is why it asks for a key itself. A provider names the model
in its answer; beyond 2,000 models a counter puts the rest under `other`.

### Where a request came from

The request log, the log lines above and `homebase usage --requests` (the
`FROM` column) give the address each request came from. That is the other
end of the connection. Behind a reverse proxy the other end is the proxy,
and the sender is whoever the proxy names in `X-Forwarded-For`, so the
gateway has to be told which proxies to believe:

```toml
trusted_proxies = ["10.0.0.0/16"]   # the load balancer's subnets
```

- This machine is always believed, because that is where Tailscale Serve
  and a local nginx connect from. A request through Serve is logged with
  the sender's tailnet address without any setting.
- `X-Forwarded-For` from anyone else is ignored, since anyone can write
  anything in it.
- The header is read from its end: each proxy adds the address it received
  from, and the first one that is not a believed proxy is the sender. What
  stands before it is not read.

The address is written down and nothing more: no request is allowed or
refused by it. A program on the gateway's own machine can claim any address
in that header, as it can already use the gateway without one. Requests
logged before this was recorded have no address, and the header is still
never passed on to a provider.

## Configuration file

Optional. See [`homebase.example.toml`](homebase.example.toml). It holds the
gateway's own settings and, if you prefer files to commands, providers,
proxied MCP servers and client keys with the providers, models and servers
they may reach and the limits on what they may use. Entries
declared there are read-only through the API and never contain a key: each
secret is named by an environment variable or a file path.

## Admin API

`/api/v1` on the admin socket, and on the TCP listener for callers with a
client key of the right role. Types are in the `homebase-api` crate and a
typed client in `homebase-client`.

| Method and path | Role | Purpose |
|---|---|---|
| `GET /status` | read | version, listener, counts |
| `GET /templates` | read | built-in provider descriptions |
| `GET /providers`, `GET /providers/{name}` | read | the registry, without keys |
| `POST /providers` | admin | register a provider |
| `PATCH /providers/{name}` | operate to enable or disable, admin to change URLs | |
| `DELETE /providers/{name}` | admin | remove a provider and its key |
| `PUT`, `DELETE /providers/{name}/key` | admin | set or clear the key |
| `POST /providers/{name}/key/page` | admin | a one-time link to the page where its key is entered |
| `GET /providers/{name}/models` | read | model list, cached five minutes |
| `POST /providers/{name}/test` | operate | check that the provider answers |
| `GET /providers/{name}/client-config` | read | harness settings |
| `GET /balances`, `GET /providers/{name}/balance` | read | balances with their source |
| `POST /providers/{name}/balance/refresh` | operate | read the balance from the provider now |
| `PUT`, `DELETE /providers/{name}/balance/anchor` | admin | enter or remove a starting balance |
| `GET /usage?since=&until=&provider=&client=&by=` | read | totals; `by` is any of `provider,model,client,day` |
| `GET /requests?limit=&provider=&client=` | read | the request log, newest first |
| `GET /metrics` | read | [figures for a monitoring system](#figures-for-a-monitoring-system), as Prometheus text, not JSON |
| `GET /clients` | read | client keys, without the keys |
| `POST /clients`, `DELETE /clients/{name}` | admin | create or revoke a client key |
| `PATCH /clients/{name}` | admin | change any of: `allow` (the rules for providers and models), `disabled`, `expires_at`, `note`, and `mcp` (the MCP servers the key may reach). What is left out stays as it is; `null` removes an expiry or a note |
| `POST /clients/{name}/rotate` | admin | give the key a new secret, which is in the answer and nowhere afterwards. The body may be left out, or be `{"keep_old_for": <seconds>}` to keep the secret it had working that long, at most 30 days |
| `DELETE /clients/{name}/old-key` | admin | stop the secret the key had before it was rotated |
| `GET /clients/{name}/limits` | read | the key's limits, each with what is used, what is left, when it starts again and how many requests could not be counted |
| `PUT /clients/{name}/limits` | admin | replace the key's limits; one that stays keeps its count |
| `GET /mcp-servers`, `GET /mcp-servers/{name}` | read | the proxied MCP servers, without keys |
| `POST /mcp-servers` | admin | register one |
| `PATCH /mcp-servers/{name}` | operate to enable or disable, admin to change the address | |
| `DELETE /mcp-servers/{name}` | admin | remove one, its key and its grants |
| `PUT`, `DELETE /mcp-servers/{name}/key` | admin | set or clear its key |
| `POST /mcp-servers/{name}/test` | operate | check that it answers as an MCP server and accepts its key |
| `GET /mcp-servers/{name}/client-config` | read | harness settings |
| `GET`, `PUT /settings` | read, admin | the address clients are told to use |
| `GET /audit` | read | who changed what |
| `GET /pending?all=`, `GET /pending/{id}` | read | changes waiting for approval, and decided ones |
| `DELETE /pending/{id}` | admin | take back a waiting change |
| `GET /passkeys` | read | the enrolled passkeys |
| `POST /passkeys`, `DELETE /passkeys/{name}` | admin | ask to enrol or remove one; the first only on the admin socket |
| `POST /web/link` | read | a one-time link that signs a browser in to the status page |
| `GET /events` | read | server-sent events; resumes with `Last-Event-ID`. With `?mcp=1` a change to an MCP server is sent as `mcp_server_changed`; without it, as `reset`, which older clients already understand |

## Tests

```bash
cargo test --workspace                                 # under ten seconds
cargo test --test passthrough -- --ignored five_minute # the five-minute stream
```

The terminal interface is tested in three ways: its logic as a pure function
(`crates/app-state/tests`), every view and dialog against a stored snapshot
(`crates/homebase/tests/snapshots`), and a whole session driven through the
real key bindings against a running gateway. After changing a screen on
purpose, rewrite the snapshots and read the diff:

```bash
INSTA_UPDATE=always cargo test -p homebase --test tui
```

The desktop window is drawn without a window by the interface library's own
test harness. The tests read it as text, through the tree a screen reader
gets, and click and type in it. In `crates/desktop/tests`, with the shared
logic behind the window and no gateway: that each view says what the model
holds, in the words the terminal interface uses; that each view offers the
buttons that fit what is selected and no others; and that every dialog asks
the gateway for the right thing, with a key that can never be read off the
window; and that the form that asks for a gateway says what is wrong with
what was typed. In `crates/homebase/tests/desktop.rs` the program's own app
object manages a running gateway from an empty registry to an empty
registry, follows a change that waits for a passkey until a simulated
browser approves it, and, started with no gateway, is refused for each
reason the form names, then connects, remembers the gateway and goes back
to it. The keychain is a stand-in there; one test that is not run by
default (`cargo test -p homebase-desktop -- --ignored keychain`) keeps and
removes a made-up key in the real one. After changing how something is
drawn, look at it: this writes a picture of every view, dialog and form,
light and dark, under `target/tmp/pictures` (it needs a graphics adapter,
and compares the pictures with nothing):

```bash
cargo test -p homebase-desktop --features pictures -- --ignored pictures
```

The end-to-end tests run a real HTTP client, the gateway and a mock provider
over loopback. They check that events are not delayed, a client disconnect
cancels the upstream within a second, a 200 MiB upload does not grow memory,
keys never appear in API responses, logs or state files in plain text, roles
are enforced, and a restarted gateway comes back with its providers and keys.
For metering they check that every kind of answer reaches the client byte
for byte while its usage is read, that costs are exact, that a provider's
key is never sent to a balance address it was not entered for, and that the
request log is written out when the gateway stops.

For approvals, a passkey written in software signs what a browser and a
security key would, and the tests go through the real pages. They check that
once one is enrolled a changed address, a replaced or deleted key, a removed
provider, a new administrator and a passkey change all wait, over the admin
socket, with an `admin` key and over MCP; that an answer with no challenge,
a replayed answer, another key, an answer made for a page at another address
and one with nobody verified are each refused and change nothing; that a
change is decided once; that a key waiting to be stored appears nowhere; and
that routine changes still apply at once.

The status page and the key page are driven the same way, with a cookie
kept as a browser keeps it. The tests check that nothing is shown without a
session; that a link signs in once and a passkey only when it is enrolled,
verified and answering its own challenge; that the cookie is hidden from
scripts and marked for HTTPS anywhere but on this machine; that a browser
signed in with a link cannot ask for a key page; that a first key entered on
the page is stored and a replacement waits for approval; and that a session
ends when its passkey is removed. The status page's cards for proxied MCP
servers are checked too: present only when there is a server, with the last
characters of a key and never the key.

The MCP server is driven by the official SDK's own client, in the current
protocol style and the older one, over HTTP and through `homebase mcp
stdio`. The tests check that each role sees and can call only its own tools,
that nothing any tool returns contains a provider key, the key of a proxied
MCP server, a client key or a key's fingerprint, that no tool enters a key
or grants a server, that a server an agent registers is reachable by nobody
until a person has granted it, and that the endpoint refuses whoever the
admin API refuses.

Proxied MCP servers are tested against the mock, which reports what it was
sent: that the gateway key is replaced by the server's and reaches nowhere,
that a key reaches only what it was granted and learns nothing about the
rest, that a key granted some tools of a server calls only those (against
the mock, message by message, and with the SDK's client in both protocol
styles), that keyless loopback access is refused, that a stored key does not
follow a server to another address, that an answer streams and only a
listening stream may go quiet, and that calls are logged apart from
inference, with their method and tool name and none of their arguments.
The check is run against a real MCP server, a wrong key, a key entered for
another address and addresses that are no MCP server at all. One test puts a second gateway's own MCP server behind the first
and drives it through `/mcp/<name>` with the SDK's client in both protocol
styles. The approvals tests cover each change that waits, and the
command-line test the whole life of a server through the real binary,
across a restart.

## Layout

| Path | Contents |
|---|---|
| `crates/homebase` | the gateway and the `homebase` binary |
| `crates/api` | request, response and event types of the admin API |
| `crates/client` | typed admin client over the socket or HTTP |
| `crates/app-state` | what an interface knows, does and says, with nothing about how it is drawn; shared by the terminal interface and the desktop window |
| `crates/homebase/src/tui` | the terminal interface: key bindings and drawing only |
| `crates/desktop` | the desktop window and the `homebase-desktop` binary: finding or asking for the gateway, remembering it, and drawing |
| `crates/homebase/src/scope.rs`, `admit.rs` | what a client key may reach, and the reading of a request before it is forwarded for a key whose rules or limits need it |
| `crates/homebase/src/limits.rs` | limits on what a client key may use, and the counts kept under them |
| `crates/homebase/src/tools.rs` | the reading of a message to a proxied MCP server, for a client key granted only some of the server's tools |
| `crates/homebase/src/gate.rs` | the reading of what a client sends over a WebSocket, for a client key whose model matters |
| `crates/homebase/src/remote.rs`, `metrics.rs` | the address a request came from, and the figures a monitoring system collects |
| `crates/homebase/src/kms.rs` | the master key kept wrapped by a key in AWS KMS |
| `crates/homebase/src/sigv4.rs` | signing a provider's requests with AWS credentials in place of a key |
| `Dockerfile` | the gateway's container image |
| `crates/homebase/src/mcp.rs` | the MCP server: the tools, and nothing they do that the admin API does not |
| `crates/homebase/src/gateway/mcp_servers.rs` | the registry of proxied MCP servers, their keys and the grants; the forwarding itself is in `proxy.rs` |
| `crates/homebase/src/discover.rs` | telling opencode which proxied MCP servers its client key was granted |
| `crates/homebase/templates` | provider descriptions, one TOML file each |
| `packaging/` | the systemd unit, as generated by `service install`; the release build script, the Debian package scripts, the apt repository builder and the Homebrew formula generator; the window's icon, its Mac app bundle script and its Linux desktop entry |

## Contributing

Issues and pull requests are welcome. Before sending a change, run what CI
runs:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Never put a real provider key in an issue, a test or a log excerpt.

## Releasing

Set the new version in every `crates/*/Cargo.toml`, in the `version` line
and in the lines that name the other `homebase-*` crates (they are released
together, and the build refuses a gateway and a window that differ). Run
`cargo check` so that `Cargo.lock` follows, commit, then tag and push:

```bash
git tag v0.2.0
git push origin main v0.2.0
```

The [release workflow](.github/workflows/release.yml) builds the four
targets with [`packaging/build-release.sh`](packaging/build-release.sh):
for each, a tarball with the gateway and the desktop window (on macOS as
`Homebase.app`, made by [`packaging/macos/bundle.sh`](packaging/macos/bundle.sh)),
and on Linux the `homebase` and `homebase-desktop` Debian packages. It
publishes a GitHub release, writes the formula to
[the tap](https://github.com/tjameswilliams/homebrew-tap), and builds the
[container image](#in-a-container) on a runner of each architecture, runs
it, and pushes it to `ghcr.io/tjameswilliams/homebase` under the version
and `latest`. The first image pushed is a private package: make it public
once, under Packages on GitHub. The
[apt workflow](.github/workflows/apt-repo.yml) then rebuilds the apt
repository from the latest releases and publishes it with GitHub Pages.

To rehearse the build without publishing anything, start the release
workflow by hand: `gh workflow run release.yml`.

They need two repository secrets: `HOMEBREW_TAP_DEPLOY_KEY`, the private
half of an SSH deploy key with write access to the tap, and
`APT_SIGNING_KEY`, an armored GPG secret key without a passphrase. The key's public half is what users
install as `/etc/apt/keyrings/homebase.asc`, so replacing it means every
user has to fetch it again.

## License

Licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE)
or the [MIT license](LICENSE-MIT), at your option. Unless you state
otherwise, any contribution you submit for inclusion in this project is
licensed the same way, without additional terms.

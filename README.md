# Botflow Companion

One desktop app connects Botflow in the browser to the user's machine:

- **Local simulator preview (Mac):** build with local Xcode, run a dedicated
  simulator, and stream directly to the browser. No Apple sign-in is required.
- **Run on iPhone (Mac/Windows):** sign and install a cloud-built IPA on a
  connected device using the existing Apple-account workflow.

The SwiftUI menu-bar app manages a bundled Python engine. `server.mjs` is a
legacy Node MVP and does not implement the current application.

## Simulator requirements

- Apple Silicon Mac, macOS 14 or newer.
- Full Xcode with first-launch setup completed and an iOS simulator runtime.
- `idb_companion`: `brew tap facebook/fb && brew install idb-companion`.
- XcodeGen (bundled in releases; `brew install xcodegen` for development).

The native app and Botflow UI check prerequisites. Compatible older Xcode versions
are accepted. Builds distinguish a project requiring a newer SDK from a missing
runtime. Child processes use the selected Xcode via `DEVELOPER_DIR`; the global
Xcode selection is never changed.

Video prefers the H.264 helper from `simulator-stream`, with a `simctl` JPEG
fallback. Input uses the bundled idb Python library. Rotation uses a preview-only
helper on iOS 16+, without Accessibility or Screen Recording permissions. Webcam
forwarding remains cloud-only; its local web control is disabled with an explanation.

## Development

```sh
python3 -m venv engine/.venv
engine/.venv/bin/python -m pip install -r engine/requirements.txt
BOTFLOW_SIMULATOR_ORIGINS=http://localhost:3000 engine/.venv/bin/python engine/companion.py
```

Build `macos/project.yml` with XcodeGen to develop the native app. In the web app,
set `SIMULATOR_PROVIDER=local`; `cloud` remains the default. This flag controls
simulator previews, not device IPA builds or App Store publishing.

The engine listens on `127.0.0.1:17321`. Its health endpoint advertises simulator
protocol version 1 and starts an independent worker on `127.0.0.1:17322`. The
worker does not import Apple-account code or use cloud fleet credentials. It
cleans up its own simulators when its parent disappears.

Production origins are `https://botflow.io` and `https://www.botflow.io`.
Additional development origins must be explicitly configured with
`BOTFLOW_SIMULATOR_ORIGINS`; arbitrary preview domains are not trusted.

## Simulator API

| Method | Worker path | Purpose |
|---|---|---|
| GET | `/health` | Version, prerequisites, runtimes, device types |
| POST | `/connect` | Origin-bound browser connection token |
| POST | `/sessions` | Create a private session and stream capability |
| POST | `/sessions/:id/build` | Upload source archive; async build/rebuild |
| GET/WS | `/sessions/:id/stream?token=…` | Botflow video/input protocol |
| DELETE | `/sessions/:id` | Cancel work and delete this session's simulator |

Endpoints validate Host and Origin. Session HTTP requests require the connection
Bearer token; WebSockets require a separate per-session capability. Archives are
bounded and reject traversal, links, and special files. Only simulators created
by Companion are deleted. An exclusive worker lock protects active devices from
cleanup by duplicate processes.

## Tests

```sh
PYTHONPATH=engine engine/.venv/bin/python -m unittest simulator.test_worker -v
engine/.venv/bin/python scripts/test-local-simulator.py
```

The smoke test requires a running worker and ready Xcode. It builds a disposable
SwiftUI counter, streams it, taps it, rebuilds it, and deletes its simulator.
Screenshots/events go to `/tmp/botflow-local-smoke`. Optional variables:
`BOTFLOW_SIMULATOR_TEST_URL`, `BOTFLOW_SIMULATOR_TEST_OUTPUT`,
`BOTFLOW_SIMULATOR_TEST_CODEC=jpeg`, `BOTFLOW_SIMULATOR_TEST_DEVICE=iPad-Pro`.
Use a separate `BOTFLOW_SIMULATOR_DATA_DIR` for an isolated worker on a different
`BOTFLOW_SIMULATOR_PORT`; never share a live worker's data directory.

The web repo's `scripts/verify-local-simulator.mjs` tests the actual React setup
and preview components against the worker using fixture-backed web APIs.

## Packaging

Set `DEVELOPER_ID`, `NOTARY_PROFILE` (a notarytool keychain profile), and optionally
`WEB_PUBLIC` (output directory), then run `scripts/package-companion.sh`.

The DMG bundles Python, idb's Python library, XcodeGen **and SettingPresets**, and
the capture helper. Xcode and idb-companion's frameworks remain user prerequisites.
Source attribution is in `engine/simulator/native/UPSTREAM.md`.

Sign and notarize before publishing to `botflow-companion-dist`. A signed but
unnotarized DMG is a development artifact, not a finished public release. The web
UI detects older Companion builds and directs users to update.

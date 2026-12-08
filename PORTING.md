# Artemis-RS — Linux port notes

`Artemis-RS` is the Rust client port, based on
[starfire](https://github.com/Remade-With-Rust/starfire) (Apache-2.0), the
clean-room Rust GameStream client. Upstream is kept as the `upstream` remote so
we can rebase on it:

```sh
git fetch upstream
git log --oneline upstream/main
```

## Verified

Both of these pass on 2026-12-07:

```sh
cargo check --workspace
cargo xwin check --target x86_64-pc-windows-msvc --workspace
```

So the workspace — protocol, core (pairing/RTSP/ENet/video reassembly), audio,
render, decode trait, input trait, app — builds for **x86_64 Linux and Windows**.

## What is actually wired per platform

| Layer | Linux | Windows | macOS |
|---|---|---|---|
| Protocol/core | yes | yes | yes |
| mTLS / pairing | yes | yes | yes |
| Video decode | **NoBackend** | Media Foundation scaffold | VideoToolbox |
| Render | wgpu (Vulkan/GL) | wgpu + D3D11 zero-copy | wgpu + Metal |
| Audio | cpal (ALSA/Pulse) | cpal (WASAPI) | cpal (CoreAudio) |
| Input capture | trait only | trait only | trait only |
| App/session | builds | builds | builds |

The decode selection is in `crates/starfire-decode/src/select.rs`; non-Windows,
non-macOS targets return `DecodeError::NoBackend`. Render is already portable
(`crates/starfire-render/src/gpu.rs`, `yuv.wgsl`).

## Linux milestone

1. **Decode** — add `crates/starfire-decode/src/backend/vaapi.rs`:
   - libva is MIT; bind it directly (no ffmpeg, no gstreamer — the repo's
     `deny.toml` rejects copyleft).
   - Surface HEVC Main/Main10 + H.264 + AV1 where the driver exposes it.
   - Copy the VA surface down into the portable `VideoFrame` (NV12) first;
     zero-copy DMA-BUF import is a later optimisation.
   - Alternative if VAAPI bindings stall: Vulkan Video (`ash`) on RADV.
2. **Input** — `crates/starfire-input`: uinput + libinput/xkbcommon for
   keyboard/mouse, evdev for gamepads. Windows needs Win32 raw input.
3. **Render** — validate the existing wgpu path on RADV/Vulkan, then add HDR10
   (the shader already carries the color-mode seam).
4. **Audio** — verify cpal channel layouts and Opus output on PipeWire.
5. **App** — remove the remaining platform assumptions in `crates/app` and wire
   the decoder factory.

## Windows milestone

- Finish the Media Foundation / D3D11VA backend (`backend/mediafoundation.rs`)
  so HEVC/H.264 hardware decode is real, not a scaffold.
- Add Win32 raw input + XInput capture.
- Keep the D3D11 zero-copy present path.

## Rule

Do not silently fall back from hardware to software decode or from HEVC to H.264;
surface the chosen path in logs and the UI, matching the upstream project's
performance-budget policy.
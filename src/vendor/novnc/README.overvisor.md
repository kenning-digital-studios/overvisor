# noVNC 1.7.0, vendored

The browser side of the VM console (OPS-01 §1). Copied from the npm package `@novnc/novnc@1.7.0` (published
2026-04-28; MPL-2.0, see LICENSE.txt and AUTHORS): `core/` and `vendor/` only, nothing else.

One change, in `core/util/browser.js`: the module-level `supportsWebCodecsH264Decode = await …` became a `.then()`,
because Vite's default build target does not allow top-level await. The flag is false until the check finishes; QEMU's
VNC server does not send H.264, so nothing is lost.

To update: copy `core/` and `vendor/` of the new release over these, reapply that change (a build fails if it is
missing), and change the version here and in src/components/Console.jsx.

# SPDX-License-Identifier: AGPL-3.0-or-later
# Source before `npm test` on a host without Node/Chromium system packages (e.g. Ubuntu 26.04):
# user-space Node, Playwright's Ubuntu 24.04 Chromium build, and the shared libraries and fonts it needs
# unpacked (not installed) under ~/.local/opt/pw-libs.
export PATH="$HOME/.local/opt/node-v22.24.0-linux-x64/bin:$PATH"
export PLAYWRIGHT_HOST_PLATFORM_OVERRIDE=ubuntu24.04-x64
export LD_LIBRARY_PATH="$HOME/.local/opt/pw-libs/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export FONTCONFIG_FILE="$HOME/.local/opt/pw-libs/etc/fonts/fonts.conf"

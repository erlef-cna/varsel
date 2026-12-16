# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation

{ flyctl }:

# TestVersionWithoutHostname runs sandbox-exec, which macOS refuses inside the
# Nix build sandbox. Go keeps only the last -skip flag, so this regex must
# also hold the skip that nixpkgs sets.
flyctl.overrideAttrs {
  checkFlags = [ "-skip=^(TestSetupGitHubActionsToken|TestVersionWithoutHostname)$" ];
}

# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation

{
  description = "Varsel — EEF CNA CVE case management";

  inputs = {
    nixpkgs.url = "github:cachix/devenv-nixpkgs/rolling";
    devenv.url = "github:cachix/devenv";
    git-hooks = {
      url = "github:cachix/git-hooks.nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    nix2container = {
      url = "github:nlewo/nix2container";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    # SBOM of the image's nix closure (used via `nix run --inputs-from .
    # sbomnix#sbomnix` in the release workflow; nixpkgs' sbomnix is too old
    # for current nix derivation JSON).
    sbomnix = {
      url = "github:tiiuae/sbomnix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, devenv, nix2container, ... } @ inputs:
    let
      lib = nixpkgs.lib;

      shellSystems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
      # The image ships a linux mix release, so it only exists for linux.
      containerSystems = [ "x86_64-linux" "aarch64-linux" ];

      eachSystem = systems: f:
        builtins.listToAttrs (map (system: {
          name = system;
          value = f system;
        }) systems);

      # THE erlang/elixir of this project — the dev shell and the release
      # both get their toolchain from here, so a version bump (or build-flag
      # override) is a single change.
      #
      # beamMinimal builds OTP without wx (observer/debugger GUIs and the GTK
      # stack behind them) and without systemd, which is what made epmd link
      # libsystemd.
      beam = system:
        let pkgs = nixpkgs.legacyPackages.${system};
        in {
          erlang = pkgs.beamMinimal29Packages.erlang;
          elixir = pkgs.beamMinimal29Packages.elixir_1_20;
        };

      # The mix release, built inside Nix from the flake source. The build
      # opts out of the sandbox for network access (see nix/release.nix), so
      # builders need `sandbox = relaxed`.
      release = system:
        nixpkgs.legacyPackages.${system}.callPackage ./nix/release.nix {
          src = self;
          inherit (beam system) erlang elixir;
        };

      container = system:
        import ./nix/container.nix {
          pkgs = nixpkgs.legacyPackages.${system};
          nix2container = nix2container.packages.${system}.nix2container;
          cvelint = nixpkgs.legacyPackages.${system}.callPackage ./nix/cvelint.nix { };
          release = release system;
        };
    in
    {
      devShells = eachSystem shellSystems (system: {
        # The CI checks need only the toolchain and the linters. A plain shell
        # evaluates purely, so the flake eval cache applies.
        ci =
          let pkgs = nixpkgs.legacyPackages.${system};
          in pkgs.mkShellNoCC {
            packages = [
              (beam system).erlang
              (beam system).elixir
              (pkgs.callPackage ./nix/cvelint.nix { })
              (pkgs.callPackage ./nix/reuse.nix { })
              pkgs.skopeo
              pkgs.zizmor
            ];
            shellHook = ''
              mix local.hex --force --if-missing
              mix local.rebar --force --if-missing
            '';
          };

        default = devenv.lib.mkShell {
          inherit inputs;
          pkgs = nixpkgs.legacyPackages.${system};
          modules = [
            ./devenv.nix
            # Same toolchain as the release (see `beam` above).
            {
              languages.elixir.package = (beam system).elixir;
              languages.erlang.package = (beam system).erlang;
            }
          ];
        };
      });

      packages = eachSystem shellSystems (system:
        {
          # Entry points for `devenv up` / `devenv test` in flake mode.
          devenv-up = self.devShells.${system}.default.config.procfileScript;
          devenv-test = self.devShells.${system}.default.config.test;
        }
        // lib.optionalAttrs (lib.elem system containerSystems) {
          container = container system;
          release = release system;
          sbom-deps = (release system).depsSbom;
        });

      # `nix run .#copy-to -- docker://<image>:<tag> [skopeo flags]` builds
      # release + image and pushes straight from the store — no tarball, no
      # daemon.
      apps = eachSystem containerSystems (system: {
        copy-to = {
          type = "app";
          program = "${(container system).copyTo}/bin/copy-to";
          meta.description = "Push the container image to a registry (skopeo)";
        };
      });
    };
}

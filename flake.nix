{
  description = "From-scratch Rust implementation of the Decred full-node daemon (dcrd)";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      cargoToml = nixpkgs.lib.importTOML ./Cargo.toml;

      mkDcroxide =
        pkgs:
        let
          inherit (pkgs) lib;
          rustPackages = pkgs.rustPackages_1_100 or pkgs.rustPackages;
        in
        rustPackages.rustPlatform.buildRustPackage {
          pname = "dcroxide";
          version = cargoToml.workspace.package.version;

          src = self;
          cargoLock.lockFile = ./Cargo.lock;

          cargoBuildFlags = [
            "-p"
            "dcroxide-node"
          ];

          cargoTestFlags = [
            "-p"
            "dcroxide-node"
            "--lib"
          ];

          meta = {
            description = "From-scratch Rust implementation of the Decred full-node daemon (dcrd)";
            homepage = "https://github.com/jzbz/dcroxide";
            license = lib.licenses.isc;
            mainProgram = "dcroxide";
            platforms = lib.platforms.unix;
          };
        };
    in
    {
      packages = forAllSystems (pkgs: rec {
        dcroxide = mkDcroxide pkgs;
        default = dcroxide;
      });

      overlays.default = final: _prev: {
        dcroxide = mkDcroxide final;
      };

      devShells = forAllSystems (
        pkgs:
        let
          rustPackages = pkgs.rustPackages_1_100 or pkgs.rustPackages;
        in
        {
          default = pkgs.mkShell {
            inputsFrom = [ self.packages.${pkgs.stdenv.hostPlatform.system}.dcroxide ];
            packages = [
              rustPackages.clippy
              rustPackages.rustfmt
            ];
          };
        }
      );

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}

{
  description = "Native unlocker for original IronKey Basic/Personal (USB 1953:1001) drives";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems
        (system: f nixpkgs.legacyPackages.${system});
    in
    {
      overlays.default = final: _prev: {
        ironkey-1001 = final.callPackage ./package.nix { };
        ironkey-1001-rust = final.callPackage ./rust.nix { };
      };

      packages = forAllSystems (pkgs: rec {
        ironkey-1001 = pkgs.callPackage ./package.nix { };
        ironkey-1001-rust = pkgs.callPackage ./rust.nix { };
        default = ironkey-1001;
      });

      checks = forAllSystems (pkgs: {
        build = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
        rust = self.packages.${pkgs.stdenv.hostPlatform.system}.ironkey-1001-rust;
      });

      formatter = forAllSystems (pkgs: pkgs.nixpkgs-fmt);
    };
}

{
  description = "Linmin VPN client and NixOS module";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      package = pkgs.callPackage ./packaging/nix/package.nix { };
    in
    {
      packages.${system} = {
        linmin-vpn = package;
        default = package;
      };

      nixosModules.default = import ./packaging/nix/module.nix;

      checks.${system}.linmin-vpn =
        let
          testSystem = nixpkgs.lib.nixosSystem {
            inherit system;
            modules = [
              self.nixosModules.default
              {
                system.stateVersion = "26.11";
                programs.linmin-vpn.enable = true;
              }
            ];
          };
        in
        assert builtins.elem package testSystem.config.systemd.packages;
        assert builtins.elem package testSystem.config.services.dbus.packages;
        pkgs.runCommand "linmin-vpn-check" { } ''
          ${package}/bin/linmin-vpn --version | grep -Fx 'linmin-vpn ${package.version}'
          helper=${package}/lib/linmin-vpn
          test -x "$helper/linmin-vpnd"
          test -x "$helper/linmin-supervisor"
          grep -Fx "ExecStart=$helper/linmin-vpnd" ${package}/lib/systemd/system/linmin-vpnd.service
          grep -Fx "ExecStart=$helper/linmin-supervisor" ${package}/lib/systemd/user/linmin-vpn-supervisor.service
          grep -Fx "Exec=$helper/linmin-vpnd" ${package}/share/dbus-1/system-services/*.service
          touch "$out"
        '';
    };
}

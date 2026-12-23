# Draft NixOS module; not evaluated yet. In configuration.nix:
#   imports = [ ./linmin-vpn/packaging/nix/module.nix ];
#   programs.linmin-vpn.enable = true;
{ config, lib, pkgs, ... }:

let
  package = pkgs.callPackage ./package.nix { };
in
{
  options.programs.linmin-vpn.enable = lib.mkEnableOption "Linmin VPN";

  config = lib.mkIf config.programs.linmin-vpn.enable {
    environment.systemPackages = [ package ];
    services.dbus.packages = [ package ];
    systemd.packages = [ package ];
    # Carries the rule for wheel members; linmin-vpnd asks polkit.
    security.polkit.enable = true;
    # NetworkManager would undo the interface's configuration.
    networking.networkmanager.unmanaged = [ "interface-name:radminvpn0" ];
    # The tools linmin-vpnd runs, which it looks for in the system profile.
    systemd.services.linmin-vpnd.path = [ pkgs.iproute2 pkgs.iptables pkgs.nftables ];
  };
}

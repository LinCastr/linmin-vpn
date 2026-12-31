{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.programs.linmin-vpn;
in
{
  options.programs.linmin-vpn = {
    enable = lib.mkEnableOption "Linmin VPN";
    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ./package.nix { };
      defaultText = lib.literalExpression "pkgs.callPackage ./package.nix { }";
      description = "Linmin VPN package to install.";
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [
      cfg.package
      pkgs.wl-clipboard
      pkgs.xclip
    ];
    services.dbus.packages = [ cfg.package ];
    systemd.packages = [ cfg.package ];
    security.polkit.enable = true;

    # The helper owns the TAP interface while the VPN is connected.
    networking.networkmanager.unmanaged = [ "interface-name:radminvpn0" ];
  };
}

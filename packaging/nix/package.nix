# Draft for nixpkgs; not evaluated or built yet. Try it with:
#   nix-build -E 'with import <nixpkgs> {}; callPackage ./packaging/nix/package.nix {}'
{
  lib,
  rustPlatform,
  buildFHSEnv,
  pkgsCross,
  pkg-config,
  makeWrapper,
  fontconfig,
  libxkbcommon,
  wayland,
  libX11,
  libXcursor,
  libXi,
  bubblewrap,
}:

let
  # The Wine runtime is built for ordinary distributions, and expects its loader
  # and libraries in the usual places.
  fhs = buildFHSEnv {
    name = "linmin-vpn-fhs";
    targetPkgs = pkgs: [
      pkgs.bubblewrap
      pkgs.fontconfig
      pkgs.freetype
      pkgs.gnutls
      pkgs.libX11
      pkgs.libXext
    ];
    runScript = "";
  };
in
rustPlatform.buildRustPackage {
  pname = "linmin-vpn";
  version = "0.3.0";
  src = lib.cleanSource ../..;
  cargoLock.lockFile = ../../Cargo.lock;

  nativeBuildInputs = [
    pkg-config
    makeWrapper
    pkgsCross.mingw32.buildPackages.gcc
  ];
  buildInputs = [ fontconfig ];
  env.LINMIN_RELAY_CC = "i686-w64-mingw32-gcc";
  cargoBuildFlags = [ "--workspace" ];
  # Needs network namespaces, which the build sandbox does not allow.
  checkFlags = [
    "--skip=sessions"
    "--skip=measures_loss_and_black_holes"
  ];

  postInstall = ''
    mkdir tree
    bash packaging/install-tree.sh "$PWD/tree" "$out/bin"
    rm -r $out/bin
    cp -r tree/usr/. $out/
    substituteInPlace \
      $out/lib/systemd/system/linmin-vpnd.service \
      $out/lib/systemd/user/linmin-vpn-supervisor.service \
      $out/share/dbus-1/system-services/io.github.lincastr.LinminVpn1.service \
      --replace-fail /usr/lib/linmin-vpn $out/lib/linmin-vpn

    mv $out/lib/linmin-vpn/linmin-supervisor $out/lib/linmin-vpn/.linmin-supervisor
    makeWrapper ${fhs}/bin/linmin-vpn-fhs $out/lib/linmin-vpn/linmin-supervisor \
      --add-flags $out/lib/linmin-vpn/.linmin-supervisor
    wrapProgram $out/bin/linmin-vpn --prefix LD_LIBRARY_PATH : ${
      lib.makeLibraryPath [ libxkbcommon wayland libX11 libXcursor libXi ]
    }
  '';

  meta = {
    description = "Native window and tray icon for Radmin VPN";
    homepage = "https://github.com/LinCastr/linmin-vpn";
    license = lib.licenses.gpl3Plus;
    platforms = [ "x86_64-linux" ];
    mainProgram = "linmin-vpn";
  };
}

{
  lib,
  stdenv,
  rustPlatform,
  pkg-config,
  fontconfig,
  libxkbcommon,
  wayland,
  libX11,
  libXcursor,
  libXi,
  libXrandr,
  libxcb,
  iproute2,
  iptables,
  nftables,
}:

let
  guiLibraries = lib.makeLibraryPath [
    libxkbcommon
    wayland
    libX11
    libXcursor
    libXi
    libXrandr
    libxcb
  ];
  networkTools = lib.makeBinPath [
    iproute2
    iptables
    nftables
  ];
in
rustPlatform.buildRustPackage {
  pname = "linmin-vpn";
  version = "1.2.0";
  src = lib.fileset.toSource {
    root = ../..;
    fileset = lib.fileset.unions [
      ../../Cargo.lock
      ../../Cargo.toml
      ../../LICENSE
      ../../build.rs
      ../../crates
      ../../data
      ../../lang
      ../install-tree.sh
      ../../src
      ../../tests
      ../../ui
    ];
  };
  cargoLock.lockFile = ../../Cargo.lock;

  nativeBuildInputs = lib.optionals stdenv.hostPlatform.isLinux [ pkg-config ];
  buildInputs = lib.optionals stdenv.hostPlatform.isLinux [ fontconfig ];
  # The workspace test target includes a Linux-only D-Bus example.
  doCheck = stdenv.hostPlatform.isLinux;
  cargoBuildFlags = [ "--workspace" ];
  cargoTestFlags = [ "--workspace" ];
  # Keep the large Slint build and test binaries parallelizable.
  env.CARGO_PROFILE_RELEASE_LTO = "off";
  env.CARGO_PROFILE_RELEASE_CODEGEN_UNITS = "16";

  checkFlags = [
    "--exact"
    # Network namespaces are unavailable in the build sandbox.
    "--skip=sessions"
    "--skip=probe::tests::measures_loss_and_black_holes"
    # These tests select a non-loopback interface via a route to 192.0.2.1.
    "--skip=peer::connection_tests::incoming_direct_tcp_bypasses_partial_rendezvous_and_beats_prepared_relay"
    "--skip=peer::connection_tests::both_connection_roles_prepare_relay_and_exchange_authenticated_traffic_after_grace"
  ];

  postPatch = lib.optionalString stdenv.hostPlatform.isLinux ''
    # Only the NixOS module registers the system service.
    substituteInPlace src/setup.rs \
      --replace-fail /usr/lib/linmin-vpn/linmin-vpnd /etc/systemd/system/linmin-vpnd.service
    substituteInPlace crates/linmin-ipc/src/client.rs \
      --replace-fail '"/usr/lib"' "\"$out/lib\""
    # The privileged helper clears its environment and uses a fixed search path.
    substituteInPlace crates/linmin-vpnd/src/run.rs \
      --replace-fail /usr/sbin:/usr/bin:/sbin:/bin:/run/current-system/sw/bin \
        '${networkTools}'
    substituteInPlace crates/openrad/src/platform/linux.rs \
      --replace-fail /bin/sleep sleep
  '';

  postInstall = lib.optionalString stdenv.hostPlatform.isLinux ''
    bash packaging/install-tree.sh "$PWD/tree" "$out/bin"
    rm -r "$out/bin"
    cp -r tree/usr/. "$out/"
    substituteInPlace \
      "$out/lib/systemd/system/linmin-vpnd.service" \
      "$out/lib/systemd/user/linmin-vpn-supervisor.service" \
      "$out/share/dbus-1/system-services/io.github.lincastr.LinminVpn1.service" \
      --replace-fail /usr/lib/linmin-vpn "$out/lib/linmin-vpn"
  '';

  # Slint loads these libraries dynamically on Wayland and X11.
  postFixup = lib.optionalString stdenv.hostPlatform.isLinux ''
    patchelf --add-rpath ${guiLibraries} "$out/bin/linmin-vpn"
  '';

  meta = {
    description = "Native window and tray icon for Radmin VPN";
    homepage = "https://github.com/LinCastr/linmin-vpn";
    license = lib.licenses.gpl3Plus;
    platforms = [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ];
    mainProgram = "linmin-vpn";
  };
}

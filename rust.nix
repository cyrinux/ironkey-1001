{ lib
, rustPlatform
, openssl
, pkg-config
}:

rustPlatform.buildRustPackage {
  pname = "ironkey-1001-rust";
  version = "0.1.0";

  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [ ./rust/Cargo.toml ./rust/Cargo.lock ./rust/src ];
  };

  cargoLock.lockFile = ./rust/Cargo.lock;
  cargoRoot = "rust";
  buildAndTestSubdir = "rust";

  nativeBuildInputs = [ pkg-config ];
  buildInputs = [ openssl ];

  # Offline: runs the full protocol against a simulated drive, no hardware.
  doCheck = true;
  checkPhase = ''
    runHook preCheck
    # cargoBuildHook passes --target, so the binary is under the triple dir.
    "$(echo ./target/*/release/ironkey1001)" --selftest
    runHook postCheck
  '';

  meta = {
    description = "Rust port of the native unlocker for original IronKey Basic/Personal (USB 1953:1001) drives";
    homepage = "https://github.com/cyrinux/ironkey-1001";
    license = lib.licenses.gpl2Only;
    platforms = lib.platforms.linux;
    mainProgram = "ironkey1001";
  };
}

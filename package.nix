{ lib
, stdenv
, openssl
}:

stdenv.mkDerivation {
  pname = "ironkey-1001";
  version = "0.1.0";

  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [ ./Makefile ./src ];
  };

  buildInputs = [ openssl ];

  makeFlags = [ "PREFIX=$(out)" ];

  # Offline: runs the full protocol against a simulated drive, no hardware.
  doCheck = true;

  meta = {
    description = "Native unlocker for original IronKey Basic/Personal (USB 1953:1001) drives";
    homepage = "https://github.com/cyrinux/ironkey-1001";
    license = lib.licenses.gpl2Only;
    platforms = lib.platforms.linux;
    mainProgram = "ironkey1001";
  };
}

{ pkgs, lock, upstream ? null }:

pkgs.stdenv.mkDerivation rec {
  pname = "farseed-espeak-ng-voice";
  version = "9a550bef455f03b459f51796e3482833aab7fbc0";
  src = if upstream != null then upstream else pkgs.fetchurl {
    name = "espeak-ng-${version}.tar.gz";
    url = "https://codeload.github.com/echogarden-project/espeak-ng/tar.gz/${version}";
    sha256 = "06afb088f1e9b0546c8be0c0c3295ad7851a846a1242e9850856dbfb6a344271";
  };
  nativeBuildInputs = with pkgs; [ cmake emscripten python3 ];
  dontUseCmakeConfigure = true;
  buildPhase = ''
    sh ${./build.sh}
  '';
  installPhase = ''
    mkdir -p "$out" corresponding-source
    cp emscripten/espeak-ng.{js,data} "$out/"
    cp ${src} corresponding-source/upstream.tar.gz
    cp ${./build.sh} corresponding-source/build.sh
    cp ${./default.nix} corresponding-source/default.nix
    cp ${./SOURCE.md} corresponding-source/SOURCE.md
    cp ${lock} corresponding-source/flake.lock
    chmod 644 corresponding-source/*
    tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
      -czf "$out/corresponding-source.tar.gz" corresponding-source
  '';
}

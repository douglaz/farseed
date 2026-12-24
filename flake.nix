{
  description = "The self-hostable relay, and development shells with the toolchains CI's build and web jobs use";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    { nixpkgs, rust-overlay, ... }:
    let
      # The pinned wasm-bindgen CLI below is published for this system only.
      system = "x86_64-linux";
      pkgs = import nixpkgs {
        inherit system;
        overlays = [ rust-overlay.overlays.default ];
      };

      # The build job runs the runner image's default stable Rust, which is 1.100.0 as of
      # 2026-11. Bump this when the runner's stable moves.
      buildRust = pkgs.rust-bin.stable."1.100.0".minimal.override {
        extensions = [
          "clippy"
          "rustfmt"
        ];
      };

      # The release relay binaries: the build job's Rust with the musl standard libraries, linked
      # statically with the musl C toolchains (ring compiles C).
      staticRust = pkgs.rust-bin.stable."1.100.0".minimal.override {
        targets = [
          "x86_64-unknown-linux-musl"
          "aarch64-unknown-linux-musl"
        ];
      };
      relaySource = pkgs.lib.fileset.toSource {
        root = ./.;
        fileset = pkgs.lib.fileset.unions [
          ./Cargo.toml
          ./Cargo.lock
          ./build.rs
          ./src
          ./crates
          ./relay
          ./tracer
        ];
      };
      relayVersion = "1.0.0";
      staticRelay =
        { target, cc }:
        let
          upper = pkgs.lib.toUpper (builtins.replaceStrings [ "-" ] [ "_" ] target);
          under = builtins.replaceStrings [ "-" ] [ "_" ] target;
          compiler = "${cc}/bin/${cc.targetPrefix}cc";
        in
        pkgs.stdenv.mkDerivation {
          pname = "farseed-relay-${target}";
          version = relayVersion;
          src = relaySource;
          cargoDeps = pkgs.rustPlatform.importCargoLock { lockFile = ./Cargo.lock; };
          nativeBuildInputs = [
            staticRust
            pkgs.rustPlatform.cargoSetupHook
          ];
          buildPhase = ''
            runHook preBuild
            export CARGO_TARGET_${upper}_LINKER=${compiler}
            export CC_${under}=${compiler}
            export RUSTFLAGS="-C target-feature=+crt-static"
            cargo build --offline --locked --release -p farseed-relay --target ${target}
            runHook postBuild
          '';
          installPhase = ''
            runHook preInstall
            install -Dm0755 target/${target}/release/farseed-relay $out/bin/farseed-relay
            runHook postInstall
          '';
          dontStrip = false;
          meta.mainProgram = "farseed-relay";
        };

      # The web job's RUSTUP_TOOLCHAIN, with the wasm32 target and clippy.
      webRust = pkgs.rust-bin.stable."1.97.1".minimal.override {
        extensions = [ "clippy" ];
        targets = [ "wasm32-unknown-unknown" ];
      };

      # The web job's WASM_BINDGEN_VERSION and WASM_BINDGEN_SHA256; scripts/build-web.sh
      # refuses a CLI whose version differs from Cargo.lock's.
      wasmBindgen = pkgs.stdenvNoCC.mkDerivation rec {
        pname = "wasm-bindgen-cli";
        version = "0.2.127";
        src = pkgs.fetchurl {
          url = "https://github.com/wasm-bindgen/wasm-bindgen/releases/download/${version}/wasm-bindgen-${version}-x86_64-unknown-linux-musl.tar.gz";
          sha256 = "61d4a7dc85acfa0d2354ccc0b8361928c7e52a746d17f28ebaa795ed3dc1614a";
        };
        installPhase = ''
          mkdir -p $out/bin
          cp wasm-bindgen wasm-bindgen-test-runner wasm2es6js $out/bin/
        '';
      };

      # ring compiles C for wasm32. The wrapped clang adds the host's glibc headers, which
      # break that build, so the shell names the unwrapped one.
      wasmClang = pkgs.llvmPackages.clang-unwrapped;
      wasmLlvm = pkgs.llvmPackages.llvm;

      staticRelayAmd64 = staticRelay {
        target = "x86_64-unknown-linux-musl";
        cc = pkgs.pkgsStatic.stdenv.cc;
      };
      # The archive build validates the pin and contents against this same manifest.
      specFiles = builtins.filter (line: builtins.match "[0-9a-f]{64}  .+" line != null)
        (pkgs.lib.splitString "\n" (builtins.readFile ./spec-tree.sha256));
      packedSpec = pkgs.lib.fileset.unions
        (map (line: ./spec + ("/" + builtins.substring 66 (-1) line)) specFiles);
      servedBundle = pkgs.stdenvNoCC.mkDerivation {
        pname = "farseed-served";
        version = relayVersion;
        src = pkgs.lib.fileset.toSource {
          root = ./.;
          fileset = pkgs.lib.fileset.unions [
            ./Cargo.toml
            ./Cargo.lock
            ./build.rs
            ./session_gate.rs
            ./spec_archive.rs
            ./spec-tree.sha256
            packedSpec
            ./src
            ./crates
            ./relay
            ./tracer
            ./templates
            ./scripts
            ./www
          ];
        };
        cargoDeps = pkgs.rustPlatform.importCargoLock { lockFile = ./Cargo.lock; };
        nativeBuildInputs = with pkgs; [
          rustPlatform.cargoSetupHook
          webRust
          wasmBindgen
          binaryen
          brotli
          gzip
          nodejs
          python3
        ];
        CARGO_NET_OFFLINE = "true";
        CC_wasm32_unknown_unknown = "${wasmClang}/bin/clang";
        AR_wasm32_unknown_unknown = "${wasmLlvm}/bin/llvm-ar";
        buildPhase = ''
          runHook preBuild
          python3 scripts/web_preparation.py served
          runHook postBuild
        '';
        installPhase = ''
          runHook preInstall
          mkdir -p "$out/srv/farseed"
          cp -R dist/served/. "$out/srv/farseed/"
          runHook postInstall
        '';
      };

      # Nix normalizes mtimes. Supply tags for the exact bytes of each representation.
      servedWithEtags = pkgs.runCommand "farseed-served-with-etags"
        { nativeBuildInputs = [ pkgs.python3 ]; }
        ''
          mkdir -p "$out/srv/farseed"
          cp -R ${servedBundle}/srv/farseed/. "$out/srv/farseed/"
          chmod -R u+w "$out"
          python3 - "$out/srv/farseed" <<'PYTHON'
          from hashlib import sha256
          from pathlib import Path
          import sys

          paths = list(Path(sys.argv[1]).rglob("*"))
          for path in paths:
              if path.is_file():
                  digest = sha256(path.read_bytes()).hexdigest()
                  path.with_name(path.name + ".etag").write_text(f'"{digest}"')
          PYTHON
        '';

      checkTools = with pkgs; [
        git
        python3
        nodejs
        openssl
        chromium
        util-linux.bin
      ];
      browserHook = ''
        export CHROME="''${CHROME-${pkgs.chromium}/bin/chromium}"
      '';
    in
    {
      # `nix build .#farseed-relay`: the relay and its connector (docs/open-relay.md), offline from
      # Cargo.lock's pinned crates. The other members are in the source only because the workspace
      # names them. CI runs the relay's tests.
      packages.${system} = {
        farseed-relay = pkgs.rustPlatform.buildRustPackage {
          pname = "farseed-relay";
          version = relayVersion;
          src = relaySource;
          cargoLock.lockFile = ./Cargo.lock;
          cargoBuildFlags = [ "-p" "farseed-relay" ];
          doCheck = false;
          meta.mainProgram = "farseed-relay";
        };

        # `nix build .#farseed-relay-static`: one statically linked file for any x86_64 Linux,
        # the binary packaging/install.sh and the relay image install.
        farseed-relay-static = staticRelayAmd64;
        farseed-relay-static-aarch64 = staticRelay {
          target = "aarch64-unknown-linux-musl";
          cc = pkgs.pkgsCross.aarch64-multiplatform-musl.pkgsStatic.stdenv.cc;
        };

        relay-image = pkgs.dockerTools.buildLayeredImage {
          name = "farseed-paid-relay";
          tag = relayVersion;
          created = "1970-01-01T00:00:01Z";
          contents = [ staticRelayAmd64 ];
          config = {
            User = "65532:65532";
            Env = [ "SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt" ];
            WorkingDir = "/run/farseed";
            Entrypoint = [ "${staticRelayAmd64}/bin/farseed-relay" ];
            Cmd = [ "serve" "--config" "/run/farseed/paid.toml" ];
            ExposedPorts."8443/tcp" = { };
          };
        };

        relay-resolver-image = pkgs.dockerTools.buildLayeredImage {
          name = "farseed-relay-resolver";
          tag = relayVersion;
          created = "1970-01-01T00:00:01Z";
          contents = [ (pkgs.runCommand "relay-resolver-config" { } ''
            install -Dm444 ${./packaging/relay/unbound.conf} "$out/etc/unbound/unbound.conf"
            install -Dm444 ${pkgs.dns-root-data}/root.key "$out/etc/unbound/root.key"
          '') ];
          config = {
            User = "65532:65532";
            Entrypoint = [ "${pkgs.unbound}/bin/unbound" "-d" "-c" "/etc/unbound/unbound.conf" ];
          };
        };

        web-image = pkgs.dockerTools.buildLayeredImage {
          name = "farseed-web";
          tag = relayVersion;
          created = "1970-01-01T00:00:01Z";
          contents = [ servedWithEtags pkgs.caddy ];
          config = {
            User = "65532:65532";
            Env = [ "HOME=/nonexistent" ];
            Entrypoint = [ "${pkgs.caddy}/bin/caddy" ];
            Cmd = [ "run" "--config" "${./packaging/docker/cluster-web.Caddyfile}" "--adapter" "caddyfile" ];
            ExposedPorts."8080/tcp" = { };
          };
        };

        espeak-ng-voice = import ./voice/espeak-ng/default.nix {
          inherit pkgs;
          lock = ./flake.lock;
        };
      };

      devShells.${system} = {
        # `nix develop -c cargo clippy --locked --all-targets -- -D warnings`
        default = pkgs.mkShell {
          packages = [ buildRust ] ++ checkTools;
          shellHook = browserHook;
        };

        # `nix develop .#web -c cargo clippy --locked -p tau-web --target wasm32-unknown-unknown ...`
        web = pkgs.mkShell {
          packages = [
            webRust
            wasmBindgen
            wasmLlvm
            pkgs.binaryen
            pkgs.brotli
          ] ++ checkTools;
          shellHook = browserHook;
          CC_wasm32_unknown_unknown = "${wasmClang}/bin/clang";
          AR_wasm32_unknown_unknown = "${wasmLlvm}/bin/llvm-ar";
        };
      };
    };
}

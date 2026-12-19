# eSpeak NG Corresponding Source

Farseed distributes eSpeak NG under the GNU General Public License, version 3 or later.
The license text is in [COPYING](COPYING). The WebAssembly program is embedded in `espeak-ng.js`
and loads `espeak-ng.data` from the same directory. Farseed uses this program from its speech worker.

[Download the Corresponding Source](corresponding-source.tar.gz)

The archive contains the Echogarden eSpeak NG fork at commit
`9a550bef455f03b459f51796e3482833aab7fbc0`, the Farseed build and dictionary trim script,
the package definition and the toolchain lock. The script keeps the complete English, Spanish and
Portuguese dictionaries and the shared phoneme tables. It disables Emscripten's dynamic JavaScript
execution so the program can run under the site's existing content security policy.

To rebuild from the archive on x86-64 Linux, unpack it and run this command from `corresponding-source/`.
It uses the Nixpkgs revision and content hash in the included lock, which pin Emscripten 6.0.9.

```sh
nix --extra-experimental-features 'nix-command flakes' build --impure --no-link --print-out-paths --expr '
  let
    pin = (builtins.fromJSON (builtins.readFile ./flake.lock)).nodes.nixpkgs.locked;
    source = builtins.fetchTree (builtins.removeAttrs pin ["lastModified"]);
  in import ./default.nix {
    pkgs = import source.outPath { system = "x86_64-linux"; };
    lock = ./flake.lock;
    upstream = ./upstream.tar.gz;
  }
'
```

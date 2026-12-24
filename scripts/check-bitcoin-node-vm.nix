# Run against the modules and scripts installed by the playbook.
{ pkgs }:
let
  playbook = builtins.readFile ../templates/control-center/playbook.md;
  extract = name: pkgs.writeText name (
    builtins.head (builtins.split "\nRECIPE\n" (
      builtins.elemAt (builtins.split "cat > /etc/nixos/recipes/${name} <<'RECIPE'\n" playbook) 2
    )) + "\n"
  );
  install = pkgs.writeText "install-bitcoin-recipes.sh" (
    builtins.head (builtins.split "\n```" (builtins.elemAt (builtins.split "[*][*]Recipes[*][*]\n```sh\n" playbook) 2))
  );
  recipes = pkgs.runCommand "bitcoin-recipes" { } ''
    mkdir -p $out/{extra,recipes}
    cp ${extract "bitcoin-node.nix"} $out/extra/bitcoin-node.nix
    cp ${extract "bitcoin-room.sh"} $out/recipes/bitcoin-room.sh
  '';
in
pkgs.testers.runNixOSTest {
  name = "farseed-bitcoin-node";
  nodes.machine = { lib, ... }: {
    imports = [ "${recipes}/extra/bitcoin-node.nix" ];
    virtualisation.diskSize = 36864;
    virtualisation.vlans = lib.mkForce [ ];
    users.groups.hermes = { };
    users.users.hermes = { isSystemUser = true; group = "hermes"; };
    environment.systemPackages = [ pkgs.jq ];
    services.bitcoind.main.extraConfig = lib.mkAfter ''
      disablewallet=1
      networkactive=0
    '';
    systemd.services.bitcoind-main.wantedBy = lib.mkForce [ ];
  };
  testScript = ''
    data = "/var/lib/bitcoind-main"
    room = "runuser -u hermes -- sh /etc/nixos/recipes/bitcoin-room.sh"
    status = "sh /etc/nixos/recipes/bitcoin-status.sh"
    rpc = f"runuser -u hermes -- bitcoin-cli -datadir={data}"
    unit = "bitcoind-main"
    error = "/run/bitcoind-main-check/room"

    def start():
        machine.succeed(f"systemctl start {unit}", rpc + " -rpcwait -rpcwaittimeout=30 getblockchaininfo | jq -e '.pruned and .initialblockdownload'")

    def paths_exist(*paths):
        machine.succeed(*(f"test -e {data}/{path}" for path in paths))

    machine.wait_for_unit("multi-user.target")
    machine.succeed("umask 077; sh ${install}")
    reserve = "fallocate -l 8G /reserved"
    machine.succeed(reserve)
    with subtest("empty with too little space"):
        assert "disk is too small" in machine.fail(room + " 2>&1")
        machine.fail(f"systemctl start {unit}")
        machine.fail(f"test -e {data}/blocks")
        assert "Needed: 30720 MiB" in machine.succeed(f"runuser -u hermes -- cat {error}")
    with subtest("empty with enough space"):
        machine.succeed("rm /reserved", room)
        start()
        machine.fail(f"test -e {error}")
        message = machine.fail("runuser -u hermes -- " + status + " 2>&1")
        assert "no Bitcoin peers" in message and "latest block is over two hours old" in message
    with subtest("in-progress sync survives a restart under the floor"):
        machine.succeed(f"touch {data}/blocks/keep {data}/chainstate/keep {data}/keep", reserve,
                        f"chmod 0700 {data}/blocks/index")
        machine.fail(f"runuser -u hermes -- test -s {data}/blocks/index/CURRENT")
        machine.succeed(room, f"systemctl stop {unit}", room)
        start()
        paths_exist("blocks/keep", "chainstate/keep")
    with subtest("unfinished copy is cleaned only after the space check"):
        machine.succeed(f"systemctl stop {unit}", f"mkdir {data}/.snapshot-staging")
        machine.fail(f"systemctl start {unit}")
        paths_exist(".snapshot-staging", "blocks/keep", "chainstate/keep")
        machine.succeed("rm /reserved")
        start()
        for path in (".snapshot-staging", "blocks/keep", "chainstate/keep"):
            machine.fail(f"test -e {data}/{path}")
        paths_exist("keep")
        machine.succeed(f"touch {data}/blocks/keep", f"systemctl restart {unit}", f"test -e {data}/blocks/keep")
    with subtest("completed import is kept even with staging left behind"):
        machine.succeed(f"systemctl stop {unit}", f"touch {data}/.snapshot-complete {data}/chainstate/keep",
                        f"mkdir {data}/.snapshot-staging", f"chmod 0700 {data}/blocks/index", reserve, room)
        start()
        paths_exist(".snapshot-staging", ".snapshot-complete", "blocks/keep", "chainstate/keep", "keep")
    with subtest("freshness and sync each gate reporting"):
        machine.succeed("mkdir /run/rpc",
            "printf '%s\\n' '#!/bin/sh' 'case $2 in getblockchaininfo) cat /run/rpc/info;; "
            "getconnectioncount) cat /run/rpc/peers;; esac' >/run/rpc/bitcoin-cli",
            "chmod +x /run/rpc/bitcoin-cli")
        command = "PATH=/run/rpc:$PATH " + status + " 2>&1"
        for ibd, blocks, peers, age, reason in (
            ("false", 8, 1, 0, "caught up"),
            ("true", 8, 1, 0, "first sync is still running"),
            ("false", 7, 1, 0, "blocks 7 of 8"),
            ("false", 8, 0, 0, "no Bitcoin peers"),
            ("false", 8, 1, 7201, "latest block is over two hours old"),
        ):
            machine.succeed(f"jq -n '{{initialblockdownload:{ibd}, blocks:{blocks}, headers:8, pruned:true}}'"
                            f" | jq --argjson t \"$(( $(date +%s) - {age} ))\" '.time = $t' >/run/rpc/info",
                            f"echo {peers} >/run/rpc/peers")
            output = machine.succeed(command) if reason == "caught up" else machine.fail(command)
            assert reason in output, output
  '';
}

#!/usr/bin/env python3
"""Side-by-side regtest of the v0.19 rules (zSide mainnet's): THEIR thunder-orchard v0.19.3 (61181fe) and OUR
thunder-orchard (backbone-zside, v0.19 rules on every network but betanet, as theirs) on one eCash regtest chain
(ecashd + electrs + bip300301_enforcer), peered only with each other: the harness of zside_regtest.py. After every
block both nodes' JSON-RPC replies are compared byte for byte (UTXO lists as sets).

Covered: blocks mined by each node (BMM through the enforcer), both directions; deposits and their 50-block maturity
(a transfer of an immature deposit is refused by both); transparent transfers and create_transparent_transfer_many
(authorizations in the merkle root); shields, shielded transfers both ways, unshields (the Orchard rules, unchanged);
our shielded transfer relayed to and mined by theirs, theirs by ours; withdrawals (the bundle built after the
block's transactions, then submitted, or dropped after 4 blocks with its outputs recreated at UnsuccessfulWithdrawal
outpoints); coinbase maturity (50 sidechain blocks); fresh nodes of each implementation syncing only from the other
(P2P); get_wallet_orchard_notes(_unconfirmed) and balance of our node holding their mnemonic; the whole history;
openapi_schema.

    zside_v019_regtest.py full   # up, scenario, down
    zside_v019_regtest.py tail   # from the fresh-node step, on a running stack
    zside_v019_regtest.py down

Theirs = $ZS_THEIRS (default $SKY/ext/thunder-orchard-0193/target/release/thunder_orchard_app); ours = $ZS_OURS (default
build/chains/zside/thunder-orchard). Local only.
"""
import json
import os
import sys
import tempfile
import time
from pathlib import Path

os.environ.setdefault("ZS_DIR", str(Path(tempfile.gettempdir()) / "backbone-zside-v019"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import zside_regtest as base  # noqa: E402

base.BIN["theirs"] = Path(os.environ.get("ZS_THEIRS", base.SKY / "ext/thunder-orchard-0193/target/release/thunder_orchard_app"))
base.BIN["their_cli"] = base.BIN["theirs"].with_name("thunder_orchard_app_cli")
if os.environ.get("ZS_OURS"):
    base.BIN["ours"] = Path(os.environ["ZS_OURS"])
log, THEIRS, OURS, NODES, same = base.log, base.THEIRS, base.OURS, base.NODES, base.same
STATE, CHECKS, P = base.STATE, base.CHECKS, base.P
RESULT = {}


def step(what):
    log(f"== {what}")


def mine(s, n=1):
    for _ in range(n):
        base.mine_and_compare(s)


def alt(n):
    for i in range(n):
        mine(NODES[(STATE.setdefault("k", 0)) % 2])
        STATE["k"] += 1


def balances():
    same("list_utxos", sets=True)
    for s in NODES:
        log(f"  {s.name} balance {s.call('balance')}")


def both_refuse(method, *params):
    r = {}
    for s in NODES:
        try:
            s.call(method, *params)
            r[s.name] = "accepted"
        except RuntimeError as e:
            r[s.name] = "refused: " + str(e)[:160]
    log(f"  {method}: {r}")
    return r


def their_wallet(method, *params):
    """Kept from the b225827 harness: their wallet could fail with a ShardTree error (#29), fixed in 7ce5acd."""
    for _ in range(8):
        try:
            return THEIRS.call(method, *params)
        except RuntimeError as e:
            if "ShardTree" not in str(e):
                raise
            log(f"  their {method} failed ({str(e)[:90]}); mining another block")
            RESULT["shardtree_retries"] = RESULT.get("shardtree_retries", 0) + 1
            alt(1)
    raise RuntimeError(f"their {method} kept failing")


def bundles_in(block_hash, s):
    blk = s.call("get_block", block_hash)
    return sum(1 for t in blk["body"]["transactions"] if t["orchard_bundle"])


def full():
    base.up()
    step("blocks, alternately mined (both directions)")
    alt(4)
    step("deposits: 2 ECX to each node's transparent address")
    for who in ("theirs", "ours"):
        base.grpc("WalletService/CreateDepositTransaction", {"sidechainId": base.SLOT, "address": STATE[f"{who}_t"],
                                                              "valueSats": str(200_000_000), "feeSats": "10000"})
        base.enforcer_mine(1)
    alt(2)
    balances()
    step("an immature deposit: both wallets refuse to spend it")
    RESULT["immature_deposit"] = both_refuse("create_transparent_transfer", STATE["ours_t"], 1000, 100)
    step("50 mainchain blocks: the deposits mature")
    base.enforcer_mine(50)
    alt(2)
    step("transparent transfers both ways, and create_transparent_transfer_many")
    THEIRS.call("create_transparent_transfer", STATE["ours_t"], 10_000_000, 1000)
    OURS.call("create_transparent_transfer", STATE["theirs_t"], 7_000_000, 1000)
    base.wait_for(lambda: len(THEIRS.call("get_wallet_utxos_unconfirmed")) and len(OURS.call("get_wallet_utxos_unconfirmed")), "mempool relay", 60)
    alt(2)
    STATE["theirs_t2"] = THEIRS.call("get_new_transparent_address")
    STATE["ours_t2"] = OURS.call("get_new_transparent_address")
    many = {STATE["theirs_t"]: 1_000_000, STATE["theirs_t2"]: 2_000_000, STATE["ours_t2"]: 3_000_000}
    t_ours = OURS.call("create_transparent_transfer_many", many, 1500)
    t_theirs = THEIRS.call("create_transparent_transfer_many", {STATE["ours_t"]: 4_000_000, STATE["ours_t2"]: 500_000}, 1500)
    log(f"  transfer_many: ours {t_ours}, theirs {t_theirs}")
    dup = '{"jsonrpc":"2.0","id":1,"method":"create_transparent_transfer_many","params":[{"%s":1,"%s":2},1000]}' % (STATE["ours_t"], STATE["ours_t"])
    import urllib.request
    for s in NODES:
        req = urllib.request.Request(f"http://127.0.0.1:{s.port}", dup.encode(), {"Content-Type": "application/json"})
        try:
            r = urllib.request.urlopen(req, timeout=30).read()
        except urllib.error.HTTPError as e:
            r = e.read()
        log(f"  {s.name} duplicate-key transfer_many: {r[:200]}")
        RESULT[f"dup_{s.name}"] = "error" in json.loads(r)
    time.sleep(3)
    alt(2)
    for txid in (t_ours, t_theirs):
        same("get_transaction", [txid])
    balances()
    step("shields: theirs 50,000,000; ours 40,000,000")
    their_wallet("create_shield", 50_000_000, 1000)
    alt(1)
    OURS.call("create_shield", 40_000_000, 1000)
    alt(4)
    STATE["theirs_z"] = THEIRS.call("get_new_shielded_address")
    STATE["ours_z"] = OURS.call("get_new_shielded_address")
    base.save()
    balances()
    step("shielded transfers: ours -> theirs 9,876,543; theirs -> ours 12,345,678")
    alt(3)
    OURS.call("create_shielded_transfer", STATE["theirs_z"], 9_876_543, 1000)
    alt(1)
    their_wallet("create_shielded_transfer", STATE["ours_z"], 12_345_678, 1000)
    time.sleep(3)
    for s in NODES:
        log(f"  {s.name} unconfirmed notes {s.call('get_wallet_orchard_notes_unconfirmed')}")
    alt(4)
    balances()
    for s in NODES:
        log(f"  {s.name} notes {s.call('get_wallet_orchard_notes')}")
    step("unshields: each 5,000,000")
    their_wallet("create_unshield", 5_000_000, 1000)
    OURS.call("create_unshield", 5_000_000, 1000)
    alt(4)
    balances()
    step("relay across implementations: ours' shielded transfer mined by theirs, theirs' by ours")
    OURS.call("create_shielded_transfer", STATE["theirs_z"], 1_111_111, 2000)
    time.sleep(3)
    mine(THEIRS)
    RESULT["ours_bundle_in_their_block"] = bundles_in(THEIRS.call("get_best_sidechain_block_hash"), THEIRS)
    alt(3)
    their_wallet("create_shielded_transfer", STATE["ours_z"], 2_222_222, 3000)
    time.sleep(3)
    mine(OURS)
    RESULT["their_bundle_in_our_block"] = bundles_in(OURS.call("get_best_sidechain_block_hash"), OURS)
    log(f"  {RESULT}")
    alt(3)
    balances()
    step("withdrawals: the bundle built after the block's transactions")
    THEIRS.call("create_withdrawal", STATE["enf_addr"], 100_000_000, 1000, 10_000)
    OURS.call("create_withdrawal", STATE["enf_addr"], 50_000_000, 1000, 10_000)
    time.sleep(3)
    alt(1)
    same("pending_withdrawal_bundle")
    log(f"  pending: {json.dumps(THEIRS.call('pending_withdrawal_bundle'))[:200]}")
    step("bundle until Confirmed, or dropped and recreated")
    m6id = None
    for i in range(40):
        for s in NODES:
            for x in s.call("get_wallet_stxos"):
                ip = x["inpoint"]
                if "Withdrawal" in ip:
                    m6id = ip["Withdrawal"]["m6id"]
        st = THEIRS.call("get_withdrawal_bundle", m6id) if m6id else None
        if m6id:
            same("get_withdrawal_bundle", [m6id])
        unsucc = [u for u in THEIRS.call("list_utxos") if "UnsuccessfulWithdrawal" in u.get("outpoint", {})]
        if st and st.get("status") in ("Confirmed",):
            RESULT["bundle"] = f"{m6id} Confirmed after {i} blocks"
            break
        if unsucc:
            RESULT["bundle"] = f"{m6id} dropped/failed; {len(unsucc)} UnsuccessfulWithdrawal outputs"
            break
        alt(1)
    log(f"  {RESULT.get('bundle')}; CTIP {base.grpc('ValidatorService/GetCtip', {'sidechainNumber': base.SLOT}).get('ctip')}")
    balances()
    step("coinbase maturity: 50 sidechain blocks with fees")
    start = THEIRS.call("getblockcount")
    STATE["cb_ours_before"] = OURS.call("balance")
    while THEIRS.call("getblockcount") < start + 51:
        alt(1)
    for s, to in ((THEIRS, STATE["ours_t"]), (OURS, STATE["theirs_t"])):
        try:
            log(f"  {s.name} transfer: {s.call('create_transparent_transfer', to, 5_000, 500)}")
        except RuntimeError as e:
            log(f"  {s.name} transfer refused: {str(e)[:160]}")
    time.sleep(3)
    alt(2)
    balances()
    base.save()
    return tail()


FRESH_MNEMONIC = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong"


def tail():
    """Fresh nodes of each implementation, wallet checks, history; then down. Also `tail` on a running stack."""
    step("fresh nodes syncing only from the other implementation (P2P)")
    # theirs exits at startup without a seed (v0.19.3: "Wallet task error: wallet does not have a seed"), so each fresh
    # node gets a mnemonic of its own
    (base.DIR / "fresh.mnemonic").write_text(FRESH_MNEMONIC)
    for kind, peer, name in (("theirs", P["our_p2p"], "theirs-from-ours"), ("ours", P["their_p2p"], "ours-from-theirs")):
        d = base.DIR / name
        base.spawn(name, [base.BIN[kind], "--headless", "--datadir", d, "--network", "regtest", "--mainchain-grpc-url",
                          f"http://127.0.0.1:{P['enf_grpc']}", "--net-addr", "127.0.0.1:49548", "--rpc-addr", "127.0.0.1:49549",
                          "--private-rpc-addr", "127.0.0.1:49549", "--add-peer", f"127.0.0.1:{peer}", "--log-level", "info",
                          "--mnemonic-seed-phrase-path", base.DIR / "fresh.mnemonic"])
        f = base.Side(name, 49549)
        base.wait_for(lambda: f.call("getblockcount") is not None, "rpc", 180, 1)
        base.wait_for(lambda: f.call("get_best_sidechain_block_hash") == THEIRS.call("get_best_sidechain_block_hash"), "sync", 900, 1)
        n = f.call("getblockcount")
        ok = all(f.raw("get_block", [THEIRS.call("get_block_hash", x)]) == THEIRS.raw("get_block", [THEIRS.call("get_block_hash", x)]) for x in range(n))
        log(f"  {name}: synced {n} blocks, every block identical: {ok}")
        RESULT[name] = (n, ok)
        try:
            f.call("stop", timeout=10)
        except Exception:  # noqa: BLE001
            pass
        base.wait_for(lambda: not base.alive(base.pids()[name]), f"{name} stop", 60)
    step("our node with their mnemonic: addresses, notes, balance")
    for _ in range(3):
        THEIRS.call("get_new_transparent_address")
        THEIRS.call("get_new_shielded_address")
    tt, ts = THEIRS.call("get_transparent_wallet_addresses"), THEIRS.call("get_shielded_wallet_addresses")
    base.spawn("seedcheck", [base.BIN["ours"], "--headless", "--datadir", base.DIR / "ours-seedcheck", "--network", "regtest",
                             "--mainchain-grpc-url", f"http://127.0.0.1:{P['enf_grpc']}", "--rpc-addr", "127.0.0.1:49548",
                             "--private-rpc-addr", "127.0.0.1:49548", "--net-addr", "127.0.0.1:49550",
                             "--add-peer", f"127.0.0.1:{P['their_p2p']}", "--mnemonic-seed-phrase-path", base.DIR / "theirs.mnemonic"])
    sc = base.Side("seedcheck", 49548)
    base.wait_for(lambda: sc.call("get_best_sidechain_block_hash") == THEIRS.call("get_best_sidechain_block_hash"), "seedcheck sync", 600, 1)
    for _ in tt:
        sc.call("get_new_transparent_address")
    for _ in ts:
        sc.call("get_new_shielded_address")
    RESULT["addresses"] = (len(tt), sc.call("get_transparent_wallet_addresses") == tt, len(ts), sc.call("get_shielded_wallet_addresses") == ts)
    for m in ("get_wallet_orchard_notes", "get_wallet_orchard_notes_unconfirmed", "balance"):
        a, b = THEIRS.raw(m), sc.raw(m)
        CHECKS["n"] += 1
        if a != b:
            CHECKS["diff"] += 1
            log(f"DIFF {m} (their wallet vs ours with their mnemonic):\n  theirs {a[:600]}\n  ours   {b[:600]}")
        RESULT[m] = a == b
    log(f"  their notes: {THEIRS.call('get_wallet_orchard_notes')}")
    sc.call("stop")
    base.wait_for(lambda: not base.alive(base.pids()["seedcheck"]), "seedcheck stop", 60)
    step("P2P: peers of each")
    for s in NODES:
        log(f"  {s.name} list_peers {s.call('list_peers')}")
    step("whole history, openapi_schema")
    base.compare_history()
    same("openapi_schema")
    log(f"RESULT: checks {CHECKS['n']}, diffs {CHECKS['diff']}, {RESULT}")
    (base.DIR / "theirs-openapi.json").write_bytes(THEIRS.raw("openapi_schema"))
    base.down()
    (base.DIR / "result.log").write_text("\n".join(base.LOG) + "\n")
    return CHECKS["diff"] == 0


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "full"
    if cmd == "down":
        base.down()
    elif cmd == "tail":
        base.load()
        sys.exit(0 if tail() else 1)
    elif cmd == "full":
        try:
            ok = full()
        except Exception:
            (base.DIR / "result.log").write_text("\n".join(base.LOG) + "\n")
            raise
        sys.exit(0 if ok else 1)

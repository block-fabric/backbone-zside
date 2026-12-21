// zSide v0.19 rules (Rules::V0_19, zSide mainnet): thunder-orchard v0.19.3 (61181fe) against b225827. The state
// changes are thunder-rust v0.19's (ported in backbone-thunder, test_thunder_v019.cpp, these tests adapted): the
// authorizations in the merkle root (c607898), coinbase and deposit maturity (b44c853), the bundle built after the
// block's transactions, dropped when not submitted in time, its outputs recreated at UnsuccessfulWithdrawal outpoints
// when it fails or is dropped, fee-density order (ee7c755). zSide's own: the Orchard pool under the new block order
// (value balance in the fee, the frontier and historical root restored on disconnect), the mainnet magic 8d192805,
// P2P 0.19.3 and the 0.19.0 floor, the RPC forms (header roots as strings, nullifier order of the notes RPCs).
#include "test.h"

#include <zside/json.h>
#include <zside/net.h>
#include <zside/node.h>
#include <zside/orchard_ffi.h>
#include <zside/state.h>
#include <zside/wallet.h>

#include <bt/crypto.h>

#include <cstring>
#include <functional>

using namespace zside;
using bt::kv::MemStore;
using bt::kv::Txn;

namespace {

bt::frost::SigningKey key(const std::string& label)
{
    auto h = bt::sha512(bt::ByteSpan((const uint8_t*)label.data(), label.size()));
    return bt::frost::SigningKey{bt::frost::reduce_wide(h)};
}
Address addr(const bt::frost::SigningKey& k) { return address_from_vk(k.verifying_key()); }
Output value_out(const Address& a, uint64_t v) { return Output{a, Content{Content::Value, v, 0, {}}}; }
Output withdrawal_out(const Address& a, uint64_t v, uint64_t fee, const std::string& main)
{
    Content c;
    c.kind = Content::Withdrawal;
    c.value = v;
    c.main_fee = fee;
    c.main_address = *bt::btc::Address::parse(main);
    return Output{a, c};
}
void sign(AuthorizedTransaction& at, const std::vector<bt::frost::SigningKey>& keys)
{
    at.authorizations.clear();
    auto msg = at.transaction.canonical_bytes(); // the proof is #[borsh(skip)]: set later by the chain builder
    for (auto& k : keys) at.authorizations.push_back(Authorization{k.verifying_key(), k.sign(msg)});
}
AuthorizedTransaction spend(const std::vector<std::pair<OutPoint, Output>>& ins, const std::vector<Output>& outs, const std::vector<bt::frost::SigningKey>& keys)
{
    AuthorizedTransaction at;
    for (auto& [op, o] : ins) at.transaction.inputs.emplace_back(op, pointed_output_hash(op, o));
    at.transaction.outputs = outs;
    sign(at, keys);
    return at;
}

const char* P2WPKH = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";                         // 22-byte script
const char* P2TR = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"; // 34-byte script (P2TR, BIP-350)

/** A chain under the v0.19 rules, connected in their order (net_task.rs connect_tip_): 2WPD, transactions, header,
 *  bundle construction. Every block has a mainchain block of its own as prev_main, one height up. */
struct Chain {
    MemStore store;
    State st;
    uint32_t main_height = 1000;
    uint32_t main_counter = 1;
    struct Connected {
        Header header;
        Body body;
        bt::mainchain::TwoWayPegData d;
    };
    std::vector<Connected> blocks;

    Chain() { st.rules = Rules::V0_19; }

    Hash32 next_main()
    {
        Hash32 h;
        h[0] = uint8_t(main_counter);
        h[1] = uint8_t(main_counter >> 8);
        h[31] = 0xbb;
        main_counter++;
        return h;
    }

    /** Builds, roots and connects a block whose window holds `events` (in its own prev_main block); throws StateError. */
    Header connect(const std::vector<AuthorizedTransaction>& txs, const std::vector<bt::mainchain::BlockEvent>& events = {},
                   Coinbase cb = {}, bool commit_auths = true)
    {
        Txn t(store);
        Hash32 main = next_main();
        uint32_t prev_main_height = main_height++;
        bt::mainchain::TwoWayPegData d;
        std::vector<uint32_t> heights;
        if (!events.empty()) {
            bt::mainchain::BlockInfo bi;
            bi.events = events;
            d.block_info.emplace_back(main, bi);
            heights.push_back(prev_main_height);
        }
        st.connect_2wpd(t, d, heights);
        Body b = Body::from_authorized(txs, cb);
        auto acc = st.accumulator(t); // after the 2WPD: the proofs the block's txs carry
        for (auto& tx : b.transactions) {
            std::vector<bt::utreexo::NodeHash> targets;
            for (auto& [op, uh] : tx.inputs) targets.push_back(bt::utreexo::NodeHash::some(uh));
            auto p = acc.prove(targets);
            if (!p) throw StateError("prove (test builder)");
            tx.proof = *p;
        }
        Header h;
        h.prev_side_hash = st.tip(t);
        h.prev_main_hash = main;
        h.merkle_root = commit_auths ? compute_merkle_root(b.coinbase, b.transactions, b.authorizations) : compute_merkle_root(b.coinbase, b.transactions);
        auto pre = st.prevalidate(t, h, b, prev_main_height, State::CheckOpts{true, false});
        h.roots = pre.roots_after;
        pre = st.prevalidate(t, h, b, prev_main_height, State::CheckOpts{}); // every check
        st.connect_prevalidated(t, h, b, pre);
        st.connect_header(t, h);
        st.maybe_create_withdrawal_bundle(t);
        t.commit();
        blocks.push_back({h, b, d});
        return h;
    }

    /** net_task.rs disconnect_tip_ (v0.19), without the accumulator snapshot the node puts back. */
    void disconnect()
    {
        auto c = blocks.back();
        blocks.pop_back();
        Txn t(store);
        st.disconnect_withdrawal_bundle_creation(t);
        st.disconnect_tip(t, c.header, c.body);
        st.disconnect_2wpd(t, c.d);
        st.disconnect_tip_header(t, c.header);
        t.commit();
    }

    void empty_blocks(int n)
    {
        for (int i = 0; i < n; i++) connect({});
    }

    std::optional<std::pair<OutPoint, Output>> find_utxo(const Address& a)
    {
        Txn t(store);
        for (auto& [op, o] : st.utxos(t))
            if (o.address == a) return std::make_pair(op, o);
        return std::nullopt;
    }
    std::optional<Output> utxo(const OutPoint& op)
    {
        Txn t(store);
        return st.utxo(t, op);
    }
    std::optional<SpentOutput> stxo(const OutPoint& op)
    {
        Txn t(store);
        return st.stxo(t, op);
    }
    std::optional<Hash32> pending()
    {
        Txn t(store);
        return st.pending_bundle_m6id(t);
    }
    std::optional<std::pair<WithdrawalBundleInfo, RollBack<BundleStatus>>> bundle(const Hash32& m6id)
    {
        Txn t(store);
        return st.bundle(t, m6id);
    }
    uint32_t height()
    {
        Txn t(store);
        return *st.height(t);
    }
    uint64_t wealth()
    {
        Txn t(store);
        return st.sidechain_wealth(t);
    }
};

bt::mainchain::BlockEvent deposit_event(const Address& a, uint64_t value, uint8_t txid_byte)
{
    bt::mainchain::Deposit d;
    d.txid[0] = txid_byte;
    d.txid[31] = 0x5d;
    d.vout = 0;
    std::string s = a.to_base58();
    d.address.assign(s.begin(), s.end());
    d.value_sats = value;
    return d;
}

bt::mainchain::BlockEvent bundle_event(const Hash32& m6id, bt::mainchain::BundleStatus s)
{
    bt::mainchain::WithdrawalBundleEvent e;
    e.m6id = m6id;
    e.status = s;
    return e;
}

bool rejects(const std::function<void()>& f, const std::string& what)
{
    try {
        f();
    } catch (const StateError& e) {
        if (std::string(e.what()).find(what) != std::string::npos) return true;
        std::fprintf(stderr, "  rejected for another reason: %s\n", e.what());
        return false;
    }
    return false;
}

/** A deposit of `value` to `k`, matured: the chain is DEPOSIT_MATURITY mainchain blocks further. */
std::pair<OutPoint, Output> matured_deposit(Chain& c, const bt::frost::SigningKey& k, uint64_t value, uint8_t txid_byte)
{
    c.connect({}, {deposit_event(addr(k), value, txid_byte)});
    c.empty_blocks(int(DEPOSIT_MATURITY));
    return *c.find_utxo(addr(k));
}

} // namespace

TEST(v019_merkle_root_commits_to_authorizations)
{
    // types/block/body.rs (c607898): HashComponents gains blake3(borsh(authorizations)); the txs commitment is zSide's
    // plain CBMT of the tx merkle roots, as before
    auto k = key("v019-auth");
    AuthorizedTransaction tx = spend({}, {value_out(addr(k), 0)}, {});
    Body b = Body::from_authorized({tx}, {});
    Hash32 two = compute_merkle_root(b.coinbase, b.transactions);
    Hash32 three = compute_merkle_root(b.coinbase, b.transactions, b.authorizations);
    CHECK(two != three);
    // by hand, for a block with no transactions: blake3(cb_root || CBMT() || blake3(borsh(empty Vec)))
    {
        Body only_cb;
        Writer e;
        e.borsh_len(0);
        Writer x;
        x.raw(coinbase_merkle_root(only_cb.coinbase));
        x.raw(Hash32{}); // the CBMT of no leaves: the default node
        CHECK(bt::blake3(x.buf) == compute_merkle_root(only_cb.coinbase, {}));
        x.raw(bt::blake3(e.buf));
        CHECK(bt::blake3(x.buf) == compute_merkle_root(only_cb.coinbase, {}, {}));
    }
    // an authorization of its own changes the root, even one no input needs
    std::vector<Authorization> extra{Authorization{k.verifying_key(), k.sign(tx.transaction.canonical_bytes())}};
    CHECK(compute_merkle_root(b.coinbase, b.transactions, extra) != three);
    // a block whose header root leaves the authorizations out is refused under v0.19
    Chain c;
    c.connect({});
    auto dep = matured_deposit(c, k, 5000, 1);
    auto pay = spend({dep}, {value_out(addr(k), 4000)}, {k});
    CHECK(rejects([&] { c.connect({pay}, {}, {}, false); }, "InvalidBody"));
    c.connect({pay});
}

TEST(v019_coinbase_maturity)
{
    // mod.rs validate_tx_input_maturity: spend_height - coinbase_height >= COINBASE_MATURITY
    Chain c;
    auto miner = key("v019-miner");
    auto k = key("v019-cb-payer");
    c.connect({});
    auto dep = matured_deposit(c, k, 10000, 2);
    auto pay = spend({dep}, {value_out(addr(k), 9700)}, {k});
    Coinbase cb;
    cb.outputs.push_back(value_out(addr(miner), 300));
    c.connect({pay}, {}, cb);
    const uint32_t cb_height = c.height();
    auto cbu = *c.find_utxo(addr(miner));
    CHECK(cbu.first.kind == OutPoint::Coinbase);
    {
        Txn t(c.store);
        CHECK(c.st.coinbase_height(t, cbu.first.txid) == std::optional<uint32_t>(cb_height));
    }
    c.empty_blocks(int(COINBASE_MATURITY) - 2); // next block at cb_height + 49
    auto use = spend({cbu}, {value_out(addr(miner), 300)}, {miner});
    CHECK(rejects([&] { c.connect({use}); }, "ImmatureOutPoint: coinbase"));
    c.connect({});
    CHECK_EQ(c.height() + 1 - cb_height, COINBASE_MATURITY);
    c.connect({use});
    Hash32 last_cb = c.blocks.back().header.coinbase_txid();
    {
        Txn t(c.store);
        CHECK(c.st.coinbase_height(t, last_cb).has_value());
    }
    c.disconnect();
    Txn t(c.store);
    CHECK(!c.st.coinbase_height(t, last_cb).has_value());
    CHECK(c.st.coinbase_height(t, cbu.first.txid).has_value());
}

TEST(v019_deposit_maturity_and_heights)
{
    Chain c;
    auto k = key("v019-dep");
    c.connect({});
    const uint32_t dep_main_height = c.main_height;
    c.connect({}, {deposit_event(addr(k), 7000, 3)});
    auto dep = *c.find_utxo(addr(k));
    {
        Txn t(c.store);
        CHECK(c.st.deposit_main_height(t, dep.first.txid) == std::optional<uint32_t>(dep_main_height));
        CHECK(!c.st.input_mature(t, dep.first, 0, dep_main_height + DEPOSIT_MATURITY - 1));
        CHECK(c.st.input_mature(t, dep.first, 0, dep_main_height + DEPOSIT_MATURITY));
    }
    auto use = spend({dep}, {value_out(addr(k), 7000)}, {k});
    c.empty_blocks(int(DEPOSIT_MATURITY) - 2); // the next block's prev_main is 49 above the deposit
    CHECK(rejects([&] { c.connect({use}); }, "ImmatureOutPoint: deposit"));
    c.connect({});
    c.connect({use});
    Chain d;
    d.connect({});
    d.connect({}, {deposit_event(addr(k), 7000, 3)});
    d.disconnect();
    Txn t(d.store);
    CHECK(!d.st.deposit_main_height(t, dep.first.txid).has_value());
    CHECK(!d.st.utxo(t, dep.first).has_value());
    // under v0.18 (betanet) there is no maturity
    State s18;
    CHECK(s18.input_mature(t, dep.first, 0, 0));
}

TEST(v019_bundle_built_after_txs_and_dropped_when_not_submitted)
{
    Chain c;
    auto k = key("v019-wd");
    c.connect({});
    auto dep = matured_deposit(c, k, 20000, 4);
    const uint64_t wealth = c.wealth();
    CHECK_EQ(wealth, uint64_t{20000});
    auto wd = spend({dep}, {withdrawal_out(addr(k), 15000, 1000, P2WPKH), value_out(addr(k), 4000)}, {k});
    c.connect({wd});
    const uint32_t built = c.height();
    OutPoint wop{OutPoint::Regular, wd.transaction.txid(), 0};
    auto m6id = c.pending();
    CHECK(m6id.has_value());
    CHECK(!c.utxo(wop).has_value());
    auto s = c.stxo(wop);
    CHECK(s && s->inpoint.kind == InPoint::Withdrawal && s->inpoint.id == *m6id);
    CHECK_EQ(c.bundle(*m6id)->second.latest().height, built);
    CHECK_EQ(c.wealth(), wealth - 16000);
    c.empty_blocks(int(WITHDRAWAL_BUNDLE_FAILURE_GAP) - 1);
    CHECK(c.pending() == m6id);
    c.connect({});
    const uint32_t dropped = c.height();
    CHECK_EQ(dropped, built + WITHDRAWAL_BUNDLE_FAILURE_GAP);
    CHECK(!c.pending().has_value());
    CHECK(c.bundle(*m6id)->second.latest().value == BundleStatus::Dropped);
    OutPoint rec = OutPoint::unsuccessful_withdrawal(*m6id, dropped, 0);
    auto ro = c.utxo(rec);
    CHECK(ro && ro->content.kind == Content::Withdrawal && ro->content.value == 15000);
    CHECK(c.stxo(wop).has_value());
    CHECK_EQ(c.wealth(), wealth);
    {
        Txn t(c.store);
        auto dr = c.st.dropped_bundles(t);
        CHECK(dr && dr->latest().value == *m6id && dr->latest().height == dropped);
    }
    c.disconnect();
    CHECK(c.pending() == m6id);
    CHECK(!c.utxo(rec).has_value());
    CHECK(c.bundle(*m6id)->second.latest().value == BundleStatus::Pending);
    c.connect({});
    CHECK(c.utxo(rec).has_value());
    // withdrawal outputs are spendable under v0.19 (b225827 refused SpendWithdrawalOutput)
    auto cancel = spend({{rec, *ro}}, {value_out(addr(k), 16000)}, {k});
    c.connect({cancel});
    CHECK(!c.utxo(rec).has_value());
    CHECK_EQ(c.wealth(), wealth);
    c.empty_blocks(int(WITHDRAWAL_BUNDLE_FAILURE_GAP));
    CHECK(!c.pending().has_value());
}

TEST(v019_recreated_outputs_rebundled_after_gap)
{
    Chain c;
    auto k = key("v019-rebundle");
    c.connect({});
    auto dep = matured_deposit(c, k, 9000, 5);
    auto wd = spend({dep}, {withdrawal_out(addr(k), 8000, 500, P2TR)}, {k});
    c.connect({wd});
    auto first = *c.pending();
    c.empty_blocks(int(WITHDRAWAL_BUNDLE_FAILURE_GAP));
    const uint32_t dropped = c.height();
    OutPoint rec = OutPoint::unsuccessful_withdrawal(first, dropped, 0);
    CHECK(c.utxo(rec).has_value());
    c.empty_blocks(int(WITHDRAWAL_BUNDLE_FAILURE_GAP) - 1);
    CHECK(!c.pending().has_value());
    c.connect({});
    auto second = c.pending();
    CHECK(second.has_value() && *second != first);
    auto b = c.bundle(*second);
    CHECK(b && b->first.bundle.spend_utxos.count(rec) == 1);
    CHECK(!c.utxo(rec).has_value());
    c.disconnect();
    CHECK(!c.pending().has_value());
    CHECK(c.utxo(rec).has_value());
    CHECK(!c.bundle(*second).has_value());
}

TEST(v019_submitted_failed_confirmed_events)
{
    Chain c;
    auto k = key("v019-events");
    c.connect({});
    auto dep = matured_deposit(c, k, 30000, 6);
    auto wd = spend({dep}, {withdrawal_out(addr(k), 10000, 1000, P2WPKH), value_out(addr(k), 19000)}, {k});
    c.connect({wd});
    auto m6id = *c.pending();
    OutPoint wop{OutPoint::Regular, wd.transaction.txid(), 0};
    c.connect({}, {bundle_event(m6id, bt::mainchain::BundleStatus::Submitted)});
    CHECK(!c.pending().has_value());
    CHECK(c.bundle(m6id)->second.latest().value == BundleStatus::Submitted);
    CHECK(c.stxo(wop).has_value());
    c.connect({}, {bundle_event(m6id, bt::mainchain::BundleStatus::Failed)});
    const uint32_t failed = c.height();
    CHECK(c.bundle(m6id)->second.latest().value == BundleStatus::Failed);
    OutPoint rec = OutPoint::unsuccessful_withdrawal(m6id, failed, 0);
    CHECK(c.utxo(rec).has_value());
    CHECK(c.stxo(wop).has_value());
    CHECK_EQ(c.wealth(), uint64_t{30000});
    {
        Txn t(c.store);
        auto lf = c.st.latest_failed_bundle(t);
        CHECK(lf && lf->first == failed && lf->second == m6id);
    }
    c.disconnect();
    CHECK(!c.utxo(rec).has_value());
    CHECK(c.bundle(m6id)->second.latest().value == BundleStatus::Submitted);
    c.connect({}, {bundle_event(m6id, bt::mainchain::BundleStatus::Confirmed)});
    CHECK(c.bundle(m6id)->second.latest().value == BundleStatus::Confirmed);
    CHECK(c.stxo(wop).has_value());
    CHECK_EQ(c.wealth(), uint64_t{30000 - 11000});
    c.disconnect();
    CHECK(c.bundle(m6id)->second.latest().value == BundleStatus::Submitted);
}

TEST(v019_confirming_a_dropped_bundle_is_invalid)
{
    Chain c;
    auto k = key("v019-unexpected");
    c.connect({});
    auto dep = matured_deposit(c, k, 9000, 7);
    c.connect({spend({dep}, {withdrawal_out(addr(k), 8000, 500, P2WPKH)}, {k})});
    auto m6id = *c.pending();
    c.empty_blocks(int(WITHDRAWAL_BUNDLE_FAILURE_GAP)); // dropped
    c.connect({}, {bundle_event(m6id, bt::mainchain::BundleStatus::Submitted)});
    CHECK(c.bundle(m6id)->second.latest().value == BundleStatus::SubmittedUnexpected);
    CHECK(rejects([&] { c.connect({}, {bundle_event(m6id, bt::mainchain::BundleStatus::Confirmed)}); }, "UnexpectedWithdrawalBundleConfirmed"));
}

TEST(v019_bundle_outputs_by_fee_density)
{
    // types/lib.rs Ord for AggregatedWithdrawal (ee7c755): main_fee / script length first. A pays 1000 for a 22-byte
    // script (45.5/byte), B 1200 for a 34-byte one (35.3/byte): v0.19 puts A first, b225827 (fee first) B.
    MemStore store;
    State st;
    auto k = key("v019-density");
    {
        Txn t(store);
        auto put = [&](const OutPoint& op, const Output& o) {
            Writer w;
            bincode(w, o);
            auto key = op.key();
            t.put(State::T_UTXOS, bt::ByteSpan(key.data(), op.key_len()), w.buf);
        };
        Hash32 a, b;
        a[0] = 1;
        b[0] = 2;
        put(OutPoint{OutPoint::Regular, a, 0}, withdrawal_out(addr(k), 5000, 1000, P2WPKH));
        put(OutPoint{OutPoint::Regular, b, 0}, withdrawal_out(addr(k), 5000, 1200, P2TR));
        t.commit();
    }
    Txn t(store);
    const Bytes spk_a = bt::btc::Address::parse(P2WPKH)->script_pubkey(), spk_b = bt::btc::Address::parse(P2TR)->script_pubkey();
    st.rules = Rules::V0_19;
    auto b19 = st.collect_withdrawal_bundle(t, 10);
    CHECK(b19 && b19->outputs.size() == 4);
    CHECK(b19->outputs[2].script_pubkey == spk_a && b19->outputs[3].script_pubkey == spk_b);
    st.rules = Rules::V0_18;
    auto b18 = st.collect_withdrawal_bundle(t, 10);
    CHECK(b18 && b18->outputs[2].script_pubkey == spk_b && b18->outputs[3].script_pubkey == spk_a);
}

TEST(v019_unsuccessful_withdrawal_outpoint_codecs)
{
    // types/transaction/outpoint.rs (ee7c755): variant 3 { m6id, height, vout }; OutPointKey 41 bytes, zero-padded
    // (their outpoint_key test: every variant's borsh form at most OUTPOINT_KEY_SIZE = 41)
    Hash32 m6id;
    for (int i = 0; i < 32; i++) m6id[i] = uint8_t(i);
    OutPoint op = OutPoint::unsuccessful_withdrawal(m6id, 0x01020304, 7);
    Bytes b = borsh_bytes(op);
    CHECK_EQ(b.size(), size_t{41});
    CHECK_EQ(b[0], uint8_t{3});
    CHECK_EQ(b[33], uint8_t{0x04});
    CHECK_EQ(b[37], uint8_t{7});
    auto k = op.key();
    CHECK(Bytes(k.begin(), k.end()) == b);
    CHECK_EQ(op.key_len(), size_t{41});
    OutPoint mx = OutPoint::unsuccessful_withdrawal(Hash32{}, UINT32_MAX, UINT32_MAX);
    CHECK(borsh_bytes(mx).size() <= 41);
    auto rk = OutPoint{OutPoint::Regular, m6id, 7}.key();
    CHECK(rk[37] == 0 && rk[40] == 0);
    Reader r(b);
    CHECK(borsh_de_outpoint(r) == op);
    Writer w;
    bincode(w, op);
    Reader rb(w.buf);
    CHECK(de_outpoint(rb) == op);
    CHECK_EQ(w.buf.size(), size_t{4 + 8 + 32 + 4 + 4});
    OutPoint dep{OutPoint::Deposit, m6id, 9};
    CHECK(dep < op);
    CHECK(OutPoint::unsuccessful_withdrawal(m6id, 1, 9) < OutPoint::unsuccessful_withdrawal(m6id, 2, 0));
    CHECK(OutPoint::unsuccessful_withdrawal(m6id, 2, 0) < OutPoint::unsuccessful_withdrawal(m6id, 2, 1));
    // serde JSON: {"UnsuccessfulWithdrawal": {"m6id": <txid display>, "height", "vout"}} and back
    UniValue j = json::outpoint(op);
    CHECK_EQ(j.write(), std::string("{\"UnsuccessfulWithdrawal\":{\"m6id\":\"") + bt::hex_encode_rev(m6id.span()) +
                            "\",\"height\":16909060,\"vout\":7}}");
    CHECK(json::parse_outpoint(j) == op);
}

TEST(v019_orchard_shield_under_the_new_order)
{
    // The Orchard pool under v0.19 (thunder-orchard v0.19.3 lib/state/block.rs): the value balance still enters the
    // fee in validate_filled_transaction; the frontier and its historical root are put in connect_prevalidated under
    // the block hash (before connect_header), and restored / deleted by disconnect_tip_body.
    Chain c;
    auto k = key("v019-shield");
    auto miner = key("v019-shield-miner");
    c.connect({});
    auto dep = matured_deposit(c, k, 100000, 8);
    // a real shield bundle from the reference crates: outputs only, the empty anchor (their path without a note)
    bt::ByteArray<32> seed;
    for (int i = 0; i < 32; i++) seed[i] = uint8_t(i * 7 + 1);
    bt::ByteArray<32> sk;
    bt::ByteArray<96> fvk;
    bt::ByteArray<43> to;
    REQUIRE(zs_sk_from_zip32_seed(seed.data(), 32, 0, 0, sk.data()) == 0);
    REQUIRE(zs_fvk(sk.data(), fvk.data()) == 0);
    REQUIRE(zs_address(fvk.data(), 0, 0, to.data()) == 0);
    zs_init_prover();
    ZsBuilder* bl = zs_builder_new(0x02, true, orchard_empty_root().data(), fvk.data(), 1);
    REQUIRE(bl != nullptr);
    REQUIRE(zs_builder_add_output(bl, to.data(), 60000, nullptr) == 0);
    int32_t err = 0;
    ZsUnsigned* u = zs_builder_build(bl, &err);
    zs_builder_free(bl);
    REQUIRE(u != nullptr);
    auto read_bundle = [](const uint8_t* p, size_t n, bool with_auth) {
        Reader r(bt::ByteSpan(p, n));
        OrchardBundle b;
        b.actions.resize(r.u32());
        for (auto& a : b.actions) {
            a.nf = r.array<32>();
            a.rk = r.array<32>();
            a.cmx = r.array<32>();
            a.epk = r.array<32>();
            a.enc = r.array<580>();
            a.out = r.array<80>();
            a.cv = r.array<32>();
            a.spend_auth_sig = r.array<64>();
        }
        b.flags = r.u8();
        b.value_balance = int64_t(r.u64());
        b.anchor = r.array<32>();
        if (with_auth) {
            b.proof = r.raw(r.u32());
            b.binding_sig = r.array<64>();
        }
        return b;
    };
    uint8_t* buf = nullptr;
    size_t len = 0;
    REQUIRE(zs_unsigned_effects(u, &buf, &len) == 0);
    AuthorizedTransaction at;
    at.transaction.inputs.emplace_back(dep.first, pointed_output_hash(dep.first, dep.second));
    at.transaction.outputs.push_back(value_out(addr(k), 39000));
    at.transaction.orchard_bundle = read_bundle(buf, len, false);
    zs_buffer_free(buf, len);
    CHECK_EQ(at.transaction.orchard_bundle->value_balance, int64_t{-60000});
    Hash32 sighash = at.transaction.txid();
    REQUIRE(zs_unsigned_finish(u, sighash.data(), sk.data(), 1, &buf, &len) == 0);
    at.transaction.orchard_bundle = read_bundle(buf, len, true);
    zs_buffer_free(buf, len);
    CHECK(at.transaction.txid() == sighash);
    sign(at, {k});
    // fee = 100000 - (39000 + 60000) = 1000; a coinbase of 1001 is too much, 1000 is fine
    Hash32 empty_root, root_before;
    {
        Txn t(c.store);
        empty_root = c.st.orchard_frontier_root(t);
        CHECK_EQ(c.st.validate_transaction(t, at, c.main_height), uint64_t{1000});
    }
    CHECK(empty_root == orchard_empty_root());
    Coinbase too_much, enough;
    too_much.outputs.push_back(value_out(addr(miner), 1001));
    enough.outputs.push_back(value_out(addr(miner), 1000));
    CHECK(rejects([&] { c.connect({at}, {}, too_much); }, "NotEnoughFees"));
    const size_t roots_before = [&] {
        Txn t(c.store);
        return c.st.orchard_historical_roots(t).size();
    }();
    Header h = c.connect({at}, {}, enough);
    Hash32 root_after;
    {
        Txn t(c.store);
        root_after = c.st.orchard_frontier_root(t);
        CHECK(root_after != empty_root);
        CHECK(c.st.orchard_historical_root(t, root_after));
        CHECK_EQ(c.st.orchard_historical_roots(t).size(), roots_before + 1);
        bool keyed_by_block = false;
        for (auto& [r, blk] : c.st.orchard_historical_roots(t))
            if (r == root_after) keyed_by_block = blk == std::optional<Hash32>(h.hash());
        CHECK(keyed_by_block);
    }
    // disconnect_tip_body restores the frontier and deletes the block's root (the v0.19 split must keep doing it)
    c.disconnect();
    {
        Txn t(c.store);
        CHECK(c.st.orchard_frontier_root(t) == empty_root);
        CHECK(!c.st.orchard_historical_root(t, root_after));
        CHECK_EQ(c.st.orchard_historical_roots(t).size(), roots_before);
        CHECK(c.st.utxo(t, dep.first).has_value());
    }
    Header h2 = c.connect({at}, {}, enough);
    CHECK(h2.merkle_root == h.merkle_root); // a new prev_main, the same body
    Txn t(c.store);
    CHECK(c.st.orchard_frontier_root(t) == root_after);
}

TEST(v019_mainnet_params)
{
    // lib/net/peer/message.rs (v0.19.0): Mainnet => 0b0000_0101 on the "ZSIDE" prefix 8d 19 28; Betanet's 0b0100
    auto m = net::magic_bytes(net::Network::Mainnet);
    CHECK_EQ(bt::hex_encode(bt::ByteSpan(m.data(), 4)), std::string("8d192805"));
    auto b = net::magic_bytes(net::Network::Betanet);
    CHECK_EQ(bt::hex_encode(bt::ByteSpan(b.data(), 4)), std::string("8d192804"));
    CHECK_EQ(net::DEFAULT_PORT, uint16_t{4098});
    auto v = net::network_version(net::Network::Mainnet);
    CHECK(v.major == 0 && v.minor == 19 && v.patch == 3);
    CHECK_EQ(net::network_version(net::Network::Regtest).minor, uint64_t{19});
    CHECK_EQ(net::network_version(net::Network::Betanet).minor, uint64_t{18});
    CHECK_EQ(std::string(net::network_name(net::Network::Mainnet)), std::string("mainnet"));
    // 19297c1: a peer below 0.19.0 is refused
    CHECK(net::version_less({0, 18, 3}, net::MIN_PEER_VERSION));
    CHECK(!net::version_less({0, 19, 0}, net::MIN_PEER_VERSION));
    CHECK(!net::version_less({1, 0, 0}, net::MIN_PEER_VERSION));
    // the default network is mainnet, under the v0.19 rules; betanet keeps b225827's; upstream's other networks v0.19
    NodeConfig cfg;
    CHECK(cfg.network == net::Network::Mainnet);
    CHECK(cfg.effective_rules() == Rules::V0_19);
    cfg.network = net::Network::Regtest;
    CHECK(cfg.effective_rules() == Rules::V0_19);
    cfg.network = net::Network::Betanet;
    CHECK(cfg.effective_rules() == Rules::V0_18);
    cfg.rules = Rules::V0_19;
    CHECK(cfg.effective_rules() == Rules::V0_19);
}

TEST(v019_rpc_forms)
{
    // c8c195b: header roots as DisplayFromStr strings; b225827's array form still parses
    Header h;
    h.merkle_root[0] = 1;
    Hash32 r;
    r[0] = 0xab;
    r[31] = 0xcd;
    h.roots.push_back(bt::utreexo::NodeHash::some(r));
    UniValue j = json::header(h);
    REQUIRE(j["roots"].isArray() && j["roots"][0].isStr());
    CHECK_EQ(j["roots"][0].get_str(), bt::hex_encode(r));
    CHECK(json::parse_header(j).roots == h.roots);
    UniValue old = j;
    UniValue arr(UniValue::VARR);
    arr.push_back(json::node_hash(h.roots[0]));
    old.pushKV("roots", arr);
    CHECK(json::parse_header(old).roots == h.roots);
    // get_wallet_orchard_notes order: BTreeMap<Nullifier, _>, pasta Fp::cmp = the little-endian repr compared from the
    // last byte down
    Hash32 a, b;
    a[0] = 0xff; // small field element
    b[31] = 0x01; // larger: its top byte is set
    CHECK(nullifier_less(a, b));
    CHECK(!nullifier_less(b, a));
    Hash32 c = b;
    c[0] = 1;
    CHECK(nullifier_less(b, c));
    CHECK(!nullifier_less(a, a));
}

// ------------------------------------------------------------------ the 2WPD window of a disconnected block
// thunder-orchard c53f8fd (= thunder-rust 3c26d98, v0.19.3): a block's disconnect undoes the mainchain blocks after its
// parent's prev_main_hash up to its own, the batch reorg_to_tip connected. As backbone-thunder 070dc35
// (test_thunder_reorg_2wpd.cpp), through the node's own mainchain handling on an in-memory store.
namespace {

Hash32 M(uint32_t height, uint8_t branch = 0)
{
    Hash32 h;
    h[0] = uint8_t(height);
    h[1] = uint8_t(height >> 8);
    h[2] = branch;
    h[31] = 0x2d;
    return h;
}

struct PegLab {
    Node node;
    std::map<Hash32, Header> side;

    explicit PegLab(Rules r) : node(config(r)) { node.attach_store(std::make_unique<bt::kv::MemStore>()); }
    static NodeConfig config(Rules r)
    {
        NodeConfig c;
        c.network = net::Network::Regtest;
        c.rules = r;
        return c;
    }

    void main(const Hash32& h, const std::optional<Hash32>& prev, std::optional<Hash32> commitment = std::nullopt,
              std::vector<bt::mainchain::BlockEvent> events = {})
    {
        Txn t(node.store());
        bt::mainchain::BlockHeaderInfo hi;
        hi.block_hash = h;
        hi.prev_block_hash = prev ? *prev : Hash32{};
        hi.height = prev ? node.archive().need_main(t, *prev).height + 1 : 0;
        hi.work[0] = 1;
        node.archive().put_main_header_info(t, hi);
        bt::mainchain::BlockInfo bi;
        bi.bmm_commitment = commitment;
        bi.events = std::move(events);
        node.archive().put_main_block_info(t, h, bi);
        t.commit();
    }

    bt::mainchain::TwoWayPegData window(const Txn& t, const Hash32& prev_main, const std::optional<Hash32>& parent)
    {
        std::optional<Hash32> stop;
        if (parent) stop = side.at(*parent).prev_main_hash;
        std::vector<Hash32> anc;
        for (Hash32 cur = prev_main; !cur.is_zero() && cur != stop; cur = node.archive().need_main(t, cur).prev) anc.push_back(cur);
        bt::mainchain::TwoWayPegData d;
        for (auto it = anc.rbegin(); it != anc.rend(); ++it) d.block_info.emplace_back(*it, node.archive().main_block_info(t, *it));
        return d;
    }

    Header make(const Hash32& prev_main)
    {
        Header h;
        std::optional<Hash32> parent = node.tip();
        h.prev_side_hash = parent;
        h.prev_main_hash = prev_main;
        Body b;
        h.merkle_root = node.state().v019() ? compute_merkle_root(b.coinbase, {}, b.authorizations) : compute_merkle_root(b.coinbase, {});
        Txn t(node.store());
        auto& st = node.state();
        PrevalidatedBlock pre;
        if (st.v019()) {
            auto d = window(t, prev_main, parent);
            std::vector<uint32_t> heights;
            for (auto& [m, _] : d.block_info) heights.push_back(node.archive().need_main(t, m).height);
            st.connect_2wpd(t, d, heights);
            pre = st.prevalidate(t, h, b, node.archive().need_main(t, prev_main).height, State::CheckOpts{true, false});
        } else {
            pre = st.prevalidate(t, h, b, State::CheckOpts{true, false});
        }
        t.abort();
        h.roots = pre.roots_after;
        return h;
    }
    Hash32 receive(const Header& h)
    {
        node.receive_block(h, Body{});
        side[h.hash()] = h;
        return h.hash();
    }
    Hash32 sibling(const Header& like, const Hash32& parent, const Hash32& prev_main)
    {
        Header h = like;
        h.prev_side_hash = parent;
        h.prev_main_hash = prev_main;
        return receive(h);
    }
    bool sync(const Hash32& tip) { return node.sync_to_mainchain_tip(tip); }
};

const Hash32 M6ID = [] {
    Hash32 h;
    h[0] = 0x66;
    h[31] = 0x6d;
    return h;
}();

bt::mainchain::Deposit peg_deposit(const Address& a, uint64_t value)
{
    bt::mainchain::Deposit d;
    d.txid[0] = 0xd1;
    d.txid[31] = 0x5d;
    std::string s = a.to_base58();
    d.address.assign(s.begin(), s.end());
    d.value_sats = value;
    return d;
}

struct PegChain {
    Hash32 s0, s1, s2;
    Header empty_after_s1;
    Address to;
    uint64_t value = 21'000'000;
};

PegChain build(PegLab& l)
{
    PegChain c;
    c.to.b[0] = 0xa7;
    l.main(M(0), std::nullopt);
    l.main(M(1), M(0));
    c.s0 = l.receive(l.make(M(1)));
    l.main(M(2), M(1), c.s0);
    CHECK(l.sync(M(2)));
    CHECK(l.node.tip() == c.s0);
    bt::mainchain::WithdrawalBundleEvent we;
    we.m6id = M6ID;
    we.status = bt::mainchain::BundleStatus::Submitted;
    l.main(M(3), M(2), std::nullopt, {we});
    l.main(M(4), M(3), std::nullopt, {peg_deposit(c.to, c.value)});
    c.s1 = l.receive(l.make(M(4)));
    l.main(M(5), M(4), c.s1);
    CHECK(l.sync(M(5)));
    CHECK(l.node.tip() == c.s1);
    c.empty_after_s1 = l.make(M(5));
    c.s2 = l.receive(c.empty_after_s1);
    l.main(M(6), M(5), c.s2);
    CHECK(l.sync(M(6)));
    CHECK(l.node.tip() == c.s2);
    CHECK_EQ(*l.node.height(), 2u);
    return c;
}

void check_peg_history(PegLab& l, const PegChain& c)
{
    bool found = false;
    for (auto& [op, o] : l.node.utxos())
        if (o.address == c.to) found = o.get_value() == c.value;
    CHECK(found);
    CHECK_EQ(l.node.sidechain_wealth(), c.value);
    auto b = l.node.withdrawal_bundle(M6ID);
    CHECK(b && b->second == BundleStatus::Submitted);
}

void reorg_across_peg_history(Rules r)
{
    PegLab l(r);
    PegChain c = build(l);
    Hash32 s2b = l.sibling(c.empty_after_s1, c.s1, M(6));
    l.main(M(7), M(6), s2b);
    Hash32 s3b = l.sibling(c.empty_after_s1, s2b, M(7));
    l.main(M(8), M(7), s3b);
    CHECK(l.sync(M(8)));
    CHECK(l.node.tip() == s3b); // before c53f8fd: "assert deposit block", the node stayed on S2
    CHECK_EQ(*l.node.height(), 3u);
    check_peg_history(l, c);
}

void invalidate_across_peg_history(Rules r)
{
    PegLab l(r);
    PegChain c = build(l);
    bool threw = false;
    try {
        l.node.invalidate_block(c.s2);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "  invalidate_block: %s\n", e.what());
        threw = true;
    }
    CHECK(!threw);
    CHECK(l.node.tip() == c.s1);
    CHECK_EQ(*l.node.height(), 1u);
    check_peg_history(l, c);
    l.node.invalidate_block(c.s1);
    CHECK(l.node.tip() == c.s0);
    CHECK(l.node.utxos().empty());
    CHECK_EQ(l.node.sidechain_wealth(), 0u);
    CHECK(!l.node.withdrawal_bundle(M6ID));
}

} // namespace

TEST(reorg_across_peg_history_v019) { reorg_across_peg_history(Rules::V0_19); }
TEST(reorg_across_peg_history_v018) { reorg_across_peg_history(Rules::V0_18); }
TEST(invalidate_across_peg_history_v019) { invalidate_across_peg_history(Rules::V0_19); }
TEST(invalidate_across_peg_history_v018) { invalidate_across_peg_history(Rules::V0_18); }

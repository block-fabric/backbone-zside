// Copyright (c) 2026 The Backbone developers
// Distributed under the MIT software license.
//
// zSide state machine: a literal port of thunder-orchard b225827 lib/state/{mod,block,orchard,
// two_way_peg_data}.rs (thunder-rust's state plus the Orchard pool) over our ordered KV store, and of v0.19.3 (61181fe)
// under Rules::V0_19, the rules of LayerTwo's mainnet (v0.19 has no betanet; betanet keeps b225827's, v0.18.1). The
// v0.19 state code is thunder-rust v0.19's, ported in backbone-thunder (76f2e34, 070dc35). Tables, key encodings and iteration
// order mirror their LMDB databases where the order is observable (e.g. deposit_blocks is
// keyed by little-endian u32 under memcmp order, exactly like their SerdeBincode<u32> key).
#pragma once

#include <zside/types.h>

#include <bt/kv.h>
#include <bt/mainchain.h>

#include <list>
#include <stdexcept>
#include <unordered_map>

namespace zside {

constexpr uint32_t WITHDRAWAL_BUNDLE_FAILURE_GAP = 4; // lib/state/mod.rs:37 (v0.19: also the pending bundle's submission timeout)
/** transaction/outpoint.rs (v0.19, d99a70c) */
constexpr uint32_t COINBASE_MATURITY = 50;
constexpr uint32_t DEPOSIT_MATURITY = 50;

/** The consensus rules followed: thunder-orchard b225827 (v0.18.1; betanet) or v0.19.3 (mainnet, and upstream's other
 *  networks; = thunder-rust v0.19 plus the unchanged Orchard rules). v0.19 changes, all at once from genesis: the merkle
 *  root commits to the transparent authorizations (c607898); coinbase
 *  outputs and deposits mature after 50 sidechain / mainchain blocks (d99a70c); the 2WPD is connected before the block's
 *  transactions, the withdrawal bundle built after them, its outputs spent at construction, a failed or dropped (not
 *  submitted within 4 blocks) bundle's outputs recreated at UnsuccessfulWithdrawal outpoints, withdrawal outputs
 *  spendable by transactions, bundle outputs ordered by fee density (ec56149). */
enum class Rules : uint8_t { V0_18, V0_19 };

/** A consensus failure. `panic` marks paths where their node panics instead of erroring;
 *  the network cannot connect such a block either, so we reject it too. */
struct StateError : std::runtime_error {
    bool panic = false;
    explicit StateError(const std::string& m, bool p = false) : std::runtime_error(m), panic(p) {}
};

enum class BundleStatus : uint8_t { Confirmed = 0, Dropped = 1, Failed = 2, Pending = 3, Submitted = 4, SubmittedUnexpected = 5 };
const char* to_string(BundleStatus s);

template <class T>
struct HeightStamped {
    T value;
    uint32_t height;
};
/** lib/state/rollback.rs: NonEmpty<HeightStamped<T>> */
template <class T>
struct RollBack {
    std::vector<HeightStamped<T>> v; // never empty
    static RollBack make(T x, uint32_t h) { return RollBack{{{x, h}}}; }
    const HeightStamped<T>& latest() const { return v.back(); }
    /** push fails if last().height > height */
    bool push(T x, uint32_t h)
    {
        if (v.back().height > h) return false;
        v.push_back({x, h});
        return true;
    }
    /** pop(): (Some(rest), last) or (None, head) */
    std::pair<std::optional<RollBack>, HeightStamped<T>> pop() const
    {
        if (v.size() > 1) {
            RollBack r = *this;
            auto last = r.v.back();
            r.v.pop_back();
            return {r, last};
        }
        return {std::nullopt, v.front()};
    }
};

/** types/lib.rs:90-292 */
struct WithdrawalBundle {
    std::map<OutPoint, Output> spend_utxos; // BTreeMap order
    std::vector<bt::btc::TxOut> outputs;     // full tx outputs: [fee, commitment, payouts...]
    Bytes tx_bytes() const { return bt::btc::serialize_inputless_tx(2, outputs, 0); }
    /** M6id = bitcoin txid (internal byte order). */
    Hash32 m6id() const { return bt::sha256d(tx_bytes()); }
};
/** WithdrawalBundle::new; nullopt if heavier than MAX_STANDARD_TX_WEIGHT. */
std::optional<WithdrawalBundle> make_withdrawal_bundle(uint32_t block_height, uint64_t fee, std::map<OutPoint, Output> spend_utxos,
                                                       std::vector<bt::btc::TxOut> payouts);
/** WithdrawalBundle::predict_weight (with one assumed treasury input). */
bool predict_weight_ok(uint32_t n_outputs, uint32_t sum_txout_sizes);

struct WithdrawalBundleInfo {
    enum Kind : uint8_t { Known = 0, Unknown = 1, UnknownConfirmed = 2 } kind = Unknown;
    WithdrawalBundle bundle;                // Known
    std::map<OutPoint, Output> spend_utxos; // UnknownConfirmed
};

/** Insertion-ordered set of +/- leaf changes (types/lib.rs:342-417, LinkedHashMap). */
class AccumulatorDiff {
public:
    void insert(const bt::utreexo::NodeHash& h);
    void remove(const bt::utreexo::NodeHash& h);
    void split(std::vector<bt::utreexo::NodeHash>& ins, std::vector<bt::utreexo::NodeHash>& dels) const;
    bool empty() const { return order.empty(); }

private:
    std::list<std::pair<bt::utreexo::NodeHash, bool>> order;
    std::unordered_map<bt::utreexo::NodeHash, std::list<std::pair<bt::utreexo::NodeHash, bool>>::iterator, bt::utreexo::NodeHashHasher> idx;
};

struct PrevalidatedBlock {
    std::vector<FilledTransaction> filled;
    Hash32 merkle_root;
    uint64_t total_fees = 0;
    uint64_t coinbase_value = 0;
    uint32_t next_height = 0;
    AccumulatorDiff diff;
    std::vector<bt::utreexo::NodeHash> roots_after; // accumulator roots after the block body
};

class State {
public:
    // table ids in the KV store
    enum Table : uint8_t {
        T_TIP = 1, T_HEIGHT, T_UTXOS, T_STXOS, T_PENDING_BUNDLE, T_LATEST_FAILED, T_BUNDLES,
        T_DEPOSIT_BLOCKS, T_BUNDLE_EVENT_BLOCKS, T_ACCUMULATOR,
        // lib/state/orchard.rs:14-29 (the empty-tree root is implicit: always a historical root
        // mapped to None, never deleted)
        T_ORCHARD_FRONTIER = 20, T_ORCHARD_HISTORICAL_ROOTS, T_ORCHARD_BLOCK_ROOT, T_ORCHARD_NULLIFIERS,
        // the frontier before a block that changed it (their archive orchard_frontiers walk,
        // lib/archive/mod.rs get_orchard_frontier): restored on disconnect
        T_ORCHARD_FRONTIER_UNDO,
        // v0.19
        T_COINBASE_HEIGHT = 30, T_DEPOSIT_MAIN_HEIGHT, T_DROPPED_BUNDLES
    };

    Rules rules = Rules::V0_18;
    bool v019() const { return rules == Rules::V0_19; }

    std::optional<Hash32> tip(const bt::kv::Txn& t) const;
    std::optional<uint32_t> height(const bt::kv::Txn& t) const;
    std::optional<Output> utxo(const bt::kv::Txn& t, const OutPoint& op) const;
    std::optional<SpentOutput> stxo(const bt::kv::Txn& t, const OutPoint& op) const;
    std::vector<std::pair<OutPoint, Output>> utxos(const bt::kv::Txn& t) const;
    std::vector<std::pair<OutPoint, SpentOutput>> stxos(const bt::kv::Txn& t) const;
    bt::utreexo::MemForest accumulator(const bt::kv::Txn& t) const;
    void put_accumulator(bt::kv::Txn& t, const bt::utreexo::MemForest& f) const;
    std::optional<Hash32> pending_bundle_m6id(const bt::kv::Txn& t) const;
    std::optional<std::pair<WithdrawalBundleInfo, RollBack<BundleStatus>>> bundle(const bt::kv::Txn& t, const Hash32& m6id) const;
    std::vector<std::pair<Hash32, std::pair<WithdrawalBundleInfo, RollBack<BundleStatus>>>> bundles(const bt::kv::Txn& t) const;
    /** (pending bundle, height of its latest status) */
    std::optional<std::pair<WithdrawalBundle, uint32_t>> pending_bundle(const bt::kv::Txn& t) const;
    /** (failure height, m6id) */
    std::optional<std::pair<uint32_t, Hash32>> latest_failed_bundle(const bt::kv::Txn& t) const;
    std::optional<RollBack<Hash32>> latest_failed_rollback(const bt::kv::Txn& t) const;
    /** deposit_blocks / withdrawal_bundle_event_blocks in memcmp(LE key) order */
    std::vector<std::pair<uint32_t, std::pair<Hash32, uint32_t>>> deposit_blocks(const bt::kv::Txn& t) const;
    std::vector<std::pair<uint32_t, std::pair<Hash32, uint32_t>>> bundle_event_blocks(const bt::kv::Txn& t) const;
    uint64_t sidechain_wealth(const bt::kv::Txn& t) const;
    /** v0.19: coinbase_height (sidechain height of a coinbase txid), deposit_mainchain_height (mainchain height of a
     *  deposit txid), dropped_withdrawal_bundles. */
    std::optional<uint32_t> coinbase_height(const bt::kv::Txn& t, const Hash32& coinbase_txid) const;
    std::optional<uint32_t> deposit_main_height(const bt::kv::Txn& t, const Hash32& deposit_txid) const;
    std::optional<RollBack<Hash32>> dropped_bundles(const bt::kv::Txn& t) const;
    /** Whether `op` may be spent in a block at `spend_height` whose prev_main is at `main_height` (v0.19 maturity; always
     *  under v0.18). The wallet's coin selection (wallet/mod.rs select_coins): an unknown height counts as immature. */
    bool input_mature(const bt::kv::Txn& t, const OutPoint& op, uint32_t spend_height, uint32_t main_height) const;

    // ---- Orchard (lib/state/orchard.rs)
    /** serde-bincode Frontier blob (Option<NonEmptyFrontier>); [0] when empty. */
    Bytes orchard_frontier(const bt::kv::Txn& t) const;
    Hash32 orchard_frontier_root(const bt::kv::Txn& t) const;
    bool orchard_historical_root(const bt::kv::Txn& t, const Hash32& anchor) const;
    /** root -> block (None = the empty root), in key order */
    std::vector<std::pair<Hash32, std::optional<Hash32>>> orchard_historical_roots(const bt::kv::Txn& t) const;
    bool orchard_nullifier(const bt::kv::Txn& t, const Hash32& nf) const;
    std::vector<Hash32> orchard_nullifiers(const bt::kv::Txn& t) const;
    /** State::validate_orchard_anchor (lib/state/mod.rs:432-454). Throws. */
    void validate_orchard_anchor(const bt::kv::Txn& t, const OrchardBundle& b) const;

    // ---- validation / connection (lib/state/block.rs)
    /** Options exist only for replaying public index data, which omits the (uncommitted)
     *  signatures and the header roots; every other caller uses the defaults. */
    struct CheckOpts {
        bool authorizations = true;
        bool roots = true;
    };
    /** `prev_main_height`: the mainchain height of h.prev_main_hash (v0.19 deposit maturity; unused under v0.18). Under
     *  v0.19 the 2WPD must be connected first, and the roots checked are those after the bundle construction. */
    PrevalidatedBlock prevalidate(const bt::kv::Txn& t, const Header& h, const Body& b, uint32_t prev_main_height, CheckOpts opts) const;
    PrevalidatedBlock prevalidate(const bt::kv::Txn& t, const Header& h, const Body& b, CheckOpts opts) const { return prevalidate(t, h, b, 0, opts); }
    PrevalidatedBlock prevalidate(const bt::kv::Txn& t, const Header& h, const Body& b) const { return prevalidate(t, h, b, 0, CheckOpts{}); }
    /** Under v0.19 the tip and height are not moved here: connect_header does, then maybe_create_withdrawal_bundle. */
    void connect_prevalidated(bt::kv::Txn& t, const Header& h, const Body& b, const PrevalidatedBlock& pre) const;
    /** Under v0.19 only the body: disconnect_withdrawal_bundle_creation before it; disconnect_2wpd, then
     *  disconnect_tip_header, after it. */
    void disconnect_tip(bt::kv::Txn& t, const Header& h, const Body& b) const;
    /** v0.19 block.rs connect_header / disconnect_tip_header: tip, height, coinbase height. */
    void connect_header(bt::kv::Txn& t, const Header& h) const;
    void disconnect_tip_header(bt::kv::Txn& t, const Header& h) const;
    /** State::validate_transaction (mempool / submit_transaction); returns the fee. `main_height`: the mainchain tip's
     *  height (v0.19 deposit maturity). */
    uint64_t validate_transaction(const bt::kv::Txn& t, const AuthorizedTransaction& tx, uint32_t main_height = 0) const;
    /** validate_filled_transaction (lib/state/mod.rs:384-430, v0.18): fee of a filled tx including
     *  the Orchard value balance, or throws. */
    static uint64_t validate_filled(const FilledTransaction& ft);
    /** validate_filled_transaction under the rules followed (v0.19: maturity at `main_height`, withdrawal outputs
     *  spendable). */
    uint64_t validate_filled(const bt::kv::Txn& t, const FilledTransaction& ft, uint32_t main_height) const;

    // ---- two-way peg (lib/state/two_way_peg_data.rs)
    /** `event_heights`: the mainchain height of each d.block_info entry (v0.19 deposit_mainchain_height; may be empty
     *  under v0.18). Under v0.19 connected BEFORE the block's transactions, then a stale pending bundle dropped. */
    void connect_2wpd(bt::kv::Txn& t, const bt::mainchain::TwoWayPegData& d, const std::vector<uint32_t>& event_heights = {}) const;
    void disconnect_2wpd(bt::kv::Txn& t, const bt::mainchain::TwoWayPegData& d) const;
    std::optional<WithdrawalBundle> collect_withdrawal_bundle(const bt::kv::Txn& t, uint32_t block_height) const;
    // ---- v0.19 bundle construction (two_way_peg_data.rs maybe_create_withdrawal_bundle and friends)
    bool withdrawal_bundle_creation_due(const bt::kv::Txn& t, uint32_t block_height) const;
    void maybe_create_withdrawal_bundle(bt::kv::Txn& t) const;
    void disconnect_withdrawal_bundle_creation(bt::kv::Txn& t) const;
    /** The accumulator diff the construction at `block_height` would make after the block's transactions. */
    AccumulatorDiff simulate_withdrawal_bundle_construction(const bt::kv::Txn& t, uint32_t block_height, const std::vector<FilledTransaction>& filled,
                                                            const Coinbase& coinbase, const Hash32& coinbase_txid) const;
    bool stale_pending_bundle_drop_due(const bt::kv::Txn& t, uint32_t block_height) const;

    /** proto.rs:446-506: deposit address = OP_RETURN bytes as UTF-8 base58 of 20 bytes, else ALL_ZEROS. */
    static Output deposit_output(const bt::mainchain::Deposit& d);

private:
    void put_bundle(bt::kv::Txn& t, const Hash32& m6id, const WithdrawalBundleInfo& info, const RollBack<BundleStatus>& st) const;
    void connect_bundle_submitted(bt::kv::Txn& t, uint32_t h, AccumulatorDiff& diff, const Hash32& event_block, const Hash32& m6id) const;
    void connect_bundle_confirmed(bt::kv::Txn& t, uint32_t h, AccumulatorDiff& diff, const Hash32& event_block, const Hash32& m6id) const;
    void connect_bundle_failed(bt::kv::Txn& t, uint32_t h, AccumulatorDiff& diff, const Hash32& m6id) const;
    void disconnect_bundle_submitted(bt::kv::Txn& t, uint32_t h, AccumulatorDiff& diff, const Hash32& m6id) const;
    void disconnect_bundle_confirmed(bt::kv::Txn& t, uint32_t h, AccumulatorDiff& diff, const Hash32& m6id) const;
    void disconnect_bundle_failed(bt::kv::Txn& t, uint32_t h, AccumulatorDiff& diff, const Hash32& m6id) const;
    void apply_diff(bt::kv::Txn& t, const AccumulatorDiff& d) const;
    void validate_input_maturity(const bt::kv::Txn& t, uint32_t main_height, const OutPoint& op) const;
    void recreate_bundle_outputs(bt::kv::Txn& t, AccumulatorDiff& diff, uint32_t block_height, const Hash32& m6id, const WithdrawalBundle& b) const;
    void delete_recreated_outputs(bt::kv::Txn& t, AccumulatorDiff& diff, uint32_t block_height, const Hash32& m6id, const WithdrawalBundle& b) const;
    void maybe_drop_stale_pending_bundle(bt::kv::Txn& t, AccumulatorDiff& diff, uint32_t block_height) const;
    void disconnect_dropped_bundle(bt::kv::Txn& t, AccumulatorDiff& diff, uint32_t block_height) const;
};

/** lib/mempool/mod.rs insert (:57-100) puts each input and nullifier as it checks them, so a
 *  transaction spending one outpoint twice or carrying one nullifier twice is refused against
 *  itself: "UtxoDoubleSpent" / "NullifierDoubleSpent", nullopt if neither. (Blocks refuse both
 *  too: the sorted input scan in prevalidate, connect_orchard's check-then-put.) */
std::optional<std::string> tx_self_conflict(const Transaction& tx);

// value encodings (also used by the archive)
void enc_bundle_info(Writer& w, const WithdrawalBundleInfo& i);
WithdrawalBundleInfo dec_bundle_info(Reader& r);

} // namespace zside

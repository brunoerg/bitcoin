// Copyright (c) 2024-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/amount.h>
#include <policy/policy.h>
#include <wallet/coinselection.h>
#include <wallet/test/wallet_test_fixture.h>

#include <boost/test/unit_test.hpp>

namespace wallet {
BOOST_FIXTURE_TEST_SUITE(coinselection_tests, TestingSetup)

static int next_lock_time = 0;
static FastRandomContext default_rand;

static const int P2WPKH_INPUT_VSIZE = 68;
static const int P2WPKH_OUTPUT_VSIZE = 31;

/**
 * This set of feerates is used in the tests to test edge cases around the
 * default minimum feerate and other potential special cases:
 * - zero: 0 s/kvB
 * - minimum non-zero s/kvB: 1 s/kvB
 * - just below the new default minimum feerate: 99 s/kvB
 * - new default minimum feerate: 100 s/kvB
 * - old default minimum feerate: 1000 s/kvB
 * - a few non-round realistic feerates around default minimum feerate,
 * dust feerate, and default LTFRE: 315 s/kvB, 2345 s/kvB, and
 * 10'292 s/kvB
 * - a high feerate that has been exceeded occasionally: 59'764 s/kvB
 * - a huge feerate that is extremely uncommon: 1'500'000 s/kvB */
static const std::vector<int> FEERATES = {0, 1, 99, 100, 315, 1'000, 2'345, 10'292, 59'764, 1'500'000};

/** Default coin selection parameters allow us to only explicitly set
 * parameters when a diverging value is relevant in the context of a test,
 * without reiterating the defaults in every test. We use P2WPKH input and
 * output weights for the change weights. */
static CoinSelectionParams init_cs_params(int eff_feerate = 5000)
{
    CoinSelectionParams csp{
        /*rng_fast=*/default_rand,
        /*change_output_size=*/P2WPKH_OUTPUT_VSIZE,
        /*change_spend_size=*/P2WPKH_INPUT_VSIZE,
        /*min_change_target=*/50'000,
        /*effective_feerate=*/CFeeRate(eff_feerate),
        /*long_term_feerate=*/CFeeRate(10'000),
        /*discard_feerate=*/CFeeRate(3000),
        /*tx_noinputs_size=*/11 + P2WPKH_OUTPUT_VSIZE, //static header size + output size
        /*avoid_partial=*/false,
    };
    csp.m_change_fee = csp.m_effective_feerate.GetFee(csp.change_output_size); // 155 sats for default feerate of 5000 s/kvB
    csp.min_viable_change = /*204 sats=*/csp.m_discard_feerate.GetFee(csp.change_spend_size);
    csp.m_cost_of_change = csp.min_viable_change + csp.m_change_fee; // 204 + 155 sats for default feerate of 5000 s/kvB
    csp.m_subtract_fee_outputs = false;
    return csp;
}

static const CoinSelectionParams default_cs_params = init_cs_params();

/** Make one OutputGroup with a single UTXO that either has a given effective value (default) or a given amount (`is_eff_value = false`). */
static OutputGroup MakeCoin(const CAmount& amount, bool is_eff_value = true, CoinSelectionParams cs_params = default_cs_params, int custom_spending_vsize = P2WPKH_INPUT_VSIZE)
{
    // Always assume that we only have one input
    const CAmount fees = cs_params.m_effective_feerate.GetFee(custom_spending_vsize);
    CMutableTransaction tx;
    tx.vout = {
        CTxOut{amount + int(is_eff_value) * fees, CScript{}},
    };
    tx.nLockTime = next_lock_time++;        // so all transactions get different hashes
    OutputGroup group(cs_params);
    group.Insert(std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout.at(0), /*depth=*/1, /*input_bytes=*/custom_spending_vsize, /*solvable=*/true, /*safe=*/true, /*time=*/0, /*from_me=*/false, /*fees=*/fees), /*ancestors=*/0, /*cluster_count=*/0);
    return group;
}

/** Make multiple OutputGroups with the given values as their effective value */
static void AddCoins(std::vector<OutputGroup>& utxo_pool, std::vector<CAmount> coins, CoinSelectionParams cs_params = default_cs_params)
{
    for (CAmount c : coins) {
        utxo_pool.push_back(MakeCoin(c, true, cs_params));
    }
}

/** Make multiple coins that share the same effective value */
static void AddDuplicateCoins(std::vector<OutputGroup>& utxo_pool, int count, int amount, CoinSelectionParams cs_params = default_cs_params) {
    for (int i = 0 ; i < count; ++i) {
        utxo_pool.push_back(MakeCoin(amount, true, cs_params));
    }
}

/** Check if SelectionResult a is equivalent to SelectionResult b.
 * Two results are equivalent if they are composed of the same input values, even if they have different inputs (i.e., same value, different prevout) */
static bool HaveEquivalentValues(const SelectionResult& a, const SelectionResult& b)
{
    std::vector<CAmount> a_amts;
    std::vector<CAmount> b_amts;
    for (const auto& coin : a.GetInputSet()) {
        a_amts.push_back(coin->txout.nValue);
    }
    for (const auto& coin : b.GetInputSet()) {
        b_amts.push_back(coin->txout.nValue);
    }
    std::sort(a_amts.begin(), a_amts.end());
    std::sort(b_amts.begin(), b_amts.end());

    auto ret = std::mismatch(a_amts.begin(), a_amts.end(), b_amts.begin());
    return ret.first == a_amts.end() && ret.second == b_amts.end();
}

static std::string InputAmountsToString(const SelectionResult& selection)
{
    return "[" + util::Join(selection.GetInputSet(), " ", [](const auto& input){ return util::ToString(input->txout.nValue);}) + "]";
}

static void TestBnBSuccess(std::string test_title, std::vector<OutputGroup>& utxo_pool, const CAmount& selection_target, const std::vector<CAmount>& expected_input_amounts, size_t expected_attempts, const CoinSelectionParams& cs_params = default_cs_params, const int custom_spending_vsize = P2WPKH_INPUT_VSIZE, const int max_selection_weight = MAX_STANDARD_TX_WEIGHT)
{
    SelectionResult expected_result(CAmount(0), SelectionAlgorithm::BNB);
    CAmount expected_amount = 0;
    for (CAmount input_amount : expected_input_amounts) {
        OutputGroup group = MakeCoin(input_amount, true, cs_params, custom_spending_vsize);
        expected_amount += group.m_value;
        expected_result.AddInput(group);
    }

    const auto result = SelectCoinsBnB(utxo_pool, selection_target, /*cost_of_change=*/cs_params.m_cost_of_change, max_selection_weight);
    BOOST_CHECK_MESSAGE(result, "Falsy result in BnB-Success: " + test_title);
    BOOST_CHECK_MESSAGE(HaveEquivalentValues(expected_result, *result), strprintf("Result mismatch in BnB-Success: %s. Expected %s, but got %s", test_title, InputAmountsToString(expected_result), InputAmountsToString(*result)));
    BOOST_CHECK_MESSAGE(result->GetSelectedValue() == expected_amount, strprintf("Selected amount mismatch in BnB-Success: %s. Expected %d, but got %d", test_title, expected_amount, result->GetSelectedValue()));
    BOOST_CHECK_MESSAGE(result->GetWeight() <= max_selection_weight, strprintf("Selected weight is higher than permitted in BnB-Success: %s. Expected %d, but got %d", test_title, max_selection_weight, result->GetWeight()));
    BOOST_CHECK_MESSAGE(result->GetSelectionsEvaluated() == expected_attempts, strprintf("Unexpected number of attempts in BnB-Success: %s. Expected %i attempts, but got %i", test_title, expected_attempts, result->GetSelectionsEvaluated()));
    BOOST_CHECK_MESSAGE(result->GetAlgoCompleted(), "Expected BnB to exhaust the search space in BnB-Success: " + test_title);
}

static void TestBnBFail(std::string test_title, std::vector<OutputGroup>& utxo_pool, const CAmount& selection_target, const CoinSelectionParams& cs_params = default_cs_params, int max_selection_weight = MAX_STANDARD_TX_WEIGHT, const bool expect_max_weight_exceeded = false)
{
    const auto result = SelectCoinsBnB(utxo_pool, selection_target, /*cost_of_change=*/cs_params.m_cost_of_change, max_selection_weight);
    BOOST_CHECK_MESSAGE(!result, "BnB-Fail: " + test_title);
    bool max_weight_exceeded = util::ErrorString(result).original.find("The inputs size exceeds the maximum weight") != std::string::npos;
    BOOST_CHECK(expect_max_weight_exceeded == max_weight_exceeded);
}

BOOST_AUTO_TEST_CASE(bnb_test)
{
    for (int feerate : FEERATES) {
        std::vector<OutputGroup> utxo_pool;

        const CoinSelectionParams cs_params = init_cs_params(feerate);

        TestBnBFail("Empty UTXO pool", utxo_pool, /*selection_target=*/1 * CENT, cs_params);

        AddCoins(utxo_pool, {1 * CENT, 3 * CENT, 5 * CENT}, cs_params);

        // Simple success cases
        TestBnBSuccess("Select smallest UTXO", utxo_pool, /*selection_target=*/1 * CENT, /*expected_input_amounts=*/{1 * CENT}, /*expected_attempts=*/3, cs_params);
        TestBnBSuccess("Select middle UTXO", utxo_pool, /*selection_target=*/3 * CENT, /*expected_input_amounts=*/{3 * CENT}, /*expected_attempts=*/3, cs_params);
        TestBnBSuccess("Select biggest UTXO", utxo_pool, /*selection_target=*/5 * CENT, /*expected_input_amounts=*/{5 * CENT}, /*expected_attempts=*/2, cs_params);
        TestBnBSuccess("Select two UTXOs", utxo_pool, /*selection_target=*/4 * CENT, /*expected_input_amounts=*/{1 * CENT, 3 * CENT}, /*expected_attempts=*/4, cs_params);
        TestBnBSuccess("Select all UTXOs", utxo_pool, /*selection_target=*/9 * CENT, /*expected_input_amounts=*/{1 * CENT, 3 * CENT, 5 * CENT}, /*expected_attempts=*/5, cs_params);

        // BnB finds changeless solution while overshooting by up to cost_of_change
        TestBnBSuccess("Select upper bound", utxo_pool, /*selection_target=*/4 * CENT - cs_params.m_cost_of_change, /*expected_input_amounts=*/{1 * CENT, 3 * CENT}, /*expected_attempts=*/4, cs_params);

        // BnB fails to find changeless solution when overshooting by cost_of_change + 1 sat
        TestBnBFail("Overshoot upper bound", utxo_pool, /*selection_target=*/4 * CENT - cs_params.m_cost_of_change - 1, cs_params);

        TestBnBSuccess("Select max weight", utxo_pool, /*selection_target=*/4 * CENT, /*expected_input_amounts=*/{1 * CENT, 3 * CENT}, /*expected_attempts=*/4, cs_params, /*custom_spending_vsize=*/P2WPKH_INPUT_VSIZE, /*max_selection_weight=*/4 * 2 * P2WPKH_INPUT_VSIZE);

        TestBnBFail("Exceed max weight", utxo_pool, /*selection_target=*/4 * CENT, cs_params, /*max_selection_weight=*/4 * 2 * P2WPKH_INPUT_VSIZE - 1, /*expect_max_weight_exceeded=*/true);

        // Simple cases without BnB solution
        TestBnBFail("Smallest combination too big", utxo_pool, /*selection_target=*/0.5 * CENT, cs_params);
        TestBnBFail("No UTXO combination in target window", utxo_pool, /*selection_target=*/7 * CENT, cs_params);
        TestBnBFail("Select more than available", utxo_pool, /*selection_target=*/10 * CENT, cs_params);

        // Test skipping of equivalent input sets
        std::vector<OutputGroup> clone_pool;
        AddCoins(clone_pool, {2 * CENT, 7 * CENT, 7 * CENT}, cs_params);
        AddDuplicateCoins(clone_pool, /*count=*/50'000, /*amount=*/5 * CENT, cs_params);
        TestBnBSuccess("Skip equivalent input sets", clone_pool, /*selection_target=*/16 * CENT, /*expected_input_amounts=*/{2 * CENT, 7 * CENT, 7 * CENT}, /*expected_attempts=*/16, cs_params);

        /* Test BnB attempt limit (`TOTAL_TRIES`)
         *
         * Generally, on a diverse UTXO pool BnB will quickly pass over UTXOs bigger than the target and then start
         * combining small counts of UTXOs that in sum remain under the selection_target+cost_of_change. When there are
         * multiple UTXOs that have matching amount and cost, combinations with equivalent input sets are skipped. The
         * UTXO pool for this test is specifically crafted to create as much branching as possible. The selection target
         * is 8 CENT while all UTXOs are slightly bigger than 1 CENT. The smallest eight are 100,000…100,007 sats, while
         * the larger nine are 100,368…100,375 (i.e., 100,008…100,016 sats plus cost_of_change (359 sats)).
         *
         * Because BnB will only select input sets that fall between selection_target and selection_target +
         * cost_of_change, and the search traverses the UTXO pool from large to small amounts, the search will visit
         * every single combination of eight inputs. All except the last combination will overshoot by more than
         * cost_of_change on the eighth input, because the larger nine inputs each exceed 1 CENT by more than
         * cost_of_change. Only the last combination consisting of the eight smallest UTXOs falls into the target
         * window.
         */
        std::vector<OutputGroup> doppelganger_pool;
        std::vector<CAmount> doppelgangers;
        std::vector<CAmount> expected_inputs;
        for (int i = 0; i < 17; ++i) {
            if (i < 8) {
                // The eight smallest UTXOs can be combined to create expected_result
                doppelgangers.push_back(1 * CENT + i);
                expected_inputs.push_back(doppelgangers[i]);
            } else {
                // Any eight UTXOs including at least one UTXO with the added cost_of_change will exceed target window
                doppelgangers.push_back(1 * CENT + cs_params.m_cost_of_change + i);
            }
        }
        AddCoins(doppelganger_pool, doppelgangers, cs_params);
        // Among 17 unique UTXOs of similar effective value we will find a solution composed of the eight smallest UTXOs
        TestBnBSuccess("Combine smallest 8 of 17 unique UTXOs", doppelganger_pool, /*selection_target=*/8 * CENT, /*expected_input_amounts=*/expected_inputs, /*expected_attempts=*/51'765, cs_params);

        // Among up to 18 unique UTXOs of similar effective value we will find a solution composed of the eight smallest UTXOs
        AddCoins(doppelganger_pool, {1 * CENT + cs_params.m_cost_of_change + 17}, cs_params);
        TestBnBSuccess("Combine smallest 8 of 18 unique UTXOs", doppelganger_pool, /*selection_target=*/8 * CENT, /*expected_input_amounts=*/expected_inputs, /*expected_attempts=*/87'957, cs_params);

        // Starting with 19 unique UTXOs of similar effective value we will not find the solution due to exceeding the attempt limit
        AddCoins(doppelganger_pool, {1 * CENT + cs_params.m_cost_of_change + 18}, cs_params);
        TestBnBFail("Exhaust looking for smallest 8 of 19 unique UTXOs", doppelganger_pool, /*selection_target=*/8 * CENT, cs_params);
    }
}

BOOST_AUTO_TEST_CASE(bnb_exhaustion_with_solution_test)
{
    std::vector<OutputGroup> utxo_pool;
    utxo_pool.reserve(19);

    CAmount selection_target{800'000};
    // A hard case with no exact-match solution: BnB must still report that the algorithm did not complete once the
    // search is pushed into the attempt limit, even though it finds a solution within cost_of_change of the target.
    for (size_t i = 0; i < 19; ++i) {
        utxo_pool.push_back(MakeCoin(100'000 + i, /*is_eff_value=*/true, default_cs_params));
    }

    const auto result{SelectCoinsBnB(utxo_pool, selection_target, /*cost_of_change=*/default_cs_params.m_cost_of_change, MAX_STANDARD_TX_WEIGHT)};
    BOOST_CHECK_MESSAGE(result, "Falsy result in BnB-Success: Exhaust with early solution");
    BOOST_CHECK(result->GetSelectedEffectiveValue() > selection_target + 28);
    BOOST_CHECK_EQUAL(result->GetInputSet().size(), 8U);
    BOOST_CHECK_EQUAL(result->GetSelectionsEvaluated(), 100'000U);
    BOOST_CHECK(!result->GetAlgoCompleted());
}

BOOST_AUTO_TEST_CASE(bnb_feerate_sensitivity_test)
{
    // Create sets of UTXOs with the same effective amounts at different feerates (but different absolute amounts)
    std::vector<OutputGroup> low_feerate_pool; // 5 sat/vB (default, and lower than long_term_feerate of 10 sat/vB)
    AddCoins(low_feerate_pool, {2 * CENT, 3 * CENT, 5 * CENT, 10 * CENT});
    TestBnBSuccess("Select many inputs at low feerates", low_feerate_pool, /*selection_target=*/10 * CENT, /*expected_input_amounts=*/{2 * CENT, 3 * CENT, 5 * CENT}, /*expected_attempts=*/6);

    const CoinSelectionParams high_feerate_params = init_cs_params(/*eff_feerate=*/25'000);
    std::vector<OutputGroup> high_feerate_pool; // 25 sat/vB (greater than long_term_feerate of 10 sat/vB)
    AddCoins(high_feerate_pool, {2 * CENT, 3 * CENT, 5 * CENT, 10 * CENT}, high_feerate_params);
    TestBnBSuccess("Select one input at high feerates", high_feerate_pool, /*selection_target=*/10 * CENT, /*expected_input_amounts=*/{10 * CENT}, /*expected_attempts=*/5, high_feerate_params);

    // Add heavy inputs {6, 7} to existing {2, 3, 5, 10}
    low_feerate_pool.push_back(MakeCoin(6 * CENT, true, default_cs_params, /*custom_spending_vsize=*/500));
    low_feerate_pool.push_back(MakeCoin(7 * CENT, true, default_cs_params, /*custom_spending_vsize=*/500));
    TestBnBSuccess("Prefer two heavy inputs over two light inputs at low feerates", low_feerate_pool, /*selection_target=*/13 * CENT, /*expected_input_amounts=*/{6 * CENT, 7 * CENT}, /*expected_attempts=*/18, default_cs_params, /*custom_spending_vsize=*/500);

    high_feerate_pool.push_back(MakeCoin(6 * CENT, true, high_feerate_params, /*custom_spending_vsize=*/500));
    high_feerate_pool.push_back(MakeCoin(7 * CENT, true, high_feerate_params, /*custom_spending_vsize=*/500));
    TestBnBSuccess("Prefer two light inputs over two heavy inputs at high feerates", high_feerate_pool, /*selection_target=*/13 * CENT, /*expected_input_amounts=*/{3 * CENT, 10 * CENT}, /*expected_attempts=*/9, high_feerate_params);
}

static void TestSRDSuccess(std::string test_title, std::vector<OutputGroup>& utxo_pool, const CAmount& selection_target, const CoinSelectionParams& cs_params = default_cs_params, const int max_selection_weight = MAX_STANDARD_TX_WEIGHT)
{
    CAmount expected_min_amount = selection_target + cs_params.m_change_fee + CHANGE_LOWER;

    const auto result = SelectCoinsSRD(utxo_pool, selection_target, cs_params.m_change_fee, cs_params.rng_fast, max_selection_weight);
    BOOST_CHECK_MESSAGE(result, "Falsy result in SRD-Success: " + test_title);
    const CAmount selected_effective_value = result->GetSelectedEffectiveValue();
    BOOST_CHECK_MESSAGE(selected_effective_value >= expected_min_amount, strprintf("Selected effective value is lower than expected in SRD-Success: %s. Expected %d, but got %d", test_title, expected_min_amount, selected_effective_value));
    BOOST_CHECK_MESSAGE(result->GetWeight() <= max_selection_weight, strprintf("Selected weight is higher than permitted in SRD-Success: %s. Expected %d, but got %d", test_title, max_selection_weight, result->GetWeight()));
}

static void TestSRDFail(std::string test_title, std::vector<OutputGroup>& utxo_pool, const CAmount& selection_target, const CoinSelectionParams& cs_params = default_cs_params, int max_selection_weight = MAX_STANDARD_TX_WEIGHT, const bool expect_max_weight_exceeded = false)
{
    const auto result = SelectCoinsSRD(utxo_pool, selection_target, cs_params.m_change_fee, cs_params.rng_fast, max_selection_weight);
    BOOST_CHECK_MESSAGE(!result, "SRD-Fail: " + test_title);
    bool max_weight_exceeded = util::ErrorString(result).original.find("The inputs size exceeds the maximum weight") != std::string::npos;
    BOOST_CHECK(expect_max_weight_exceeded == max_weight_exceeded);
}

BOOST_AUTO_TEST_CASE(srd_test)
{
    for (int feerate : FEERATES) {
        std::vector<OutputGroup> utxo_pool;

        const CoinSelectionParams cs_params = init_cs_params(feerate);

        TestSRDFail("Empty UTXO pool", utxo_pool, /*selection_target=*/1 * CENT, cs_params);

        AddCoins(utxo_pool, {1 * CENT, 3 * CENT, 5 * CENT}, cs_params);

        TestSRDSuccess("Select 21k sats", utxo_pool, /*selection_target=*/21'000, cs_params);
        TestSRDSuccess("Select 1 CENT", utxo_pool, /*selection_target=*/1 * CENT, cs_params);
        TestSRDSuccess("Select 3.125 CENT", utxo_pool, /*selection_target=*/3'125'000, cs_params);
        TestSRDSuccess("Select 4 CENT", utxo_pool, /*selection_target=*/4 * CENT, cs_params);
        TestSRDSuccess("Select 7 CENT", utxo_pool, /*selection_target=*/7 * CENT, cs_params);

        // The minimum change amount for SRD is the feerate dependent `change_fee` plus CHANGE_LOWER
        TestSRDSuccess("Create minimum change", utxo_pool, /*selection_target=*/9 * CENT - cs_params.m_change_fee - CHANGE_LOWER, cs_params);
        TestSRDFail("Undershoot minimum change by one sat", utxo_pool, /*selection_target=*/9 * CENT - cs_params.m_change_fee - CHANGE_LOWER + 1, cs_params);
        TestSRDFail("Spend more than available", utxo_pool, /*selection_target=*/9 * CENT + 1, cs_params);
        TestSRDFail("Spend everything", utxo_pool, /*selection_target=*/9 * CENT, cs_params);

        AddDuplicateCoins(utxo_pool, /*count=*/100, /*amount=*/5 * CENT, cs_params);
        AddDuplicateCoins(utxo_pool, /*count=*/3, /*amount=*/7 * CENT, cs_params);
        TestSRDSuccess("Select most valuable UTXOs for acceptable weight", utxo_pool, /*selection_target=*/20 * CENT, cs_params, /*max_selection_weight=*/4 * 4 * (P2WPKH_INPUT_VSIZE - 1 ));
        TestSRDFail("No acceptable weight possible", utxo_pool, /*selection_target=*/25 * CENT, cs_params, /*max_selection_weight=*/4 * 3 * P2WPKH_INPUT_VSIZE, /*expect_max_weight_exceeded=*/true);

        // Create UTXO pool with UTXOs of same effective value but different weights
        std::vector<OutputGroup> mixed_weight_pool;
        AddDuplicateCoins(mixed_weight_pool, /*count=*/100, /*amount=*/5 * CENT, cs_params);
        mixed_weight_pool.push_back(MakeCoin(5 * CENT, true, cs_params, /*custom_spending_vsize=*/P2WPKH_INPUT_VSIZE - 1));
        mixed_weight_pool.push_back(MakeCoin(5 * CENT, true, cs_params, /*custom_spending_vsize=*/P2WPKH_INPUT_VSIZE - 1));
        TestSRDSuccess("Tie-break same effective value with lower weight", mixed_weight_pool, /*selection_target=*/9 * CENT, cs_params,
                       /*max_selection_weight=*/4 * 2 * (P2WPKH_INPUT_VSIZE - 1));
    }
}

static void TestLowestLargerSuccess(std::string test_title, std::vector<OutputGroup>& utxo_pool, const CAmount& selection_target, const CAmount& change_target,
                                    const std::vector<CAmount>& expected_input_amounts, const CoinSelectionParams& cs_params = default_cs_params,
                                    int max_selection_weight = MAX_STANDARD_TX_WEIGHT, bool allow_all_smaller = true)
{
    SelectionResult expected_result(CAmount(0), SelectionAlgorithm::LOWEST_LARGER);
    for (CAmount input_amount : expected_input_amounts) {
        expected_result.AddInput(MakeCoin(input_amount, /*is_eff_value=*/!cs_params.m_subtract_fee_outputs, cs_params));
    }
    const auto result = SelectCoinsLowestLarger(utxo_pool, selection_target, change_target, cs_params.rng_fast, max_selection_weight, allow_all_smaller);
    BOOST_CHECK_MESSAGE(result, "Falsy result in LowestLarger-Success: " + test_title);
    if (!result) return;
    BOOST_CHECK_MESSAGE(HaveEquivalentValues(expected_result, *result), strprintf("Result mismatch in LowestLarger-Success: %s. Expected %s, but got %s", test_title, InputAmountsToString(expected_result), InputAmountsToString(*result)));
    const CAmount selected{cs_params.m_subtract_fee_outputs ? result->GetSelectedValue() : result->GetSelectedEffectiveValue()};
    BOOST_CHECK(selected >= selection_target);
    BOOST_CHECK(result->GetWeight() <= max_selection_weight);
    BOOST_CHECK(result->GetAlgo() == SelectionAlgorithm::LOWEST_LARGER);
}

static void TestLowestLargerFail(std::string test_title, std::vector<OutputGroup>& utxo_pool, const CAmount& selection_target, const CAmount& change_target,
                                 const CoinSelectionParams& cs_params = default_cs_params, int max_selection_weight = MAX_STANDARD_TX_WEIGHT,
                                 const bool expect_max_weight_exceeded = false, bool allow_all_smaller = true)
{
    const auto result = SelectCoinsLowestLarger(utxo_pool, selection_target, change_target, cs_params.rng_fast, max_selection_weight, allow_all_smaller);
    BOOST_CHECK_MESSAGE(!result, "LowestLarger-Fail: " + test_title);
    bool max_weight_exceeded = util::ErrorString(result).original.find("The inputs size exceeds the maximum weight") != std::string::npos;
    BOOST_CHECK_MESSAGE(expect_max_weight_exceeded == max_weight_exceeded, "LowestLarger-Fail error mismatch: " + test_title);
}

BOOST_AUTO_TEST_CASE(lowest_larger_test)
{
    for (int feerate : FEERATES) {
        const CoinSelectionParams cs_params = init_cs_params(feerate);
        std::vector<OutputGroup> utxo_pool;
        TestLowestLargerFail("Empty UTXO pool", utxo_pool, /*selection_target=*/1 * CENT, /*change_target=*/CENT / 2, cs_params);

        AddCoins(utxo_pool, {1 * CENT, 3 * CENT, 5 * CENT}, cs_params);
        TestLowestLargerSuccess("Exact match", utxo_pool, /*selection_target=*/3 * CENT, /*change_target=*/CENT / 2, {3 * CENT}, cs_params);
        TestLowestLargerSuccess("Smallest UTXO covering target and change target", utxo_pool, 2 * CENT, CENT / 2, {3 * CENT}, cs_params);
        TestLowestLargerSuccess("Exactly target plus change target", utxo_pool, 2'500'000, CENT / 2, {3 * CENT}, cs_params);
        TestLowestLargerSuccess("One sat short of target plus change target skips UTXO", utxo_pool, 2'500'001, CENT / 2, {5 * CENT}, cs_params);
        TestLowestLargerSuccess("Zero change target selects smallest UTXO above target", utxo_pool, 2 * CENT, /*change_target=*/0, {3 * CENT}, cs_params);
        TestLowestLargerSuccess("Single UTXO preferred over combining smaller ones", utxo_pool, 3'500'000, CENT / 2, {5 * CENT}, cs_params);
        TestLowestLargerSuccess("No single UTXO large enough: greedily pack largest smaller UTXOs", utxo_pool, 8 * CENT, 1 * CENT, {3 * CENT, 5 * CENT}, cs_params);
        TestLowestLargerSuccess("Spend everything", utxo_pool, 9 * CENT, 1 * CENT, {1 * CENT, 3 * CENT, 5 * CENT}, cs_params);
        TestLowestLargerFail("Spend more than available", utxo_pool, 9 * CENT + 1, 1 * CENT, cs_params);

        // Disabling allow_all_smaller prevents combining smaller UTXOs while still allowing single-group matches
        TestLowestLargerSuccess("allow_all_smaller=false still picks exact match", utxo_pool, 3 * CENT, CENT / 2, {3 * CENT}, cs_params, MAX_STANDARD_TX_WEIGHT, /*allow_all_smaller=*/false);
        TestLowestLargerSuccess("allow_all_smaller=false still picks lowest larger", utxo_pool, 2 * CENT, CENT / 2, {3 * CENT}, cs_params, MAX_STANDARD_TX_WEIGHT, /*allow_all_smaller=*/false);
        TestLowestLargerFail("allow_all_smaller=false skips all-smaller fallback", utxo_pool, 8 * CENT, 1 * CENT, cs_params, MAX_STANDARD_TX_WEIGHT, /*expect_max_weight_exceeded=*/false, /*allow_all_smaller=*/false);

        std::vector<OutputGroup> exact_sum_pool;
        AddCoins(exact_sum_pool, {1 * CENT, 3 * CENT, 10 * CENT}, cs_params);
        TestLowestLargerSuccess("Smaller UTXOs sum to target exactly", exact_sum_pool, 4 * CENT, 1 * CENT, {1 * CENT, 3 * CENT}, cs_params);
        TestLowestLargerSuccess("allow_all_smaller=false skips exact sum of smaller UTXOs", exact_sum_pool, 4 * CENT, 1 * CENT, {10 * CENT}, cs_params, MAX_STANDARD_TX_WEIGHT, /*allow_all_smaller=*/false);
        // Exact sum of smaller UTXOs exceeds max weight: fall back to lowest_larger if present, else weight error
        TestLowestLargerSuccess("Exact sum too heavy falls back to lowest larger", exact_sum_pool, 4 * CENT, 1 * CENT, {10 * CENT}, cs_params, /*max_selection_weight=*/4 * P2WPKH_INPUT_VSIZE);
        std::vector<OutputGroup> exact_sum_no_ll_pool;
        AddCoins(exact_sum_no_ll_pool, {1 * CENT, 3 * CENT}, cs_params);
        TestLowestLargerFail("Exact sum too heavy with no lowest larger returns weight error", exact_sum_no_ll_pool, 4 * CENT, 1 * CENT, cs_params, /*max_selection_weight=*/4 * P2WPKH_INPUT_VSIZE, /*expect_max_weight_exceeded=*/true);

        // UTXOs heavier than the maximum weight are ignored (including exact matches)
        std::vector<OutputGroup> heavy_pool;
        AddCoins(heavy_pool, {1 * CENT, 3 * CENT}, cs_params);
        heavy_pool.push_back(MakeCoin(50 * CENT, true, cs_params, /*custom_spending_vsize=*/1000));
        TestLowestLargerSuccess("Heavy lowest larger is skipped", heavy_pool, 3'500'000, CENT / 2, {1 * CENT, 3 * CENT}, cs_params, /*max_selection_weight=*/4 * 500);
        TestLowestLargerFail("Only a heavy UTXO is large enough", heavy_pool, 5 * CENT, CENT / 2, cs_params, /*max_selection_weight=*/4 * 500, /*expect_max_weight_exceeded=*/true);
        TestLowestLargerFail("Heavy exact match is ignored", heavy_pool, 50 * CENT, CENT / 2, cs_params, /*max_selection_weight=*/4 * 500, /*expect_max_weight_exceeded=*/true);

        // Multi-group fallback packs only as many smaller UTXOs as needed to reach target within max weight
        std::vector<OutputGroup> many_pool;
        AddDuplicateCoins(many_pool, /*count=*/100, /*amount=*/5 * CENT, cs_params);
        TestLowestLargerSuccess("Four smaller UTXOs suffice at exact weight boundary", many_pool, 20 * CENT, 1 * CENT, std::vector<CAmount>(4, 5 * CENT), cs_params, /*max_selection_weight=*/4 * 4 * P2WPKH_INPUT_VSIZE);
        TestLowestLargerFail("Four smaller UTXOs exceed exact weight boundary by 1", many_pool, 20 * CENT, 1 * CENT, cs_params, /*max_selection_weight=*/4 * 4 * P2WPKH_INPUT_VSIZE - 1, /*expect_max_weight_exceeded=*/true);

        // Tight weight limit with many tiny UTXOs: descending amount packing succeeds without sweeping dust
        std::vector<OutputGroup> tight_pool;
        AddDuplicateCoins(tight_pool, /*count=*/5, /*amount=*/10 * CENT, cs_params);
        AddDuplicateCoins(tight_pool, /*count=*/200, /*amount=*/1'000, cs_params);
        TestLowestLargerSuccess("Tight weight skips tiny UTXOs via descending packing", tight_pool, 49 * CENT, 10 * CENT, std::vector<CAmount>(5, 10 * CENT), cs_params, /*max_selection_weight=*/5 * 4 * P2WPKH_INPUT_VSIZE);

        // Density fallback: descending by amount fills weight with heavy low-density UTXOs; density pass succeeds
        std::vector<OutputGroup> density_pool;
        density_pool.push_back(MakeCoin(18 * CENT, true, cs_params, /*custom_spending_vsize=*/400));
        density_pool.push_back(MakeCoin(18 * CENT, true, cs_params, /*custom_spending_vsize=*/400));
        AddDuplicateCoins(density_pool, /*count=*/6, /*amount=*/10 * CENT, cs_params);
        // Max weight = 800 vB (3200 WU), target = 55 CENT (change_target = 10 CENT):
        // Descending amount picks 2x400vB = 36 CENT (full weight, fails); density picks 6xP2WPKH = 60 CENT (408 vB, succeeds).
        TestLowestLargerSuccess("Density fallback succeeds when descending amount exceeds weight", density_pool, 55 * CENT, 10 * CENT, std::vector<CAmount>(6, 10 * CENT), cs_params, /*max_selection_weight=*/4 * 800);

        // SFFO uses nominal value rather than effective value
        CoinSelectionParams sffo_params = cs_params;
        sffo_params.m_subtract_fee_outputs = true;
        std::vector<OutputGroup> sffo_pool;
        sffo_pool.push_back(MakeCoin(1 * CENT, /*is_eff_value=*/false, sffo_params));
        sffo_pool.push_back(MakeCoin(3 * CENT, /*is_eff_value=*/false, sffo_params));
        TestLowestLargerSuccess("SFFO exact match uses nominal value", sffo_pool, 3 * CENT, CENT / 2, {3 * CENT}, sffo_params);
        TestLowestLargerSuccess("SFFO all smaller uses nominal value", sffo_pool, 4 * CENT, CENT / 2, {1 * CENT, 3 * CENT}, sffo_params);

        // Multi-output OutputGroup is treated atomically
        std::vector<OutputGroup> grouped_pool;
        OutputGroup multi_group(cs_params);
        multi_group.Insert(MakeCoin(2 * CENT, true, cs_params).m_outputs[0], /*ancestors=*/0, /*cluster_count=*/0);
        multi_group.Insert(MakeCoin(3 * CENT, true, cs_params).m_outputs[0], /*ancestors=*/0, /*cluster_count=*/0);
        grouped_pool.push_back(multi_group);
        grouped_pool.push_back(MakeCoin(1 * CENT, true, cs_params));
        TestLowestLargerSuccess("Multi-output group selected as lowest larger", grouped_pool, 4 * CENT, CENT / 2, {2 * CENT, 3 * CENT}, cs_params);
    }
}

BOOST_AUTO_TEST_CASE(lowest_larger_negative_effective_value_test)
{
    // Lowest Larger runs on the mixed pool: negative-effective-value UTXOs are included in an exact-sum sweep,
    // but are omitted from the greedy multi-group fallback so they neither waste fees nor block positive UTXOs
    const CAmount negative_ev{-100}; // nValue is the input fee minus 100 sats
    std::vector<OutputGroup> utxo_pool;
    AddCoins(utxo_pool, {1 * CENT, 3 * CENT, negative_ev});
    TestLowestLargerSuccess("Exact sum of all smaller groups sweeps negative effective value UTXO", utxo_pool, 4 * CENT + negative_ev, CENT / 2, {1 * CENT, 3 * CENT, negative_ev});
    TestLowestLargerSuccess("Greedy fallback omits negative effective value UTXO", utxo_pool, 3'500'000, CENT / 2, {1 * CENT, 3 * CENT});
    TestLowestLargerSuccess("Negative effective value UTXO not needed for a single UTXO", utxo_pool, 2 * CENT, CENT / 2, {3 * CENT});
    // Positive UTXOs alone still fund the target despite a negative-effective-value UTXO in the pool
    TestLowestLargerSuccess("Negative effective value UTXO does not block funding from positive UTXOs", utxo_pool, 4 * CENT, 1 * CENT, {1 * CENT, 3 * CENT});
}

BOOST_AUTO_TEST_CASE(lowest_larger_tie_break_test)
{
    // Among equally valued lowest-larger candidates, each is picked with positive probability
    std::vector<OutputGroup> utxo_pool;
    AddDuplicateCoins(utxo_pool, /*count=*/3, /*amount=*/5 * CENT);
    AddCoins(utxo_pool, {7 * CENT});
    std::set<COutPoint> picked;
    FastRandomContext rng{/*fDeterministic=*/true};
    for (size_t i = 0; i < 100; ++i) {
        const auto result = SelectCoinsLowestLarger(utxo_pool, 4 * CENT, CENT / 2, rng, MAX_STANDARD_TX_WEIGHT);
        BOOST_REQUIRE(result);
        BOOST_REQUIRE_EQUAL(result->GetInputSet().size(), 1U);
        BOOST_CHECK_EQUAL(result->GetSelectedEffectiveValue(), 5 * CENT);
        picked.insert((*result->GetInputSet().begin())->outpoint);
    }
    BOOST_CHECK_EQUAL(picked.size(), 3U);

    // Among equally valued exact-match candidates, each is also picked with positive probability
    picked.clear();
    for (size_t i = 0; i < 100; ++i) {
        const auto result = SelectCoinsLowestLarger(utxo_pool, 5 * CENT, CENT / 2, rng, MAX_STANDARD_TX_WEIGHT);
        BOOST_REQUIRE(result);
        BOOST_REQUIRE_EQUAL(result->GetInputSet().size(), 1U);
        BOOST_CHECK_EQUAL(result->GetSelectedEffectiveValue(), 5 * CENT);
        picked.insert((*result->GetInputSet().begin())->outpoint);
    }
    BOOST_CHECK_EQUAL(picked.size(), 3U);
}

BOOST_AUTO_TEST_CASE(smallest_first_test)
{
    for (int feerate : FEERATES) {
        const CoinSelectionParams cs_params = init_cs_params(feerate);
        std::vector<OutputGroup> utxo_pool;
        const auto empty_res = SelectCoinsSmallestFirst(utxo_pool, 1 * CENT, CENT / 2, MAX_STANDARD_TX_WEIGHT);
        BOOST_CHECK(!empty_res && util::ErrorString(empty_res).empty());

        AddCoins(utxo_pool, {5 * CENT, 1 * CENT, 3 * CENT, 2 * CENT}, cs_params);
        const auto check = [&](const std::vector<OutputGroup>& pool, CAmount target, CAmount change_target, std::vector<CAmount> expected, const CoinSelectionParams& params, int max_weight = MAX_STANDARD_TX_WEIGHT) {
            const auto result = SelectCoinsSmallestFirst(pool, target, change_target, max_weight);
            BOOST_REQUIRE(result);
            SelectionResult expected_result(CAmount(0), SelectionAlgorithm::SMALLEST_FIRST);
            for (CAmount amount : expected) {
                expected_result.AddInput(MakeCoin(amount, /*is_eff_value=*/!params.m_subtract_fee_outputs, params));
            }
            BOOST_CHECK_MESSAGE(HaveEquivalentValues(expected_result, *result), "Expected " + InputAmountsToString(expected_result) + ", got " + InputAmountsToString(*result));
            BOOST_CHECK(result->GetAlgo() == SelectionAlgorithm::SMALLEST_FIRST);
        };
        // Accumulates in ascending order until target plus change target is reached
        check(utxo_pool, 1 * CENT, CENT / 2, {1 * CENT, 2 * CENT}, cs_params);
        check(utxo_pool, 2 * CENT, 1 * CENT, {1 * CENT, 2 * CENT}, cs_params);
        check(utxo_pool, 2 * CENT, 1 * CENT + 1, {1 * CENT, 2 * CENT, 3 * CENT}, cs_params);
        check(utxo_pool, 10 * CENT, 1 * CENT, {1 * CENT, 2 * CENT, 3 * CENT, 5 * CENT}, cs_params);
        check(utxo_pool, 1 * CENT, /*change_target=*/0, {1 * CENT}, cs_params);
        // Exact weight boundary succeeds; one weight unit less fails with a weight error
        check(utxo_pool, 1 * CENT, CENT / 2, {1 * CENT, 2 * CENT}, cs_params, /*max_weight=*/2 * 4 * P2WPKH_INPUT_VSIZE);
        const auto too_heavy = SelectCoinsSmallestFirst(utxo_pool, 1 * CENT, CENT / 2, /*max_selection_weight=*/2 * 4 * P2WPKH_INPUT_VSIZE - 1);
        BOOST_CHECK(!too_heavy && util::ErrorString(too_heavy).original.find("The inputs size exceeds the maximum weight") != std::string::npos);

        // Fails with an empty error if target plus change target cannot be reached, even if the pool is heavy
        const auto insuff = SelectCoinsSmallestFirst(utxo_pool, 10 * CENT, 1 * CENT + 1, /*max_selection_weight=*/4 * P2WPKH_INPUT_VSIZE);
        BOOST_CHECK(!insuff && util::ErrorString(insuff).empty());

        // Equal amounts break ties heavier-first
        std::vector<OutputGroup> tie_pool;
        tie_pool.push_back(MakeCoin(2 * CENT, true, cs_params, /*custom_spending_vsize=*/P2WPKH_INPUT_VSIZE));
        tie_pool.push_back(MakeCoin(2 * CENT, true, cs_params, /*custom_spending_vsize=*/200));
        const auto tie_res = SelectCoinsSmallestFirst(tie_pool, 1 * CENT, CENT / 2, MAX_STANDARD_TX_WEIGHT);
        BOOST_REQUIRE(tie_res);
        BOOST_CHECK_EQUAL(tie_res->GetInputSet().size(), 1U);
        BOOST_CHECK_EQUAL(tie_res->GetWeight(), 4 * 200);

        // SFFO uses nominal value
        CoinSelectionParams sffo_params = cs_params;
        sffo_params.m_subtract_fee_outputs = true;
        std::vector<OutputGroup> sffo_pool;
        sffo_pool.push_back(MakeCoin(3 * CENT, /*is_eff_value=*/false, sffo_params));
        sffo_pool.push_back(MakeCoin(1 * CENT, /*is_eff_value=*/false, sffo_params));
        sffo_pool.push_back(MakeCoin(2 * CENT, /*is_eff_value=*/false, sffo_params));
        check(sffo_pool, 2 * CENT, 1 * CENT, {1 * CENT, 2 * CENT}, sffo_params);

        // Multi-output OutputGroup is treated atomically
        std::vector<OutputGroup> grouped_pool;
        OutputGroup multi_group(cs_params);
        multi_group.Insert(MakeCoin(1 * CENT, true, cs_params).m_outputs[0], /*ancestors=*/0, /*cluster_count=*/0);
        multi_group.Insert(MakeCoin(1 * CENT, true, cs_params).m_outputs[0], /*ancestors=*/0, /*cluster_count=*/0);
        grouped_pool.push_back(MakeCoin(3 * CENT, true, cs_params));
        grouped_pool.push_back(multi_group);
        check(grouped_pool, 1 * CENT, CENT / 2, {1 * CENT, 1 * CENT}, cs_params);
    }
}

BOOST_AUTO_TEST_CASE(prune_selection_test)
{
    // Above the long-term feerate (default 10 s/vB) every input adds waste
    const CoinSelectionParams cs_params = init_cs_params(/*eff_feerate=*/30'000);
    std::vector<OutputGroup> utxo_pool;
    AddCoins(utxo_pool, {1 * CENT, 2 * CENT, 3 * CENT, 10 * CENT}, cs_params);
    const auto make_selection = [&](const std::vector<OutputGroup>& pool, std::vector<size_t> indices, CAmount target, const CoinSelectionParams& params) {
        SelectionResult result(target, SelectionAlgorithm::SRD);
        for (size_t i : indices) result.AddInput(pool[i]);
        result.RecalculateWaste(params.min_viable_change, params.m_cost_of_change, params.m_change_fee);
        return result;
    };

    // Unneeded inputs are dropped while the remainder still covers the target
    {
        const SelectionResult selection{make_selection(utxo_pool, {0, 1, 2, 3}, 9 * CENT, cs_params)};
        auto pruned = PruneSelection(selection, utxo_pool, cs_params);
        BOOST_REQUIRE(pruned);
        pruned->RecalculateWaste(cs_params.min_viable_change, cs_params.m_cost_of_change, cs_params.m_change_fee);
        BOOST_CHECK_EQUAL(InputAmountsToString(*pruned), "[" + util::ToString(10 * CENT + cs_params.m_effective_feerate.GetFee(P2WPKH_INPUT_VSIZE)) + "]");
        BOOST_CHECK(pruned->GetWaste() < selection.GetWaste());
        BOOST_CHECK(pruned->GetAlgo() == SelectionAlgorithm::SRD);
    }
    // Largest-first order: from {1, 2, 3} with target 3, drops 3 and keeps {1, 2} (smallest-first would keep {3})
    {
        const SelectionResult selection{make_selection(utxo_pool, {0, 1, 2}, 3 * CENT, cs_params)};
        auto pruned = PruneSelection(selection, utxo_pool, cs_params);
        BOOST_REQUIRE(pruned);
        pruned->RecalculateWaste(cs_params.min_viable_change, cs_params.m_cost_of_change, cs_params.m_change_fee);
        BOOST_CHECK_EQUAL(pruned->GetInputSet().size(), 2U);
        BOOST_CHECK_EQUAL(pruned->GetSelectedEffectiveValue(), 3 * CENT);
        BOOST_CHECK(pruned->GetWaste() < selection.GetWaste());
    }
    // Equal-amount ties drop the higher-waste / heavier group first and keep the lighter one
    {
        std::vector<OutputGroup> tie_pool;
        tie_pool.push_back(MakeCoin(5 * CENT, true, cs_params, /*custom_spending_vsize=*/P2WPKH_INPUT_VSIZE));
        tie_pool.push_back(MakeCoin(5 * CENT, true, cs_params, /*custom_spending_vsize=*/200));
        const SelectionResult selection{make_selection(tie_pool, {0, 1}, 4 * CENT, cs_params)};
        auto pruned = PruneSelection(selection, tie_pool, cs_params);
        BOOST_REQUIRE(pruned);
        pruned->RecalculateWaste(cs_params.min_viable_change, cs_params.m_cost_of_change, cs_params.m_change_fee);
        BOOST_CHECK_EQUAL(pruned->GetInputSet().size(), 1U);
        BOOST_CHECK_EQUAL(pruned->GetWeight(), 4 * P2WPKH_INPUT_VSIZE);
        BOOST_CHECK(pruned->GetWaste() < selection.GetWaste());
    }
    // Nothing can be dropped: every input is needed
    {
        const SelectionResult selection{make_selection(utxo_pool, {0, 1, 2}, 6 * CENT, cs_params)};
        BOOST_CHECK(!PruneSelection(selection, utxo_pool, cs_params));
    }
    // Dropping an unneeded input can turn a selection with change into an exact match without change
    {
        const SelectionResult selection{make_selection(utxo_pool, {0, 2}, 3 * CENT, cs_params)};
        auto pruned = PruneSelection(selection, utxo_pool, cs_params);
        BOOST_REQUIRE(pruned);
        BOOST_CHECK_EQUAL(pruned->GetInputSet().size(), 1U);
        BOOST_CHECK_EQUAL(pruned->GetSelectedEffectiveValue(), 3 * CENT);
    }
    // Dropping an input is rejected when waste does not strictly decrease (e.g. at or below LTFRE)
    {
        for (int low_feerate : {5'000, 10'000}) {
            const CoinSelectionParams low_params = init_cs_params(low_feerate);
            std::vector<OutputGroup> low_pool;
            AddCoins(low_pool, {2 * CENT, 3 * CENT}, low_params);
            const SelectionResult selection{make_selection(low_pool, {0, 1}, 1 * CENT, low_params)};
            BOOST_CHECK(!PruneSelection(selection, low_pool, low_params));
        }
    }
    // Dropping an input is rejected when it would produce change below CHANGE_LOWER, and allowed at >= CHANGE_LOWER
    {
        const CAmount change_fee{cs_params.m_change_fee};
        std::vector<OutputGroup> change_pool;
        AddCoins(change_pool, {3 * CENT + change_fee + CHANGE_LOWER - 1, 1 * CENT}, cs_params);
        const SelectionResult near_dust_sel{make_selection(change_pool, {0, 1}, 3 * CENT, cs_params)};
        BOOST_CHECK(!PruneSelection(near_dust_sel, change_pool, cs_params));

        std::vector<OutputGroup> healthy_pool;
        AddCoins(healthy_pool, {3 * CENT + change_fee + CHANGE_LOWER, 1 * CENT}, cs_params);
        const SelectionResult healthy_sel{make_selection(healthy_pool, {0, 1}, 3 * CENT, cs_params)};
        auto pruned = PruneSelection(healthy_sel, healthy_pool, cs_params);
        BOOST_REQUIRE(pruned);
        BOOST_CHECK_EQUAL(pruned->GetInputSet().size(), 1U);
    }
    // SFFO: exact match (zero excess) and viable-change prunes are allowed, while changeless non-zero excess is skipped
    {
        CoinSelectionParams sffo_params = cs_params;
        sffo_params.m_subtract_fee_outputs = true;
        sffo_params.min_viable_change = 0;
        std::vector<OutputGroup> sffo_pool;
        sffo_pool.push_back(MakeCoin(1 * CENT, /*is_eff_value=*/false, sffo_params));
        sffo_pool.push_back(MakeCoin(3 * CENT, /*is_eff_value=*/false, sffo_params));
        const SelectionResult selection{make_selection(sffo_pool, {0, 1}, 3 * CENT, sffo_params)};
        auto pruned = PruneSelection(selection, sffo_pool, sffo_params);
        BOOST_REQUIRE(pruned);
        pruned->RecalculateWaste(sffo_params.min_viable_change, sffo_params.m_cost_of_change, sffo_params.m_change_fee);
        BOOST_CHECK_EQUAL(pruned->GetInputSet().size(), 1U);
        BOOST_CHECK_EQUAL(pruned->GetSelectedValue(), 3 * CENT);
        BOOST_CHECK(pruned->GetWaste() < selection.GetWaste());

        // Non-zero excess below min_viable_change must not be pruned under SFFO (would subsidize or overpay recipient)
        sffo_params.min_viable_change = 1'000;
        std::vector<OutputGroup> sffo_excess_pool;
        sffo_excess_pool.push_back(MakeCoin(3 * CENT + 500, /*is_eff_value=*/false, sffo_params));
        sffo_excess_pool.push_back(MakeCoin(1 * CENT, /*is_eff_value=*/false, sffo_params));
        const SelectionResult excess_sel{make_selection(sffo_excess_pool, {0, 1}, 3 * CENT, sffo_params)};
        BOOST_CHECK(!PruneSelection(excess_sel, sffo_excess_pool, sffo_params));
    }
    // Multi-output OutputGroup is pruned atomically, and partially selected groups are rejected
    {
        std::vector<OutputGroup> grouped_pool;
        OutputGroup multi_group(cs_params);
        multi_group.Insert(MakeCoin(1 * CENT, true, cs_params).m_outputs[0], /*ancestors=*/0, /*cluster_count=*/0);
        multi_group.Insert(MakeCoin(1 * CENT, true, cs_params).m_outputs[0], /*ancestors=*/0, /*cluster_count=*/0);
        grouped_pool.push_back(multi_group);
        grouped_pool.push_back(MakeCoin(5 * CENT, true, cs_params));

        const SelectionResult full_sel{make_selection(grouped_pool, {0, 1}, 4 * CENT, cs_params)};
        auto pruned = PruneSelection(full_sel, grouped_pool, cs_params);
        BOOST_REQUIRE(pruned);
        BOOST_CHECK_EQUAL(pruned->GetInputSet().size(), 1U);
        BOOST_CHECK_EQUAL(pruned->GetSelectedEffectiveValue(), 5 * CENT);

        SelectionResult partial_sel(4 * CENT, SelectionAlgorithm::SRD);
        partial_sel.AddInput(grouped_pool[1]);
        partial_sel.AddInputs({multi_group.m_outputs[0]}, /*subtract_fee_outputs=*/false);
        BOOST_CHECK(!PruneSelection(partial_sel, grouped_pool, cs_params));
    }
    // Negative-effective-value UTXO in a mixed pool is dropped above LTFRE
    {
        std::vector<OutputGroup> mixed_pool;
        AddCoins(mixed_pool, {3 * CENT, -100}, cs_params);
        const SelectionResult selection{make_selection(mixed_pool, {0, 1}, 2 * CENT, cs_params)};
        auto pruned = PruneSelection(selection, mixed_pool, cs_params);
        BOOST_REQUIRE(pruned);
        BOOST_CHECK_EQUAL(pruned->GetInputSet().size(), 1U);
        BOOST_CHECK_EQUAL(pruned->GetSelectedEffectiveValue(), 3 * CENT);
    }
    // A single-input selection is never pruned
    {
        const SelectionResult selection{make_selection(utxo_pool, {3}, 1 * CENT, cs_params)};
        BOOST_CHECK(!PruneSelection(selection, utxo_pool, cs_params));
    }
    // Selections with inputs from outside the pool are left alone
    {
        std::vector<OutputGroup> other_pool;
        AddCoins(other_pool, {4 * CENT}, cs_params);
        SelectionResult selection{make_selection(utxo_pool, {0, 3}, 1 * CENT, cs_params)};
        selection.AddInput(other_pool[0]);
        BOOST_CHECK(!PruneSelection(selection, utxo_pool, cs_params));
    }
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet

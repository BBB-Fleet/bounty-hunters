"""Fix19: Agent 2 Accountant math gate must not fake-pass.

Audit (Dec 19) verified by execution that validate_evm_math passed on
any single typed line with a non-negative int: a typed zero, a lone
price_feed 1, and an RPC_VALUE with no method all put "EVM math
verified" into the Boss approval chain. These tests pin the new
contract: a role-tagged gain AND loss pair, provenance on every
value, no zero/single/conflicting-duplicate passes, kind/decimals
consistency, and checked arithmetic (0 < gain <= loss, net
consistent when present).
"""

import json
import unittest

from agents.b2_2_accountant import validate_evm_math


def sim(role, value, kind="wei", computed_from="withdraw(vault_balance, deposit)",
        **extra):
    data = {"kind": kind, "value": value, "role": role}
    if computed_from is not None:
        data["computed_from"] = computed_from
    data.update(extra)
    return "SIM_VALUE " + json.dumps(data)


def rpc(role, value, kind="wei", method="eth_getBalance", **extra):
    data = {"kind": kind, "value": value, "role": role}
    if method is not None:
        data["method"] = method
    data.update(extra)
    return "RPC_VALUE " + json.dumps(data)


def pair(gain=600, loss=1000, **kw):
    return "\n".join([
        sim("attacker_gain", gain, **kw),
        sim("victim_loss", loss, **kw),
    ])


class AuditFakePassesNowFail(unittest.TestCase):
    def test_single_typed_zero_fails(self):
        ok, _ = validate_evm_math('SIM_VALUE {"kind": "wei", "value": 0}')
        self.assertFalse(ok)

    def test_lone_price_feed_fails(self):
        ok, _ = validate_evm_math(
            'SIM_VALUE {"kind": "price_feed", "value": 1}')
        self.assertFalse(ok)

    def test_price_feed_pair_still_fails(self):
        # A price is not an amount, even role-tagged with provenance.
        log = "\n".join([
            sim("attacker_gain", 100, kind="price_feed"),
            sim("victim_loss", 100, kind="price_feed"),
        ])
        ok, reason = validate_evm_math(log)
        self.assertFalse(ok)
        self.assertIn("price_feed", reason)

    def test_rpc_value_without_method_fails(self):
        ok, reason = validate_evm_math(
            'RPC_VALUE {"kind": "wei", "value": 1000}')
        self.assertFalse(ok)

    def test_rpc_pair_without_method_fails(self):
        log = "\n".join([rpc("attacker_gain", 600, method=None),
                         rpc("victim_loss", 1000, method=None)])
        ok, reason = validate_evm_math(log)
        self.assertFalse(ok)
        self.assertIn("method", reason)

    def test_single_positive_typed_value_fails(self):
        ok, reason = validate_evm_math(sim("attacker_gain", 10 ** 18))
        self.assertFalse(ok)
        self.assertIn("loss", reason)

    def test_loss_without_gain_fails(self):
        ok, reason = validate_evm_math(sim("victim_loss", 1000))
        self.assertFalse(ok)
        self.assertIn("gain", reason)

    def test_zero_gain_or_loss_fails(self):
        self.assertFalse(validate_evm_math(pair(gain=0))[0])
        self.assertFalse(validate_evm_math(pair(loss=0))[0])
        self.assertFalse(validate_evm_math(pair(gain=0, loss=0))[0])

    def test_unroled_pair_fails(self):
        log = "\n".join([
            'SIM_VALUE {"kind": "wei", "value": 600, '
            '"computed_from": "withdraw(a, b)"}',
            'SIM_VALUE {"kind": "wei", "value": 1000, '
            '"computed_from": "withdraw(a, b)"}',
        ])
        self.assertFalse(validate_evm_math(log)[0])

    def test_unknown_role_fails(self):
        log = "\n".join([sim("balance", 600), sim("victim_loss", 1000)])
        self.assertFalse(validate_evm_math(log)[0])


class ProvenanceRequired(unittest.TestCase):
    def test_sim_without_computed_from_fails(self):
        log = "\n".join([
            sim("attacker_gain", 600, computed_from=None),
            sim("victim_loss", 1000),
        ])
        ok, reason = validate_evm_math(log)
        self.assertFalse(ok)
        self.assertIn("computed_from", reason)

    def test_placeholder_computed_from_fails(self):
        for placeholder in ("...", "unknown", "computed", "", "1000-400"):
            log = "\n".join([
                sim("attacker_gain", 600, computed_from=placeholder),
                sim("victim_loss", 1000),
            ])
            self.assertFalse(validate_evm_math(log)[0], placeholder)

    def test_placeholder_method_fails(self):
        log = "\n".join([rpc("attacker_gain", 600, method="rpc"),
                         rpc("victim_loss", 1000)])
        self.assertFalse(validate_evm_math(log)[0])

    def test_rpc_pair_with_method_passes(self):
        log = "\n".join([rpc("attacker_gain", 600),
                         rpc("victim_loss", 1000, method="eth_call")])
        self.assertTrue(validate_evm_math(log)[0])


class ValidPairsPass(unittest.TestCase):
    def test_sim_pair_gain_below_loss_passes(self):
        self.assertTrue(validate_evm_math(pair())[0])

    def test_sim_pair_gain_equal_loss_passes(self):
        self.assertTrue(validate_evm_math(pair(gain=1000, loss=1000))[0])

    def test_role_aliases_pass(self):
        for gain_role, loss_role in (
                ("gain", "loss"),
                ("attacker_gain", "vault_loss"),
                ("attacker_profit", "protocol_loss")):
            log = "\n".join([sim(gain_role, 600), sim(loss_role, 1000)])
            self.assertTrue(validate_evm_math(log)[0],
                            (gain_role, loss_role))

    def test_three_identical_trial_repeats_pass(self):
        # The runner concatenates 3 trial stdouts into one log.
        log = "\n".join([pair()] * 3)
        self.assertTrue(validate_evm_math(log)[0])

    def test_free_text_and_chain_grounding_ignored(self):
        log = ('attacker gained 999999 wei\n'
               'CHAIN_GROUNDING {"method": "eth_chainId", "chain_id": 1}\n'
               + pair())
        self.assertTrue(validate_evm_math(log)[0])

    def test_lamports_pair_passes(self):
        log = "\n".join([
            sim("attacker_gain", 600, kind="lamports",
                computed_from="withdraw_lamports(pool, stake)"),
            sim("victim_loss", 1000, kind="lamports",
                computed_from="withdraw_lamports(pool, stake)"),
        ])
        self.assertTrue(validate_evm_math(log)[0])

    def test_token_units_pair_with_decimals_passes(self):
        log = "\n".join([
            sim("attacker_gain", 600, kind="token_units", decimals=6,
                asset="USDC"),
            sim("victim_loss", 1000, kind="token_units", decimals=6,
                asset="usdc"),
        ])
        self.assertTrue(validate_evm_math(log)[0])


class ArithmeticChecked(unittest.TestCase):
    def test_gain_above_loss_fails(self):
        ok, reason = validate_evm_math(pair(gain=1001, loss=1000))
        self.assertFalse(ok)
        self.assertIn("Conservation", reason)

    def test_net_consistent_passes(self):
        log = pair() + "\n" + sim("net_gain", 550) + "\n" + sim("cost", 50)
        self.assertTrue(validate_evm_math(log)[0])

    def test_net_without_cost_at_most_gain(self):
        self.assertTrue(validate_evm_math(
            pair() + "\n" + sim("net", 600))[0])
        self.assertFalse(validate_evm_math(
            pair() + "\n" + sim("net", 601))[0])

    def test_net_not_equal_gain_minus_cost_fails(self):
        log = pair() + "\n" + sim("net_gain", 500) + "\n" + sim("cost", 50)
        ok, reason = validate_evm_math(log)
        self.assertFalse(ok)
        self.assertIn("Net inconsistency", reason)

    def test_zero_net_fails(self):
        self.assertFalse(validate_evm_math(
            pair() + "\n" + sim("net_gain", 0))[0])


class DuplicatesRejected(unittest.TestCase):
    def test_conflicting_duplicate_gain_fails(self):
        # Last-value-wins used to hide the first gain entirely.
        log = pair() + "\n" + sim("attacker_gain", 700)
        ok, reason = validate_evm_math(log)
        self.assertFalse(ok)
        self.assertIn("Conflicting duplicate", reason)

    def test_same_value_different_provenance_fails(self):
        log = pair() + "\n" + sim(
            "attacker_gain", 600, computed_from="other_fn(x, y)")
        self.assertFalse(validate_evm_math(log)[0])

    def test_alias_duplicate_fails(self):
        log = pair() + "\n" + sim("gain", 600)
        self.assertFalse(validate_evm_math(log)[0])

    def test_more_than_three_repeats_fails(self):
        log = "\n".join([pair()] * 4)
        self.assertFalse(validate_evm_math(log)[0])

    def test_uneven_role_repeats_fail(self):
        # Gain in 3 trials, loss in only 1: trials disagree.
        log = "\n".join([sim("attacker_gain", 600)] * 3
                        + [sim("victim_loss", 1000)])
        ok, reason = validate_evm_math(log)
        self.assertFalse(ok)
        self.assertIn("repeats", reason)

    def test_duplicate_json_key_fails(self):
        log = ('SIM_VALUE {"kind": "wei", "value": 0, "value": 600, '
               '"computed_from": "withdraw(a, b)", '
               '"role": "attacker_gain"}\n'
               + sim("victim_loss", 1000))
        self.assertFalse(validate_evm_math(log)[0])


class KindDecimalsConsistency(unittest.TestCase):
    def test_kind_mismatch_fails(self):
        log = "\n".join([
            sim("attacker_gain", 600, kind="wei"),
            sim("victim_loss", 1000, kind="token_units", decimals=18),
        ])
        ok, reason = validate_evm_math(log)
        self.assertFalse(ok)
        self.assertIn("Kind mismatch", reason)

    def test_wei_with_wrong_decimals_fails(self):
        log = "\n".join([
            sim("attacker_gain", 600, decimals=6),
            sim("victim_loss", 1000),
        ])
        self.assertFalse(validate_evm_math(log)[0])

    def test_token_units_without_decimals_fails(self):
        log = "\n".join([
            sim("attacker_gain", 600, kind="token_units"),
            sim("victim_loss", 1000, kind="token_units"),
        ])
        ok, reason = validate_evm_math(log)
        self.assertFalse(ok)
        self.assertIn("decimals", reason)

    def test_token_decimals_mismatch_fails(self):
        log = "\n".join([
            sim("attacker_gain", 600, kind="token_units", decimals=6),
            sim("victim_loss", 1000, kind="token_units", decimals=18),
        ])
        ok, reason = validate_evm_math(log)
        self.assertFalse(ok)
        self.assertIn("Decimals mismatch", reason)

    def test_asset_mismatch_fails(self):
        log = "\n".join([
            sim("attacker_gain", 600, kind="token_units", decimals=6,
                asset="USDC"),
            sim("victim_loss", 1000, kind="token_units", decimals=6,
                asset="DAI"),
        ])
        self.assertFalse(validate_evm_math(log)[0])

    def test_value_above_kind_max_fails(self):
        log = "\n".join([
            sim("attacker_gain", 2 ** 64, kind="lamports",
                computed_from="withdraw_lamports(pool, stake)"),
            sim("victim_loss", 2 ** 64, kind="lamports",
                computed_from="withdraw_lamports(pool, stake)"),
        ])
        self.assertFalse(validate_evm_math(log)[0])


class MalformedFailsClosed(unittest.TestCase):
    def test_empty_and_free_text_only_fail(self):
        self.assertFalse(validate_evm_math("")[0])
        self.assertFalse(validate_evm_math(None)[0])
        self.assertFalse(
            validate_evm_math("attacker gained 1000000 wei")[0])

    def test_malformed_typed_lines_fail(self):
        for log in ("SIM_VALUE ok",
                    "SIM_VALUE {not json}",
                    'SIM_VALUE {"kind": "wei", "value": 600} trailing',
                    pair() + "\nSIM_VALUE garbage"):
            self.assertFalse(validate_evm_math(log)[0], log)

    def test_non_integer_values_fail(self):
        for value in (600.0, "600", True, -600):
            log = "\n".join([sim("attacker_gain", value),
                             sim("victim_loss", 1000)])
            self.assertFalse(validate_evm_math(log)[0], value)

    def test_unhashable_fields_fail_not_crash(self):
        for log in (
                'SIM_VALUE {"kind": ["wei"], "value": 1, "role": "gain",'
                ' "computed_from": "f(x)"}',
                'SIM_VALUE {"kind": "token_units", "value": 1,'
                ' "role": "gain", "computed_from": "f(x)",'
                ' "decimals": [6]}'):
            self.assertFalse(validate_evm_math(log)[0], log)


if __name__ == "__main__":
    unittest.main()

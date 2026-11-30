"""
Regression test for the Fortinet "all rules show disabled" bug.

Root cause: FortiOS omits `set status` from a policy export when the policy
is enabled (enabled is the implicit default — FortiOS doesn't write default
values) and only emits `set status disable` when a rule is explicitly
turned off on the device. The assessment code used to default a *missing*
status key to "disable" in multiple places (FortinetAssessmentWorkbook.py,
FortinetFilteringAssessment.py FIL_V01_028 and friends), which inverted that
convention and reported every enabled rule as disabled.

First caught 2026-11-30 against a real customer Fortinet config (GS-Delhi-FG2)
where all 23 policies had no explicit status line and were all flagged as
"Disabled Rule Present" (FIL_V01_028).

`parse_firewall_rules()` now normalizes this once via
`rule.setdefault("status", "enable")` so every downstream check sees the
correct value. This test guards against that normalization being removed
or re-broken.
"""
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from api.lib.fortinet.FortinetFilteringAssessment import FortinetFilteringAssessment

FIXTURE_PATH = os.path.join(os.path.dirname(__file__), "fixtures", "fortinet_status_default.conf")


def _load_assessment():
    with open(FIXTURE_PATH) as f:
        lines = f.readlines()
    return FortinetFilteringAssessment(lines)


def test_rule_with_no_status_line_defaults_to_enabled():
    assessment = _load_assessment()
    rule = assessment.firewall_rules["1"]
    assert rule.get("status") == "enable"


def test_rule_with_explicit_disable_stays_disabled():
    assessment = _load_assessment()
    rule = assessment.firewall_rules["2"]
    assert rule.get("status") == "disable"


def test_rule_with_explicit_enable_stays_enabled():
    assessment = _load_assessment()
    rule = assessment.firewall_rules["3"]
    assert rule.get("status") == "enable"


def test_fil_v01_028_does_not_flag_rules_with_no_status_line():
    """'Disabled Rule Present' must not fire for rules FortiOS left at the
    implicit enabled default — only for rules explicitly disabled."""
    assessment = _load_assessment()
    flagged_rule_ids = assessment.findings.get("FIL_V01_028", [])
    assert "1" not in flagged_rule_ids, "rule with no status line (implicitly enabled) was wrongly flagged as disabled"
    assert "3" not in flagged_rule_ids, "explicitly enabled rule was wrongly flagged as disabled"
    assert "2" in flagged_rule_ids, "explicitly disabled rule should still be flagged"


def test_all_rules_enabled_by_default_matches_fortios_convention():
    """Sanity check mirroring the real-world Delhi config: a ruleset where
    no policy has an explicit status line should show 100% enabled, not
    100% disabled."""
    assessment = _load_assessment()
    statuses = [v.get("status") for v in assessment.firewall_rules.values()]
    assert statuses.count("disable") == 1
    assert statuses.count("enable") == 2

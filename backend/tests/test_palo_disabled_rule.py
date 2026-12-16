"""
Regression test for the Palo Alto "disabled rule shown as enabled" bug.

Root cause: PaloConfiguration.parse_policy_rule() correctly parses PAN-OS's
<disabled>yes</disabled>/absent-means-enabled convention into each rule's
'disabled' field ('yes' or 'no'), but nothing downstream ever read it.
PaloAuditSecurityPolicy/PaloAuditDecryptionPolicy had no "Disabled Rule
Present" check (unlike Fortinet's FIL_V01_028 / ASA's FIL_V01_015), and
PaloAssessmentWorkbookV2's Filtering/Decryption "Ruleset As Reviewed" sheets
had no Status/Enabled column at all - so a disabled rule rendered identically
to an enabled one everywhere in the report.

Fixed by adding FIL_V01_022 ("Filtering Rule Is Disabled") and DEC_V01_013
("Decryption Rule Is Disabled") checks that read rule['disabled'] == 'yes',
plus a "Status" column on both ruleset-as-reviewed sheets. This test guards
the check logic and polarity (disabled must not be inverted to look enabled,
or vice versa) against a synthetic fixture - never real customer data.
"""
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from api.lib.palo.PaloAuditSecurityPolicy import PaloAuditSecurityPolicy
from api.lib.palo.PaloAuditDecryptionPolicy import PaloAuditDecryptionPolicy

FIXTURE_PATH = os.path.join(os.path.dirname(__file__), "fixtures", "palo_disabled_rule.xml")


def _load_xml():
    with open(FIXTURE_PATH) as f:
        return f.read()


def _rule_by_name(rules, name):
    return next(r for r in rules if r["name"] == name)


def test_disabled_field_parsed_with_correct_polarity():
    """rule['disabled'] must be 'yes' only for the rule with an explicit
    <disabled>yes</disabled>, and 'no' for both the rule with an explicit
    <disabled>no</disabled> and the rule with no <disabled> tag at all
    (PAN-OS's implicit-enabled default)."""
    audit = PaloAuditSecurityPolicy(_load_xml())
    assert _rule_by_name(audit.security_rules, "Enabled-No-Disabled-Tag")["disabled"] == "no"
    assert _rule_by_name(audit.security_rules, "Explicitly-Disabled")["disabled"] == "yes"
    assert _rule_by_name(audit.security_rules, "Explicitly-Enabled")["disabled"] == "no"


def test_fil_v01_022_flags_only_disabled_security_rules():
    audit = PaloAuditSecurityPolicy(_load_xml())
    flagged_names = {name for name, _ in audit.security_policy_findings.get("FIL_V01_022", [])}
    assert flagged_names == {"Explicitly-Disabled"}


def test_dec_v01_013_flags_only_disabled_decryption_rules():
    audit = PaloAuditDecryptionPolicy(_load_xml())
    flagged_names = {name for name, _ in audit.decryption_policy_findings.get("DEC_V01_013", [])}
    assert flagged_names == {"Decrypt-Disabled"}

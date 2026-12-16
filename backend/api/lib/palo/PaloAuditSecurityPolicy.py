from api.lib.palo.PaloConfiguration import PaloConfiguration
from itertools import combinations
import os, json, pprint


class PaloAuditSecurityPolicy(PaloConfiguration):
    def __init__(self, xmlconfig, vsys='vsys1', wan_zones=[], excluded_checks=[], security_rules_override=None):
        super().__init__(xmlconfig, vsys, wan_zones, security_rules_override=security_rules_override)
        self.security_policy_findings = {}
        self.excluded_checks = excluded_checks
        self.run_all_filtering_checks()
        
    @property
    def finding_data(self):
        with open(os.path.abspath(os.path.join(os.path.dirname( __file__ ), 'finding_data', 'filtering.json')), "r") as f:
            return json.load(f)

    def add_fil_finding(self, finding_id, rule, finding_data):
        if finding_id not in self.security_policy_findings:
            # Add finding id placehoder
            self.security_policy_findings[finding_id] = []
        # Add the findings to the finding list and the security rule
        self.security_policy_findings[finding_id].append(
            (rule["name"], finding_data))
        if finding_id not in rule["findings"]:
            rule["findings"].append(finding_id)

    def run_all_filtering_checks(self):
        method_names_that_check_entire_rulebase = [
            "FIL_V01_001", "FIL_V01_003"]
        all_class_methods = [getattr(self, name) for name in dir(self)]
        methods_for_individual_rules = [method for method in all_class_methods
                                        if callable(method) and
                                        method.__name__.startswith("FIL_V01_") and
                                        method.__name__ not in method_names_that_check_entire_rulebase and method.__name__ not in self.excluded_checks]
        methods_for_entire_rulebase = [method for method in all_class_methods
                                       if callable(method) and
                                       method.__name__.startswith("FIL_V01_") and
                                       method.__name__ in method_names_that_check_entire_rulebase and method.__name__ not in self.excluded_checks]
        self.check_errors = []
        # Run methods that need to check the entire rulebase.
        for method in methods_for_entire_rulebase:
            try:
                method()
            except Exception as e:
                self.check_errors.append(f"{method.__name__}: {e}")
        # Run methods that only need to check a single rule
        for rule in self.security_rules:
            for method in methods_for_individual_rules:
                # A malformed/unusual single rule must not stop the remaining
                # rules or checks from being evaluated.
                try:
                    method(rule)
                except Exception as e:
                    self.check_errors.append(f"{method.__name__} on rule '{rule.get('name','?')}': {e}")
                
                    
    def sort_by_severity(self):
        critical, high, medium, low, bp = ([], [], [], [], [])
        for k, v in self.security_policy_findings.items():
            if self.finding_data[k]['severity'].lower() == 'critical':
                critical.append((k, v))
            if self.finding_data[k]['severity'].lower() == 'high':
                high.append((k, v))
            if self.finding_data[k]['severity'].lower() == 'medium':
                medium.append((k, v))
            if self.finding_data[k]['severity'].lower() == 'low':
                low.append((k, v))
            if self.finding_data[k]['severity'].lower() == 'best practice':
                bp.append((k, v))
        return critical+high+medium+low+bp

    def _check_rule_item_equality(self, a: list, b: list, item_key: str):
        '''
        Checks to see if two configured items in a ruleset are equal
        '''
        if a[item_key] == b[item_key]:
            return True
        if a[item_key] == 'any' or b[item_key] == 'any':
            return True

    def FIL_V01_001(self):
        '''
        Checks for fully shadowed rules.

        Rules that match the query, but will never actually handle any of the traffic included in the query. 
        All of the traffic included in both the rule and the query is handled by a rule or rules higher up in
        the rulebase
        '''
        finding_id = 'FIL_V01_001'
        shadowing_occured = False
        for rule_a, rule_b in combinations(self.security_rules, 2):
            # If a is not equal to b continue.
            if not self._check_rule_item_equality(rule_a, rule_b, 'application') or \
                    not self._check_rule_item_equality(rule_a, rule_b, 'services') or \
                    not self._check_rule_item_equality(rule_a, rule_b, 'src_users') or \
                    not self._check_rule_item_equality(rule_a, rule_b, 'src_zones') or \
                    not self._check_rule_item_equality(rule_a, rule_b, 'dst_zones') or \
                    not self._check_rule_item_equality(rule_a, rule_b, 'src_addresses') or \
                    not self._check_rule_item_equality(rule_a, rule_b, 'dst_addresses'):
                continue
            # Rule configuration is equal, shadowed, add the finding, set shadowing to true.
            self.add_fil_finding(
                finding_id, rule_a, f"This rule fully shadows rule with name \" {rule_b['name']} \"")
            shadowing_occured = True
        if shadowing_occured:
            return True
        return False

    def FIL_V01_002(self, rule):
        '''
        Checks for a configured description on the security rule.
        '''
        finding_id = 'FIL_V01_002'
        if not rule.get('description', ''):
            self.add_fil_finding(
                finding_id, rule, f"Configured Description: None")
            return True

    def FIL_V01_003(self):
        '''
        Checks to make sure the interzone default rule is set to block
        '''
        finding_id = 'FIL_V01_003'
        interzone_default_rule = self.configuration.find(
            ".//default-security-rules/rules/entry[@name='interzone-default']")
        if interzone_default_rule is None:
            interzone_default_rule = {
                "name": "Interzone Default Rule", "findings": []}
            self.add_fil_finding(
                finding_id, interzone_default_rule, f"Interzone default rule not found.")
            return True
        interzone_default_rule = self.parse_policy_rule(interzone_default_rule ,-2)
        if interzone_default_rule['action'] == 'drop' or interzone_default_rule['action'] == 'deny':
            return False
        self.add_fil_finding(finding_id, interzone_default_rule,
                             f"Configured Action: {interzone_default_rule['action']}")
        return True

    def FIL_V01_004(self, rule):
        '''
        Checks to see if a source user, address or device has been configured.
        '''
        finding_id = 'FIL_V01_004'
        source_addresses = rule['src_addresses']
        source_users = rule['src_users']
        action = rule['action']
        if 'any' in source_addresses and 'any' in source_users and action == 'allow':
            self.add_fil_finding(
                finding_id, rule, f"Source User: {source_users}, Source Addresses: {source_addresses}, Action: {action}")
            return True
        return False

    def FIL_V01_005(self, rule):
        '''
        Checks to see if a destination address has been configured.
        '''
        finding_id = 'FIL_V01_005'
        destination_addresses = rule['dst_addresses']
        action = rule['action']
        if 'any' in destination_addresses and action == 'allow':
            self.add_fil_finding(
                finding_id, rule, f"Configured Destination: {destination_addresses}")
            return True
        return False

    def FIL_V01_006(self, rule):
        '''
        Checks to see if any has been configured for the service.
        '''
        finding_id = 'FIL_V01_006'
        services = rule['services']
        action = rule['action']
        if 'any' in services and 'any' and action == 'allow':
            self.add_fil_finding(
                finding_id, rule, f"Configured Services: {services}, Action: {action}")
            return True
        return False

    def FIL_V01_007(self, rule):
        '''
        Checks to see if any has been configured for the application.
        '''
        finding_id = 'FIL_V01_007'
        application = rule['application']
        action = rule['action']
        if 'any' in application and 'any' and action == 'allow':
            self.add_fil_finding(
                finding_id, rule, f"Configured Application: {application}, Configured Action: {action}")
            return True
        return False

    def FIL_V01_008(self, rule):
        '''
        Checks to ensure that 'any' has not been configured on a filtering rule in two of the three criteria, being
        source, destination, services/applicaitons.
        '''
        finding_id = 'FIL_V01_008'
        applications = rule['application']
        services = rule['services']
        destination = rule['dst_addresses']
        source_user = rule['src_users']
        source_addresses = rule['src_addresses']
        action = rule['action']
        verification = f"Configured Action: {action}, Configured Source Addresses: {source_addresses}, \
                Configured Source Users: {source_user}, Configured Destination Addresss {destination}, \
                Configured Applicationss: {applications}, Configured Services: {services}"
        any_count = 0
        if action != 'allow':
            return False
        if 'any' in applications and 'any' in services:
            any_count += 1
        if 'any' in destination:
            any_count += 1
        if 'any' in source_addresses and 'any' in source_user:
            any_count += 1
        if any_count == 2:
            self.add_fil_finding(finding_id, rule, verification)
            return True
        return False

    def FIL_V01_009(self, rule):
        '''
        Checks to ensure that 'any' has not been configured on a filtering rule in three of the three criteria, being
        source, destination, services/applicaitons.
        '''
        finding_id = 'FIL_V01_009'
        applications = rule['application']
        services = rule['services']
        destination = rule['dst_addresses']
        source_user = rule['src_users']
        source_addresses = rule['src_addresses']
        action = rule['action']
        verification = f"Configured Action: {action}, Configured Source Addresses: {source_addresses}, \
                Configured Source Users: {source_user}, Configured Destination Addresss {destination}, \
                Configured Applicationss: {applications}, Configured Services: {services}"
        any_count = 0
        if action != 'allow':
            return False
        if 'any' in applications and 'any' in services:
            any_count += 1
        if 'any' in destination:
            any_count += 1
        if 'any' in source_addresses and 'any' in source_user:
            any_count += 1
        if any_count == 3:
            self.add_fil_finding(finding_id, rule, verification)
            return True
        return False

    def FIL_V01_010(self, rule):
        '''
        Checks the filtering rule to see if application and services have been set to any.
        '''
        finding_id = 'FIL_V01_010'
        applications = rule['application']
        services = rule['services']
        action = rule['action']
        verification = f"Configured Action: {action}, Configured Applicationss: {applications}, Configured Services: {services}"
        if action != 'allow':
            return False
        if 'any' in applications and 'any' in services:
            self.add_fil_finding(finding_id, rule, verification)
            return True
        return False

    def FIL_V01_011(self, rule):
        '''
        Checks the filtering rule to see if it allows traffic to a wan zone and if there exists a url-filtering profile.
        '''
        finding_id = 'FIL_V01_011'
        action = rule['action']
        profile_settings = rule['profile_setting']
        verification = f"Configured Action: {action}, Configured Security Profiles: {profile_settings}"
        if action != 'allow':
            return False
        # Only flag rules whose destination includes a WAN zone (or 'any')
        dst_zones = rule['dst_zones']
        if not any(zone in self.wan_zones or zone == 'any' for zone in dst_zones):
            return False
        # No security profiles at all
        if len(profile_settings) < 1:
            self.add_fil_finding(finding_id, rule, verification)
            return True
        # Multiple profiles listed inline — check if url-filtering is absent
        if len(profile_settings) > 1:
            if 'url-filtering' not in '\t'.join(profile_settings):
                self.add_fil_finding(finding_id, rule, verification)
                return True
        # Single entry is a profile group name — look up the group
        if len(profile_settings) == 1:
            group_name = profile_settings[0][7:] if profile_settings[0].startswith('group: ') else profile_settings[0]
            profiles = self.get_security_profiles_by_security_profile_group_name(group_name=group_name)
            if not profiles.get('url-filtering', ''):
                self.add_fil_finding(finding_id, rule, verification)
                return True
        return False

    def FIL_V01_012(self, rule):
        '''
        Checks the filtering rule to see if logging is enabled for all permit rules.
        '''
        finding_id = 'FIL_V01_012'
        action = rule['action']
        log_setting = rule['log_setting']
        verification = f"Configured Logging: {log_setting or 'None'}"
        if action != 'allow':
            return False
        if log_setting == None or log_setting == '':
            self.add_fil_finding(finding_id, rule, verification)
            return True
        return False

    def FIL_V01_013(self, rule):
        '''
        Checks the filtering rule to see if security profiles are applied to all permit rules.
        '''
        finding_id = 'FIL_V01_013'
        action = rule['action']
        profile_setting = rule['profile_setting']
        verification = f"Configured Profile(s): {profile_setting or 'None'}"
        if action != 'allow':
            return False
        if profile_setting == None or profile_setting == '' or profile_setting == []:
            self.add_fil_finding(finding_id, rule, verification)
            return True
        return False

    def FIL_V01_022(self, rule):
        '''
        Checks whether the filtering rule has been disabled. PaloConfiguration.parse_policy_rule
        parses this into rule['disabled'] ('yes' when <disabled>yes</disabled> is present, else
        'no') but nothing previously consumed that field - disabled rules were parsed correctly
        but never flagged, and the Filtering Policy sheet had no column showing a rule's
        enabled/disabled state, so a disabled rule looked identical to an enabled one in the
        report. Mirrors Fortinet's FIL_V01_028 / ASA's FIL_V01_015 ("Filtering Rule Is Disabled").
        '''
        finding_id = 'FIL_V01_022'
        if rule.get('disabled') == 'yes':
            self.add_fil_finding(finding_id, rule, f"Configured Status: Disabled")
            return True
        return False

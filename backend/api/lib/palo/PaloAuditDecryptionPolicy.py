from api.lib.palo.PaloConfiguration import PaloConfiguration
import os, json

class PaloAuditDecryptionPolicy(PaloConfiguration):
    def __init__(self, xmlconfig, vsys='vsys1', wan_zones=[], excluded_checks=[], decryption_rules_override=None):
        super().__init__(xmlconfig, vsys, wan_zones, decryption_rules_override=decryption_rules_override)
        self.decryption_policy_findings = {}
        self.excluded_checks = excluded_checks
        self.run_all_decryption_checks()
        
    @property
    def finding_data(self):
        with open(os.path.abspath(os.path.join(os.path.dirname( __file__ ), 'finding_data', 'decryption.json')), "r") as f:
            return json.load(f)

    def run_all_decryption_checks(self):
        method_names_that_check_entire_rulebase = []
        all_class_methods = [getattr(self, name) for name in dir(self)]
        methods_for_individual_rules = [method for method in all_class_methods
                                        if callable(method) and
                                        method.__name__.startswith("DEC_V01_") and
                                        method.__name__ not in method_names_that_check_entire_rulebase and
                                        method.__name__ not in self.excluded_checks]
        methods_for_entire_rulebase = [method for method in all_class_methods
                                       if callable(method) and
                                       method.__name__.startswith("DEC_V01_") and
                                       method.__name__ in method_names_that_check_entire_rulebase and
                                       method.__name__ not in self.excluded_checks]
        self.check_errors = []
        # Run methods that need to check the entire rulebase.
        for method in methods_for_entire_rulebase:
            try:
                method()
            except Exception as e:
                self.check_errors.append(f"{method.__name__}: {e}")
        # Run methods that only need to check a single rule
        for rule in self.decryption_rules:
            for method in methods_for_individual_rules:
                try:
                    method(rule)
                except Exception as e:
                    self.check_errors.append(f"{method.__name__} on rule '{rule.get('name','?')}': {e}")

    def add_dec_finding(self, finding_id: str, rule: dict, verification: str) -> None:
        if finding_id not in self.decryption_policy_findings:
            self.decryption_policy_findings[finding_id] = []
        self.decryption_policy_findings[finding_id].append(
            (rule["name"], verification))
        if finding_id not in rule["findings"]:
            rule["findings"].append(finding_id)
            
                
    def sort_by_severity(self):
        critical, high, medium, low, bp = ([], [], [], [], [])
        for k, v in self.decryption_policy_findings.items():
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

    def DEC_V01_001(self, rule):
        '''
        Checks for the existance of a decryption profile on the decryption rule.
        '''
        finding_id = 'DEC_V01_001'
        verification = f"Configured Profile: {rule.get('profile', 'None')}"
        if not rule.get('profile', ''):
            self.add_dec_finding(finding_id, rule, verification)
            return True

    def DEC_V01_002(self, rule: dict):
        '''
        Checks for a configured description on the decryption rule.
        '''
        finding_id = 'DEC_V01_002'
        verification = f"Configured Description: {rule.get('description','N/A')}"
        if not rule.get('description', ''):
            self.add_dec_finding(finding_id, rule, verification)
            return True

    def DEC_V01_003(self, rule):
        '''
        Checks to ensure the decryption profile used blocks sessions with expired certificates.
        '''
        finding_id = 'DEC_V01_003'
        verification = f"Decryption Profile Used: {rule.get('profile', 'None')}"
        decryption_profile = rule['profile']
        if not decryption_profile:
            # Already checked via no-decryption-profile, DEC_V01_001.
            return True
        forward_proxy_block_expired = self.configuration.find(
            f".//profiles/decryption/entry[@name='{decryption_profile}']/ssl-forward-proxy/block-expired-certificate")
        no_proxy_block_expired = self.configuration.find(
            f".//profiles/decryption/entry[@name='{decryption_profile}']/ssl-no-proxy/block-expired-certificate")

        if rule['type'] == 'ssl-forward-proxy' and forward_proxy_block_expired is None:
            self.add_dec_finding(
                finding_id, rule, verification+self._xml_to_string(forward_proxy_block_expired))
            return True
        if rule['type'] == 'ssl-forward-proxy' and forward_proxy_block_expired.text != 'yes':
            self.add_dec_finding(
                finding_id, rule, verification+self._xml_to_string(forward_proxy_block_expired))
            return True
        if rule['type'] == 'ssl-no-proxy' and no_proxy_block_expired is None:
            self.add_dec_finding(
                finding_id, rule, verification+self._xml_to_string(no_proxy_block_expired))
            return True
        if rule['type'] == 'ssl-no-proxy' and no_proxy_block_expired.text != 'yes':
            self.add_dec_finding(
                finding_id, rule, verification+self._xml_to_string(no_proxy_block_expired))
            return True
        return False

    def DEC_V01_004(self, rule):
        '''
        Checks to ensure the decryption profile used blocks sessions with untrusted issuers.
        '''
        finding_id = 'DEC_V01_004'
        verification = f"Decryption Profile Used: {rule.get('profile', 'None')}"
        decryption_profile = rule['profile']
        if not decryption_profile:
            # Already checked via no-decryption-profile, DEC_V01_001.
            return True
        forward_block_untrusted_cert = self.configuration.find(
            f".//profiles/decryption/entry[@name='{decryption_profile}']/ssl-forward-proxy/block-untrusted-issuer")
        no_proxy_block_untrusted = self.configuration.find(
            f".//profiles/decryption/entry[@name='{decryption_profile}']/ssl-no-proxy/block-untrusted-issuer")

        if rule['type'] == 'ssl-forward-proxy' and forward_block_untrusted_cert is None:
            self.add_dec_finding(finding_id, rule, verification +
                                 self._xml_to_string(forward_block_untrusted_cert))
            return True
        if rule['type'] == 'ssl-forward-proxy' and forward_block_untrusted_cert.text != 'yes':
            self.add_dec_finding(finding_id, rule, verification +
                                 self._xml_to_string(forward_block_untrusted_cert))
            return True
        if rule['type'] == 'ssl-no-proxy' and no_proxy_block_untrusted is None:
            self.add_dec_finding(
                finding_id, rule, verification+self._xml_to_string(no_proxy_block_untrusted))
            return True
        if rule['type'] == 'ssl-no-proxy' and no_proxy_block_untrusted.text != 'yes':
            self.add_dec_finding(
                finding_id, rule, verification+self._xml_to_string(no_proxy_block_untrusted))
        return False

    def DEC_V01_005(self, rule):
        '''
        Checks to ensure the decryption profile used blocks sessions with an unknown certificate status.
        '''
        finding_id = 'DEC_V01_005'
        verification = f"Decryption Profile Used: {rule.get('profile', 'None')}"
        decryption_profile = rule['profile']
        if not decryption_profile:
            # Already checked via no-decryption-profile, DEC_V01_001.
            return True
        forward_block_unknown_cert = self.configuration.find(
            f".//profiles/decryption/entry[@name='{decryption_profile}']/ssl-forward-proxy/block-unknown-cert")

        if rule['type'] != 'ssl-forward-proxy':
            return False
        if forward_block_unknown_cert is None:
            self.add_dec_finding(finding_id, rule, verification)
            return True
        if forward_block_unknown_cert.text != 'yes':
            self.add_dec_finding(finding_id, rule, verification)
            return True
        return False

    def DEC_V01_006(self, rule):
        '''
        Checks to ensure the decryption profile used blocks sessions with unsupported versions.
        '''
        finding_id = 'DEC_V01_006'
        decryption_profile = rule['profile']
        verification = f"Decryption Profile Used: {rule.get('profile', 'None')}"
        if not decryption_profile:
            # Already checked via no-decryption-profile, DEC_V01_001.
            return True
        forward_block_unsupported_version = self.configuration.find(
            f".//profiles/decryption/entry[@name='{decryption_profile}']/ssl-forward-proxy/block-unsupported-version")
        no_proxy_block_unsupported_version = self.configuration.find(
            f".//profiles/decryption/entry[@name='{decryption_profile}']/ssl-no-proxy/block-unsupported-version")

        if rule['type'] == 'ssl-forward-proxy' and forward_block_unsupported_version is None:
            self.add_dec_finding(finding_id, rule, verification)
            return True
        if rule['type'] == 'ssl-forward-proxy' and forward_block_unsupported_version.text != 'yes':
            self.add_dec_finding(finding_id, rule, verification)
            return True
        if rule['type'] == 'ssl-no-proxy' and no_proxy_block_unsupported_version is None:
            self.add_dec_finding(finding_id, rule, verification)
            return True
        if rule['type'] == 'ssl-no-proxy' and no_proxy_block_unsupported_version.text != 'yes':
            self.add_dec_finding(finding_id, rule, verification)
            return True
        return False

    def DEC_V01_007(self, rule):
        '''
        Checks to ensure the decryption profile used blocks sessions with unsupported cipher suites.
        '''
        finding_id = 'DEC_V01_007'
        verification = f"Decryption Profile Used: {rule.get('profile', 'None')}"
        decryption_profile = rule['profile']
        if not decryption_profile:
            # Already checked via no-decryption-profile, DEC_V01_001.
            return True
        forward_block_unsupported_cipher = self.configuration.find(
            f".//profiles/decryption/entry[@name='{decryption_profile}']/ssl-forward-proxy/block-unsupported-cipher")
        no_proxy_block_unsupported_cipher = self.configuration.find(
            f".//profiles/decryption/entry[@name='{decryption_profile}']/ssl-no-proxy/block-unsupported-cipher")

        if rule['type'] == 'ssl-forward-proxy' and forward_block_unsupported_cipher is None:
            self.add_dec_finding(finding_id, rule, verification)
            return True
        if rule['type'] == 'ssl-forward-proxy' and forward_block_unsupported_cipher.text != 'yes':
            self.add_dec_finding(finding_id, rule, verification)
            return True
        if rule['type'] == 'ssl-no-proxy' and no_proxy_block_unsupported_cipher is None:
            self.add_dec_finding(finding_id, rule, verification)
            return True
        if rule['type'] == 'ssl-no-proxy' and no_proxy_block_unsupported_cipher.text != 'yes':
            self.add_dec_finding(finding_id, rule, verification)
            return True
        return False

    def DEC_V01_008(self, rule):
        '''
        Checks to ensure the decryption profile used is configured with secure protocol versions
        '''
        finding_id = 'DEC_V01_008'
        verification = f"Decryption Profile Used: {rule.get('profile', 'None')}"
        decryption_profile = rule['profile']
        if not decryption_profile:
            # Already checked via no-decryption-profile, DEC_V01_001.
            return True
        protocol_settings = self.configuration.find(
            f".//profiles/decryption/entry[@name='{decryption_profile}']/ssl-protocol-settings")
        min_version = protocol_settings.find(
            'min-version').text if protocol_settings.find('min-version') is not None else ''
        max_version = protocol_settings.find(
            'max-version').text if protocol_settings.find('max-version') is not None else ''
        enc_3des = protocol_settings.find(
            'enc-algo-3des').text if protocol_settings.find('enc-algo-3des') is not None else ''
        enc_rc4 = protocol_settings.find(
            'enc-algo-rc4').text if protocol_settings.find('enc-algo-rc4') is not None else ''
        auth_md5 = protocol_settings.find(
            'auth-algo-md5').text if protocol_settings.find('auth-algo-md5') is not None else ''

        if min_version == 'sslv3' or min_version == '':
            self.add_dec_finding(finding_id, rule, verification)
            return True
        if max_version != 'max':
            self.add_dec_finding(finding_id, rule, verification)
            return True
        if enc_3des == 'no':
            self.add_dec_finding(finding_id, rule, verification)
            return True
        if enc_rc4 != 'no':
            self.add_dec_finding(finding_id, rule, verification)
            return True
        if auth_md5 == 'yes' or auth_md5 == '':
            self.add_dec_finding(finding_id, rule, verification)
            return True
        return False

    def DEC_V01_009(self, rule):
        '''
        Checks to ensure the decryption profile used is configured with best practices for SSH proxy
        if the rule type is set to ssh proxy.
        '''
        finding_id = 'DEC_V01_009'
        verification = f"Decryption Profile Used: {rule.get('profile', 'None')}"
        decryption_profile = rule['profile']
        if not decryption_profile:
            # Already checked via no-decryption-profile, DEC_V01_001.
            return True
        if rule['type'] != 'ssh-proxy':
            return False
        ssh_proxy_settings = self.configuration.find(
            f".//profiles/decryption/entry[@name='{decryption_profile}']/ssh-proxy")
        block_unsupported_versions = ssh_proxy_settings.find(
            'block-unsupported-versions')
        block_unsupported_alg = ssh_proxy_settings.find(
            'block-unsupported-alg')
        block_ssh_errors = ssh_proxy_settings.find('block-ssh-errors')
        block_if_no_resource = ssh_proxy_settings.find('block-if-no-resource')

        if block_unsupported_versions != 'yes' or \
                block_unsupported_alg != 'yes' or \
            block_ssh_errors != 'yes' or \
            block_if_no_resource != 'yes':
            self.add_dec_finding(finding_id, rule, verification)
            return True
        return False

    def DEC_V01_010(self, rule):
        '''
        Checks to ensure the decryption profile used is configured with best practices for SSH proxy
        if the rule type is set to ssh proxy.
        '''
        finding_id = 'DEC_V01_010'
        verification = f"Configured Logging: {rule.get('log_setting', 'None')}"
        logging_configuration = rule['log_setting']
        if logging_configuration == '':
            self.add_dec_finding(finding_id, rule, verification)
            return True
        return False

    def DEC_V01_013(self, rule):
        '''
        Checks whether the decryption rule has been disabled. Same underlying field/bug class as
        Security Policy's FIL_V01_022 - parse_policy_rule() is shared by both rule types.
        '''
        finding_id = 'DEC_V01_013'
        if rule.get('disabled') == 'yes':
            self.add_dec_finding(finding_id, rule, f"Configured Status: Disabled")
            return True
        return False

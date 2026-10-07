from api.lib.fortinet.FortinetConfig import FortinetConfig


class FortinetSecurityProfileAssessment(FortinetConfig):
    def __init__(self, config_file):
        super().__init__(config_file)
        self.findings = {}

    def run_all_cfg_checks(self):
        methods = [getattr(self, name) for name in dir(self)]
        target_methods = [method for method in methods if callable(
            method) and method.__name__.startswith("SECP_V01_")]
        for method in target_methods:
            method()

    def SECP_V01_001(self):
        '''
        All antivirus profiles should be configured with a description.
        '''
        finding_id = 'SECP_V01_001'
        antivirus_profiles = self.configuration.get(
            "antivirus profile", None)

        for k, v in antivirus_profiles.items():
            if v.get("comment", "") == "''":
                self.add_finding(
                    finding_id, f"Antivirus Profile '{k}' has no description configured")
                return True

    def SECP_V01_002(self):
        '''
        All web filter profiles should be configured with a description.
        '''
        finding_id = 'SECP_V01_002'
        web_filtering_profiles = self.configuration.get(
            "webfilter profile", None)

        for k, v in web_filtering_profiles.items():
            if v.get("comment", "") == "''":
                self.add_finding(
                    finding_id, f"Web Filtering Profile '{k}' has no description configured")
                return True
        return False

    def SECP_V01_003(self):
        '''
        All antivirus signatures should be configured to use outbreak prevention.
        '''
        finding_id = 'SECP_V01_003'
        antivirus_profiles = self.configuration.get(
            "antivirus profile", None)

        items = ['http', 'ftp', 'imap', 'pop3', 'smtp', 'nntp', 'cifs']
        for k, v in antivirus_profiles.items():
            for key, item in v.items():
                if key in items and item.get("outbreakprevention", "") != "enable":
                    self.add_finding(
                        finding_id, f"Antivirus Profile '{k}' has no outbreak prevention configured for {key}")
                    return True
        return False

    def SECP_V01_004(self):
        '''
        Machine learning detection should be enabled.
        '''
        finding_id = 'SECP_V01_004'
        antivirus_settings = self.configuration.get(
            "antivirus settings", None)

        if antivirus_settings.get("machine-learning-detection", "") != "enable":
            self.add_finding(
                finding_id, "Machine Learning Detection is not enabled")
            return True
        return False

    def SECP_V01_005(self):
        '''
        Grayware detection should be enabled.
        '''
        finding_id = 'SECP_V01_005'
        antivirus_settings = self.configuration.get(
            "antivirus settings", None)

        if antivirus_settings.get("grayware", "") != "enable":
            self.add_finding(
                finding_id, "Grayware detection is not enabled.")
            return True
        return False

    def SECP_V01_006(self):
        '''
        DNS Filter profiles should block blocknet.
        '''
        finding_id = 'SECP_V01_006'
        antivirus_settings = self.configuration.get(
            "dnsfilter profile", None)

        for k, v in antivirus_settings.items():
            if v.get("block-botnet", "") != "enable":
                self.add_finding(
                    finding_id, f"DNS Filter Profile '{k}' does not block blocknet.")
                return True
        return False
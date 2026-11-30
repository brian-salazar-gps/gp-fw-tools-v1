from api.lib.fortinet.FortinetConfig import FortinetConfig
    
import json
import re
import os

RE_ALL = r"(?<![\w])[Aa][Ll][Ll](?![\w])"

class FortinetFilteringAssessment(FortinetConfig):
    def __init__(self, config_file_path: str = None, excluded_checks: list[str] = [], wan_interfaces: list[str] = []) -> None:
        super().__init__(config_file_path)
        self.findings = {
            "FIL_V01_019": ['Firewall Policy Should Block QUIC'],
            "FIL_V01_020": ['Firewall Policy Should Block Tor-Exit.Node'],
            "FIL_V01_021": ['Firewall Policy Should Block Tor-Relay.Node'],
            "FIL_V01_022": ['Firewall Policy Should Block Censys-Scanner'],
            "FIL_V01_023": ['Firewall Policy Should Block Shodan-Scanner'],
            "FIL_V01_024": ['Firewall Policy Should Block Malicious.server'],
            # "FIL_V01_030": ['Firewall Policy Should Restrict Inbound RFC1918 Traffic'],
            # "FIL_V01_031": ['Firewall Policy Should Restrict RFC1918 Sourced Traffic Inbound'],
        }
        self.wan_interfaces = wan_interfaces
        self.excluded_checks = excluded_checks
        self.parse_firewall_rules()
        self.run_all_fil_checks()

    @property
    def total_firewall_rules(self):
        return len(self.firewall_rules)
    
    @property
    def finding_data(self):
        with open(os.path.abspath(os.path.join(os.path.dirname( __file__ ), 'finding_data', 'filtering.json')), "r") as f:
            return json.load(f)

    def run_all_fil_checks(self):
        methods = [getattr(self, name) for name in dir(self)]
        
        target_methods = [method for method in methods if callable(
            method) and method.__name__.startswith("FIL_V01") and method.__name__ not in self.excluded_checks]

        for method in target_methods:
            for k, v in self.firewall_rules.items():
                method(k, v)

    def add_filtering_finding(self, finding_id, rule_id):
        '''Adds a finding to the findings dictionary.'''
        if finding_id not in self.findings:
            self.findings[finding_id] = []
        self.findings[finding_id].append(rule_id)
        self.set_max_severity(rule_id, self.finding_data[finding_id]["severity"][0])
        self.add_finding_to_rule(rule_id, finding_id)
        
    def remove_filtering_finding(self, finding_id):
        '''Removes a finding from the findings dictionary.'''
        if finding_id in self.findings:
            del self.findings[finding_id]
        
    def parse_firewall_rules(self):
        for _, rule in self.firewall_rules.items():
            # FortiOS omits `set status` entirely when a policy is enabled
            # (enable is the implicit default) and only writes
            # `set status disable` for rules an admin explicitly turned off.
            # Normalize that here so every downstream check/report can do a
            # plain rule.get("status") == "enable"/"disable" without each
            # one re-guessing the default and getting it backwards.
            rule.setdefault("status", "enable")
            rule["findings"] = []
            rule["parsed_combined_services"] = f"{rule.get('service', '')} {rule.get('internet-service-name', '')}".strip()
            rule["parsed_combined_dst"] = f"{rule.get('dstaddr', '')} {rule.get('internet-service-name', '')}".strip()
            rule["utm-profiles"] = self.parse_utm_profiles(rule)
            rule["parsed_users"] = self.parse_users(rule)
            
    def parse_users(self, rule):
        users = rule.get('users', '')
        groups = rule.get('groups', '') 
        if not users and not groups:
            return 'any'
        return users + groups
    
    def parse_utm_profiles(self, rule):
        profile_type = rule.get('profile-type')
        ssl_ssh_inspection = rule.get('ssl-ssh-profile', 'None')
        av = rule.get('av-profile', 'None')
        webfilter = rule.get('webfilter-profile', 'None')
        dnsfilter = rule.get('dnsfilter-profile', 'None')
        dlp = rule.get('dlp-profile', 'None')
        ips = rule.get('ips-sensor', 'None')
        file_filter = rule.get('file-filter-profile', 'None')
        
        if av == "''":
            av = "None"
        if webfilter == "''":
            webfilter = "None"
        if dnsfilter == "''":
            dnsfilter = "None"
        if dlp == "''":
            dlp = "None"
        if ips == "''":
            ips = "None"
        if file_filter == "''":
            file_filter = "None"
        
        if profile_type == 'single':
            return f"SSL/SSH: {ssl_ssh_inspection}\nAntivirus: {av}\nWeb-Filter: {webfilter}\nDNS-Filter: {dnsfilter}\nDLP: {dlp}\nIPS: {ips}\nFile-Filter: {file_filter}"
        
        if profile_type == 'group':
            return f"Profile-Group: {rule.get('profile-group', 'None')}"
        
        return "Disabled"
            
    def set_max_severity(self, rule_id, severity):
        current_severity = self.firewall_rules[rule_id].get("severity", "None")[0].title()
        severity_ranking = {
            "C": "5",
            "H": "4",
            "M": "3",
            "L": "2",
            "B": "1",
            "N": "0",
        }
        if severity_ranking[severity] > severity_ranking[current_severity]:
            self.firewall_rules[rule_id]["severity"] = severity
            
    def sort_by_severity(self):
        critical, high, medium, low, bp = ([], [], [], [], [])
        for k, v in self.findings.items():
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
            
            
    
    def add_finding_to_rule(self, rule_id, finding_id):
        self.firewall_rules[rule_id]["findings"].append(finding_id)

    @staticmethod
    def rule_action_is_accept_and_rule_is_enabled(config):
        return config.get("action", "") == "accept" and config.get("status", "") == "enable"
    
    @staticmethod
    def source_criteria_used(config):
        users = config.get("users", "")
        srcaddr = config.get("srcaddr", "all")
        if not users and srcaddr == "all":
            return 1
        if not users and srcaddr == '':
            return 1
        return 0
    
    @staticmethod
    def destination_criteria_used(config):
        dst_addr = config.get("dstaddr", "all")
        internet_service_name = config.get("internet-service-name", "")
        if not dst_addr and not internet_service_name:
            return 1
        if dst_addr.lower() == "all" and not internet_service_name:
            return 1

        return 0
    
    @staticmethod
    def service_criteria_used(config):
        service = config.get("service", "ALL")
        internet_service = config.get("internet-service", "disable")
        internet_service_name = config.get("internet-service-name", "")
        if service == 'ALL' and not internet_service_name:
            return 1
        if service.lower() == 'none-fix' and not internet_service_name:
            return 1
        if service == '' and not internet_service_name:
            return 1
        return 0

    def FIL_V01_001(self, rule_id, config):
        '''Permit rules should not be configured to allow any service'''
        finding_id = 'FIL_V01_001'

        if not FortinetFilteringAssessment.rule_action_is_accept_and_rule_is_enabled(config):
            return False

        services = config.get("service", "ALL")
        
        # internet_service = config.get("internet-service", "disable")
        internet_service_name = config.get("internet-service-name", "")
        m = re.search(RE_ALL, services)
        if m and not internet_service_name:
            self.add_filtering_finding(finding_id, rule_id)
            return True
        return False

    def FIL_V01_002(self, rule_id, config):
        '''Permit rules should not be configured to allow any source address'''
        finding_id = 'FIL_V01_002'

        if not FortinetFilteringAssessment.rule_action_is_accept_and_rule_is_enabled(config):
            return False

        if "all" in config.get("srcaddr", "all").lower():
            self.add_filtering_finding(finding_id, rule_id)
            return True
        return False

    def FIL_V01_003(self, rule_id, config):
        '''Permit rules should not be configured to allow any destination address'''
        finding_id = 'FIL_V01_003'

        if not FortinetFilteringAssessment.rule_action_is_accept_and_rule_is_enabled(config):
            return False

        dst_addr = config.get("dstaddr", "all")
        internet_service = config.get("internet-service", "disable")
        if re.search(RE_ALL, dst_addr) and internet_service == "disable":
            self.add_filtering_finding(finding_id, rule_id)
            return True
        return False

    def FIL_V01_004(self, rule_id, config):
        '''Rules should be configured with logging enabled.'''
        finding_id = 'FIL_V01_004'

        if "all" not in (config.get("logtraffic") or ""):
            self.add_filtering_finding(finding_id, rule_id)

        return False

    def FIL_V01_005(self, rule_id, config):
        '''Rules should be configured with a description'''
        finding_id = 'FIL_V01_005'

        if not config.get("comments", "") or config.get("comments", "") == "''":
            self.add_filtering_finding(finding_id, rule_id)

        return False
    
    def FIL_V01_006(self, rule_id, config):
        '''Rules should not allow FTP'''
        if not FortinetFilteringAssessment.rule_action_is_accept_and_rule_is_enabled(config):
            return False
        finding_id = 'FIL_V01_006'
        re_ftp = r"(?<![\w])[Ff][Tt][Pp](?!=[\w])"
        services = config.get("service", "")
        m = re.search(re_ftp, services)
        if m:
            self.add_filtering_finding(finding_id, rule_id)
            return True
        return False
    
    def FIL_V01_007(self, rule_id, config):
        '''Rules should not allow TELNET'''
        finding_id = 'FIL_V01_007'
        if not FortinetFilteringAssessment.rule_action_is_accept_and_rule_is_enabled(config):
            return False
        re_telnet = r"(?<![\w])[Tt][Ee][Ll][Nn][Ee][Tt](?!=[\w])"
        services = config.get("service", "")
        m = re.search(re_telnet, services)
        if m:
            self.add_filtering_finding(finding_id, rule_id)
            return True
        return False
    
    def FIL_V01_008(self, rule_id, config):
        '''Rules should not allow TFTP'''
        finding_id = 'FIL_V01_008'
        if not FortinetFilteringAssessment.rule_action_is_accept_and_rule_is_enabled(config):
            return False
        re_tftp = r"(?<![\w])[Tt][Ff][Tt][Pp](?!=[\w])"
        services = config.get("service", "")
        m = re.search(re_tftp, services)
        if m:
            self.add_filtering_finding(finding_id, rule_id)
            return True
        return False
    
    def FIL_V01_009(self, rule_id, config):
        '''Rules should not permit any in two or more filtering categories.'''
        finding_id = 'FIL_V01_009'
        if not FortinetFilteringAssessment.rule_action_is_accept_and_rule_is_enabled(config):
            return False
        source_criteria = FortinetFilteringAssessment.source_criteria_used(config)
        destination_criteria = FortinetFilteringAssessment.destination_criteria_used(config)
        service_criteria = FortinetFilteringAssessment.service_criteria_used(config)
        if source_criteria + destination_criteria + service_criteria == 2:
            self.add_filtering_finding(finding_id, rule_id)
            return True
        return False
    
    def FIL_V01_010(self, rule_id, config):
        '''Rules should not permit any in three or more filtering categories.'''
        finding_id = 'FIL_V01_010'
        if not FortinetFilteringAssessment.rule_action_is_accept_and_rule_is_enabled(config):
            return False
        source_criteria = FortinetFilteringAssessment.source_criteria_used(config)
        destination_criteria = FortinetFilteringAssessment.destination_criteria_used(config)
        service_criteria = FortinetFilteringAssessment.service_criteria_used(config)
        if source_criteria + destination_criteria + service_criteria >= 3:
            self.add_filtering_finding(finding_id, rule_id)
            return True
        return False
    
    def FIL_V01_011(self, rule_id, config):
        '''Rules should have a source interface configured.'''
        finding_id = 'FIL_V01_011'
        if not FortinetFilteringAssessment.rule_action_is_accept_and_rule_is_enabled(config):
            return False
        source_interface = config.get("srcintf", "any")
        if source_interface == "any":
            self.add_filtering_finding(finding_id, rule_id)
            return True
        return False
    
    def FIL_V01_012(self, rule_id, config):
        '''Rules should have a destination interface configured.'''
        finding_id = 'FIL_V01_012'
        if not FortinetFilteringAssessment.rule_action_is_accept_and_rule_is_enabled(config):
            return False
        destination_interface = config.get("dstintf", "any")
        if destination_interface == "any":
            self.add_filtering_finding(finding_id, rule_id)
            return True
        return False
    
    def FIL_V01_013(self, rule_id, config):
        '''Rules should be configured with a name.'''
        finding_id = 'FIL_V01_013'
        name = config.get("name", "''")
        if name == "''" or name == "":
            self.add_filtering_finding(finding_id, rule_id)
            return True
        return False
    
    def FIL_V01_014(self, rule_id, config):
        '''Permit rules should have UTM enabled.'''
        finding_id = 'FIL_V01_014'
        if not FortinetFilteringAssessment.rule_action_is_accept_and_rule_is_enabled(config):
            return False
        utm_status = config.get("utm-status", "disable")
        if utm_status == 'disable':
            self.add_filtering_finding(finding_id, rule_id)
            return True
        return False
    
    def FIL_V01_015(self, rule_id, config):
        '''Permit rules should utilize an Anti-virus profile.'''
        finding_id = 'FIL_V01_015'
        if not FortinetFilteringAssessment.rule_action_is_accept_and_rule_is_enabled(config):
            return False
        av_profile = config.get("av-profile", "''")
        if av_profile == "''":
            self.add_filtering_finding(finding_id, rule_id)
            return True
        return False
    
    def FIL_V01_016(self, rule_id, config):
        '''Permit rules should utilize an ips sensor'''
        finding_id = 'FIL_V01_016'
        if not FortinetFilteringAssessment.rule_action_is_accept_and_rule_is_enabled(config):
            return False
        ips_sensor = config.get("ips-sensor", "''")
        if ips_sensor == "''":
            self.add_filtering_finding(finding_id, rule_id)
            return True
        return False
    
    def FIL_V01_017(self, rule_id, config):
        '''Permit rules should utilize a file filter profile.'''
        finding_id = 'FIL_V01_017'
        if not FortinetFilteringAssessment.rule_action_is_accept_and_rule_is_enabled(config):
            return False
        file_filter_profile = config.get("file-filter-profile", "''")
        if file_filter_profile == "''":
            self.add_filtering_finding(finding_id, rule_id)
            return True
        return False
    
    def FIL_V01_018(self, rule_id, config):
        '''Permit rules destinted to a wan interface should utilize a web filter profile.'''
        finding_id = 'FIL_V01_018'
        if not FortinetFilteringAssessment.rule_action_is_accept_and_rule_is_enabled(config):
            return False
        dstintf = config.get("dstintf", "all")
        if dstintf == "all" or dstintf in self.wan_interfaces:
            web_filter_profile = config.get("webfilter-profile", "''")
            if web_filter_profile == "''":
                self.add_filtering_finding(finding_id, rule_id)
                return True
        return False
    
    def FIL_V01_019(self, rule_id, config):
        '''Filtering ruleset should block QUIC'''
        finding_id = 'FIL_V01_019'
        if config.get('status') != 'enable' or config.get('action') != 'deny':
            return False
        services = config.get("service", "all")
        
        if services.find('quic') != -1:
            self.remove_filtering_finding(finding_id)
            return True
        return False
    
    def FIL_V01_020(self, _, config):
        '''Filtering ruleset should block Tor-Exit.Node'''
        finding_id = 'FIL_V01_020'
        if config.get('status') != 'enable' or config.get('action') != 'deny':
            return False
        services = config.get("service", "all")
        
        if 'tor-exit.node' in services.lower():
            self.remove_filtering_finding(finding_id)
            return True
        return False
    
    def FIL_V01_021(self, _, config):
        '''Filtering ruleset should block Tor-Relay'''
        finding_id = 'FIL_V01_021'
        if config.get('status') != 'enable' or config.get('action') != 'deny':
            return False
        services = config.get("service", "all")
        
        if 'tor-relay.node' in services.lower():
            self.remove_filtering_finding(finding_id)
            return True
        return False
    
    def FIL_V01_022(self, _, config):
        '''Filtering ruleset should block Censys-Scanner'''
        finding_id = 'FIL_V01_022'
        if config.get('status') != 'enable' or config.get('action') != 'deny':
            return False
        services = config.get("service", "all")
        
        if 'censys-scanner' in services.lower():
            self.remove_filtering_finding(finding_id)
            return True
        return False
    
    def FIL_V01_023(self, _, config):
        '''Filtering ruleset should block Shodan-Scanner'''
        finding_id = 'FIL_V01_023'
        if config.get('status') != 'enable' or config.get('action') != 'deny':
            return False
        services = config.get("service", "all")
        
        if 'shodan-scanner' in services.lower():
            self.remove_filtering_finding(finding_id)
            return True
        return False
    
    def FIL_V01_024(self, _, config):
        '''Filtering ruleset should block Malicious.server'''
        finding_id = 'FIL_V01_024'
        if config.get('status') != 'enable' or config.get('action') != 'deny':
            return False
        services = config.get("service", "all")
        
        if 'malicious.server' in services.lower():
            self.remove_filtering_finding(finding_id)
            return True
        return False
    
    def FIL_V01_025(self, rule_id, config):
        '''Outbound traffic should include a ssl/ssh inspection profile.'''
        finding_id = 'FIL_V01_025'
        if not FortinetFilteringAssessment.rule_action_is_accept_and_rule_is_enabled(config):
            return False
        dstintf = config.get("dstintf", "all")
        if dstintf == "all" or dstintf in self.wan_interfaces:
            ssl_ssh_profile = config.get("ssl-ssh-profile", "no-inspection")
            if ssl_ssh_profile == 'no-inspection':
                self.add_filtering_finding(finding_id, rule_id)
                return True
        return False
    
    def FIL_V01_026(self, rule_id, config):
        '''Deny Rules Should Not Use UTM Profiles'''
        finding_id = 'FIL_V01_026'
        if config.get('action') == 'deny' and config.get('status') == 'enable':
            if config.get('utm-status') == 'enable':
                self.add_filtering_finding(finding_id, rule_id)
                return True
        return False
    
    def FIL_V01_027(self, rule_id, config):
        '''Outbound Rule With Specific Destination Permits HTTP'''
        finding_id = 'FIL_V01_027'
        if not FortinetFilteringAssessment.rule_action_is_accept_and_rule_is_enabled(config):
            return False
        destination = config.get('parsed_combined_dst')
        if destination.lower() == 'all' or destination.lower() == 'internet' or destination.lower() == 'grp-internet':
            return False
        services = config.get('service', 'all')
        re_http = r'(?i)http(?!s)'
        if re.search(re_http, services):
            self.add_filtering_finding(finding_id, rule_id)
        return False
    
    def FIL_V01_028(self, rule_id, config):
        '''Disabled Rule Present'''
        finding_id = 'FIL_V01_028'
        if config.get('status', 'disable') != 'enable':
            self.add_filtering_finding(finding_id, rule_id)
        return False
    
    def FIL_V01_029(self, rule_id, config):
        '''Rule Name Or Description Contained Temp Or Temporary'''
        finding_id = 'FIL_V01_029'
        name = config.get('acl_name', '')
        description = config.get('remark', '')
        re_test = r'\b(?:[-_]*temp(?:orary)?)\b'
        if re.search(re_test, name) or re.search(re_test, description):
            self.add_filtering_finding(finding_id, rule_id)
        return False
    
    def FIL_V01_030(self, _, config):
        '''Firewall Policy Should Block RFC1918 Destined Traffic'''
        finding_id = 'FIL_V01_030'
        ###
        ### Need to check that the firewall blocks inbound traffic destined to RFC1918
        ### Addresses.
        ###
        return False
    
    def FIL_V01_031(self, _, config):
        '''Firewall Policy Should Block RFC1918 Sourced Traffic'''
        finding_id = 'FIL_V01_031'
        ###
        ### Need to check that the firewall blocks inbound traffic sourced from RFC1918
        ### Addresses.
        ###
        return False
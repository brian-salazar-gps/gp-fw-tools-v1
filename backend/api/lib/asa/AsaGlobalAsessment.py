from api.lib.asa.AsaConfig import AsaConfig
import re, json, os

class GlobalAssessment(AsaConfig):
    def __init__(self, config_file, excluded_checks = []):
        super().__init__(config_file)
        self.excluded_checks = excluded_checks
        self.finding_data = self.get_finding_data()
        self.findings = {}
        self.duplicate_objects = {}
        self.run_all_checks()

    def get_finding_data(self):
        with open(os.path.join(os.path.dirname(__file__), 'finding_data', 'configuration.json'), 'r') as f:
            return json.load(f)
    
    def run_all_checks(self):
        methods = [getattr(self, name) for name in dir(self)]
        
        target_methods = [method for method in methods if callable(
            method) and method.__name__.startswith("CFG_V01_") and method.__name__ not in self.excluded_checks]

        for method in target_methods:
            method()
            
    def add_finding(self, finding_id, cfg):
        self.findings.setdefault(finding_id, cfg)
            
    def CFG_V01_001(self):
        '''Console timeout should be set to a value less than or equal to 5.'''
        finding_id = "CFG_V01_001"
        if not self.console_timeout:
            self.add_finding(finding_id, "Console timeout was not configured")
            return
        if int(self.console_timeout) > 5:
            self.add_finding(finding_id, 'Console timeout was not configured to be less than or equal to 5')
            
    def CFG_V01_002(self):
        '''Scanning threat detection should be enabled.
        https://www.stigviewer.com/stig/cisco_asa_firewall/2022-09-12/finding/V-239864'''
        finding_id = "CFG_V01_002"
        threat_detection = self.configuration.find_objects(r"^threat-detection\sscanning-threat")
        if not threat_detection:
            self.add_finding(finding_id, "Command 'threat-detection scanning-threat' not found")
            
    def CFG_V01_003(self):
        '''Logging should be enabled
        https://www.cisco.com/c/en/us/support/docs/ip/access-lists/13608-21.html#anc61'''
        finding_id = "CFG_V01_003"
        logging = self.configuration.find_objects(r"^logging\senable")
        if not logging:
            self.add_finding(finding_id, "command 'logging enable' not found")
            
    def CFG_V01_004(self):
        '''Logging to two syslog servers is recommended
        https://www.cisco.com/c/en/us/support/docs/ip/access-lists/13608-21.html#anc61'''
        finding_id = "CFG_V01_004"
        syslog_servers = self.configuration.find_objects(r"^logging\shost")
        if len(syslog_servers) < 2:
            self.add_finding(finding_id, "Less then two syslog servers were found to be configured.")
            
    def CFG_V01_005(self):
        '''System buffered logging messages shoudld be stored on the disk in case of device reboot.
        https://www.cisco.com/c/en/us/support/docs/ip/access-lists/13608-21.html#anc61'''
        finding_id = "CFG_V01_005"
        logging_persistance = self.configuration.find_objects(r"^logging\spersistent\surl\sdisk0\:\/syslog\ssize\s\S+\sfilesize\s16384")
        if not logging_persistance:
            self.add_finding(finding_id, "Logging persistance not configured")
            
    def CFG_V01_006(self):
        '''Logging to console and monitor sessions should be disabled.
        https://www.cisco.com/c/en/us/support/docs/ip/access-lists/13608-21.html#anc61'''
        finding_id = "CFG_V01_006"
        no_console_logging = self.configuration.find_objects(r"^no\slogging\sconsole")
        no_monitor_logging = self.configuration.find_objects(r"^no\slogging\smonitor")
        if not no_console_logging or not no_monitor_logging:
            self.add_finding(finding_id, "both commands 'no logging console' and 'no logging monitor' were not found")
            
    def CFG_V01_007(self):
        '''Buffered logging should be enabled
        https://www.cisco.com/c/en/us/support/docs/ip/access-lists/13608-21.html#anc61'''
        finding_id = "CFG_V01_007"
        buffered_logging = self.configuration.find_objects(r"^logging\sbuffered\s")
        if not buffered_logging:
            self.add_finding(finding_id, "Buffered logging was not configured")
            
    def CFG_V01_008(self):
        '''Logging source interface should be statically defined.
        https://www.cisco.com/c/en/us/support/docs/ip/access-lists/13608-21.html#anc61'''
        finding_id = "CFG_V01_008"
        logging_source_interface = self.configuration.find_objects(r"^logging\ssource-interface")
        if not logging_source_interface:
            self.add_finding(finding_id, "Static source-interface for logging was not configured.")
            
    def CFG_V01_009(self):
        '''Logging timestamps should be configured.
        https://www.cisco.com/c/en/us/support/docs/security/asa-5500-x-series-next-generation-firewalls/200150-Cisco-Guide-to-Harden-Cisco-ASA-Firewall.html#toc-hId-1840947015'''
        finding_id = "CFG_V01_009"
        service_timestamps = self.configuration.find_objects(r"^service\stimestamps\slog")
        logging_timestamps = self.configuration.find_objects(r"^logging\stimestamp")
        if not logging_timestamps or service_timestamps:
            self.add_finding(finding_id, "Logging timestamps were not configured.")
            
    def CFG_V01_010(self):
        '''SNMPv2 and SNMPv1 Should Not Be Used.'''
        finding_id = "CFG_V01_010"
        version_2c  = self.configuration.find_objects(r"^snmp-server.+(?=version\s1|version\s2)")
        if version_2c:
            self.add_finding(finding_id, "SNMPv2 or SNMPv1 Was Configured.")
            
    def CFG_V01_011(self):
        '''Threat detection basic-threat should be enabled.'''
        finding_id = "CFG_V01_011"
        basic_threat  = self.configuration.find_objects(r"^threat-prevention\sbasic-threat")
        if basic_threat:
            self.add_finding(finding_id, "Basic Threat Prevention Was Not Enabled.")
            
    def CFG_V01_012(self):
        '''SNMP traps should be enabled. 
        https://www.cisco.com/c/en/us/support/docs/security/asa-5500-x-series-next-generation-firewalls/200150-Cisco-Guide-to-Harden-Cisco-ASA-Firewall.html#toc-hId-1840947015'''
        finding_id = "CFG_V01_012"
        basic_threat  = self.configuration.find_objects(r"^snmp-server\senable\straps")
        if basic_threat:
            self.add_finding(finding_id, "SNMP traps were not enabled.")
            
    def CFG_V01_013(self):
        '''Control Plane Access List Not Defined. 
        https://www.cisco.com/c/en/us/support/docs/security/asa-5500-x-series-next-generation-firewalls/200150-Cisco-Guide-to-Harden-Cisco-ASA-Firewall.html#toc-hId-1840947015'''
        finding_id = "CFG_V01_013"
        control_plane_access_list  = self.configuration.find_objects(r"^access-list.+(?=control-plane)")
        if not control_plane_access_list:
            self.add_finding(finding_id, "No control plane access list defined.")
            
    def CFG_V01_014(self):
        '''Control Plane Access List Permits Insecure Protocols. 
        https://www.cisco.com/c/en/us/support/docs/security/asa-5500-x-series-next-generation-firewalls/200150-Cisco-Guide-to-Harden-Cisco-ASA-Firewall.html#toc-hId-1840947015'''
        finding_id = "CFG_V01_014"
        control_plane_access_list  = self.configuration.find_objects(r"^access-list.+(?=control-plane)")
        if not control_plane_access_list:
            return
        re_insecure_protocols = re.compile(r"^access-list.+(?=\s(ftp|http|tftp|smb)\scontrol-plane)")
        for acl in control_plane_access_list:
            if re_insecure_protocols.match(acl.text):
                self.add_finding(finding_id, "Control plane access list permits insecure protocols.")
                return
            
    def CFG_V01_015(self):
        '''Firewall must be configured to very inspection for applications is performed.  The firewall should have a global service-policy configured. 
        https://www.cisco.com/c/en/us/support/docs/security/asa-5500-x-series-next-generation-firewalls/200150-Cisco-Guide-to-Harden-Cisco-ASA-Firewall.html#toc-hId-1840947015'''
        finding_id = "CFG_V01_015"
        global_service_policy = self.configuration.find_objects(r"^service-policy\sglobal_policy\s\S+")
        if not global_service_policy:
            self.add_finding(finding_id, "Global Service Policy Was Not Configured.")
            
    def CFG_V01_016(self):
        '''Syslog logging hosts should be configured to use TCP
        https://www.stigviewer.com/stig/cisco_asa_firewall/2022-09-12/finding/V-239858'''
        finding_id = "CFG_V01_016"
        logging_hosts = self.configuration.find_objects(r"^logging\shost\s\S+")
        if not logging_hosts:
            return
        tcp = re.compile(r"tcp\/")
        for host in logging_hosts:
            if not tcp.search(host.text):
                self.add_finding(finding_id, "Syslog logging hosts should be configured to use TCP.")
                return
            
    def CFG_V01_017(self):
        '''logging permit-hostdown should be configured to prevent dos when syslog server connection fails.
        https://www.stigviewer.com/stig/cisco_asa_firewall/2022-09-12/finding/V-239858'''
        finding_id = "CFG_V01_017"
        hostdown = self.configuration.find_objects(r"^logging\spermit-hostdown")
        if not hostdown:
            self.add_finding(finding_id, "Logging permit-hostdown was not configured.")
            
    def CFG_V01_018(self):
        '''Telnet should not be enabled for administrative access.
        https://www.stigviewer.com/stig/cisco_asa_firewall/2022-09-12/finding/V-239859'''
        finding_id = "CFG_V01_018"
        telnet = self.configuration.find_objects(r"^telnet\s\d")
        aaa_telnet = self.configuration.find_objects(r"^aaa\sauthentication.+telnet")
        if telnet or aaa_telnet:
            self.add_finding(finding_id, "Telnet was configured for adminstrative access.")
            
    def CFG_V01_019(self):
        '''ACL Deny statements should have the log parameter defined.
        https://www.stigviewer.com/stig/cisco_asa_firewall/2022-09-12/finding/V-239855'''
        finding_id = "CFG_V01_019"
        deny_acls = self.configuration.find_objects(r"^access-list.+deny.+")
        for acl in deny_acls:
            if not acl.text.endswith("log"):
                self.add_finding(finding_id, "Deny ACL did not define the log parameter")
                return
            
    def CFG_V01_020(self):
        '''Firewall should be configured with a logging queue of at least 8192.
        https://www.stigviewer.com/stig/cisco_asa_firewall/2022-09-12/finding/V-239857'''
        finding_id = "CFG_V01_020"
        logging_queue = self.configuration.find_objects(r"^logging\squeue\s\d+")
        if not logging_queue:
            self.add_finding(finding_id, "Logging queue was not defined.")
            return
        if int(logging_queue[0].text.split()[2]) < 8192:
            self.add_finding(finding_id, "Logging queue was less than 8192")
            return
            
    def CFG_V01_021(self):
        '''uRPF should be configured.
        https://www.stigviewer.com/stig/cisco_asa_firewall/2022-09-12/finding/V-239871'''
        finding_id = "CFG_V01_021"
        uRPF = self.configuration.find_objects(r"^logging\squeue\s\d+")
        if not uRPF:
            self.add_finding(finding_id, "uRPF, Unicast Reverse Path Forwarding was not enabled.")
            return
            
    def CFG_V01_022(self):
        '''Enable password should be defined.'''
        finding_id = "CFG_V01_022"
        enable_password = self.configuration.find_objects(r"^enable\spassword.+")
        if not enable_password:
            self.add_finding(finding_id, "Enable password not configured.")
            return
            
    def CFG_V01_023(self):
        '''SSH Timeout should be configured for five or less minutes.'''
        finding_id = "CFG_V01_023"
        ssh_timeout = self.configuration.find_objects(r"^ssh\stimeout\s.+")
        if not ssh_timeout:
            self.add_finding(finding_id, "SSH Timeout was not configured")
            return
        if int(ssh_timeout[0].text.split()[2]) > 5:
            self.add_finding(finding_id, "SSH Timeout was greater than 5 minutes")
            return
            
    def CFG_V01_024(self):
        '''IPSEC IKEv2 proposal contains insecure protocols.'''
        finding_id = "CFG_V01_024"
        ipsec_crypto_profiles = self.configuration.find_objects(r"^crypto\sipsec\sikev2\sipsec-proposal")
        re_insecure_protocols = re.compile(r"3[Dd][Ee][Ss]|[Dd][Ee][Ss]|[Mm][Dd]5|[Aa][Ee][Ss]-[Gg][Mm][Aa][Cc]")
        if not ipsec_crypto_profiles:
            return
        for profile in ipsec_crypto_profiles:
            if re.search(re_insecure_protocols, profile.text):
                self.add_finding(finding_id, "IPsec Crypto Profiles contain insecure protocols. (3DES, DES, MD5, AES-GMAC)")
                return
            
    def CFG_V01_025(self):
        '''IPSEC IKEv1 transform-set contains insecure protocols.'''
        finding_id = "CFG_V01_025"
        ikev1_transform_sets = self.configuration.find_objects(r"^crypto\sipsec\sikev1\stransform-set")
        re_insecure_protocols = re.compile(r"3[Dd][Ee][Ss]|[Dd][Ee][Ss]|[Mm][Dd]5|esp-null|esp-none")
        if not ikev1_transform_sets:
            return
        for transform_set in ikev1_transform_sets:
            if re.search(re_insecure_protocols, transform_set.text):
                self.add_finding(finding_id, "IKEv1 Transform-Set Used Insecure Protocols.)")
                return
            
    def CFG_V01_026(self):
        '''IKEv1 or IKEv2 policy configured with insecure Diffie-Hellman DH groups.'''
        finding_id = "CFG_V01_026"
        ike_policies = self.configuration.find_objects(r"^crypto\s(ikev1|ikev2)\spolicy")
        re_insecure_protocols = re.compile(r"3[Dd][Ee][Ss]|[Dd][Ee][Ss]|[Mm][Dd]5|esp-null|esp-none")
        if not ike_policies:
            return
        for policy in ike_policies:
            for cfg in policy.children:
                if re.search(re_insecure_protocols, cfg.text):
                    self.add_finding(finding_id, "IKEv1 or IKEv2 policy configured with insecure protocols.)")
                    return
            
    def CFG_V01_027(self):
        '''IPSEC IKEv1 transform-set contains insecure protocols.'''
        finding_id = "CFG_V01_027"
        ike_policies = self.configuration.find_objects(r"^crypto\s(ikev1|ikev2)\spolicy")
        dh_groups = re.compile(r"group(\s\d)+")
        insecure_dh_groups = ["1","2"]
        if not dh_groups:
            return
        for policy in ike_policies:
            for cfg in policy.children:
                if re.search(dh_groups, cfg.text):
                    if any(x in cfg.text.split() for x in insecure_dh_groups):
                        self.add_finding(finding_id, "DH Group Used Insecure Protocols.)")
                        return
            
    def CFG_V01_028(self):
        '''SSH Key Exchange group should be configured with a secure DH group.'''
        finding_id = "CFG_V01_028"
        ssh_key_exchange_group = self.configuration.find_objects(r"^ssh\skey\-exchange\sgroup")
        if not ssh_key_exchange_group:
            self.add_finding(finding_id, "SSH Key Exchange Group Not Configured.")
            return
        if ssh_key_exchange_group[0].text.find("-group1-") != -1:
            self.add_finding(finding_id, "SSH Key Exchange Group1 Not Secure.")
            return
        if ssh_key_exchange_group[0].text.find("-group2-") != -1:
            self.add_finding(finding_id, "SSH Key Exchange Group2 Not Secure.")
            return
            
    def CFG_V01_029(self):
        '''Failover should be configured.'''
        finding_id = "CFG_V01_029"
        no_failover = self.configuration.find_objects(r"^no\sfailover(?!\s)")
        for obj in no_failover:
            if obj.text == 'no failover':
                self.add_finding(finding_id, "Failover was not configured.")
                return
            
    def CFG_V01_030(self):
        '''Objects Should Be Configured With A Description'''
        finding_id = "CFG_V01_030"
        findings = self.configuration.find_objects_wo_child(r"^object\s", r"description", True)
        for x in findings:
            object_name = x.text.split(' ')[2]
            self.add_finding(finding_id, object_name)
            
    def CFG_V01_031(self):
        '''
        All network objects should have a unique subnet value.
        '''
        finding_id = 'CFG_V01_031'

        # If this has already ran for ip mask objects then quit early.
        if self.duplicate_objects.get("network"):
            return False
        
        reverse_dict = {}
        for obj in self.objects:
            object_name = obj.text.split()[2]
            for val in obj.children:
                if val.re_search(r"subnet\s"):
                    reverse_dict.setdefault(val.re_search(r"subnet\s").strip(), []).append(object_name)
        
        self.duplicate_objects['network'] = {
            k: list(v) for k, v in reverse_dict.items() if len(v) > 1
        }
        
        # Add duplicate objects as finding.
        findings = [v for _, v in reverse_dict.items() if len(v) > 1]
        for item_finding in findings:
            for item in item_finding:
                self.add_finding(
                    finding_id, item)

        if len(findings) > 0:
            return True
        return False   
            
    def CFG_V01_032(self):
        '''
        All service objects should have a unique service value.
        '''
        finding_id = 'CFG_V01_032'

        # If this has already ran for ip mask objects then quit early.
        if self.duplicate_objects.get("service"):
            return False
        
        reverse_dict = {}
        for obj in self.objects:
            object_name = obj.text.split()[2]
            for val in obj.children:
                if val.re_search(r"service\s"):
                    reverse_dict.setdefault(val.re_search(r"service\s").strip(), []).append(object_name)
        
        self.duplicate_objects['service'] = {
            k: list(v) for k, v in reverse_dict.items() if len(v) > 1
        }
        
        # Add duplicate objects as finding.
        findings = [v for _, v in reverse_dict.items() if len(v) > 1]
        for item_finding in findings:
            for item in item_finding:
                self.add_finding(
                    finding_id, item)

        if len(findings) > 0:
            return True
        return False
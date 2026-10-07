from api.lib.fortinet.FortinetConfig import FortinetConfig
import re, json, os


class FortinetGlobalAssessment(FortinetConfig):
    def __init__(self, config_file, excluded_checks=[]):
        super(FortinetGlobalAssessment, self).__init__(config_file)
        self.excluded_checks = excluded_checks
        self.findings = {}
        self.duplicate_objects = {}
        self.run_all_cfg_checks()

    @property
    def finding_data(self):
        with open(os.path.abspath(os.path.join(os.path.dirname( __file__ ), 'finding_data', 'configuration.json')), "r") as f:
            return json.load(f)

    def run_all_cfg_checks(self):
        methods = [getattr(self, name) for name in dir(self)]
        target_methods = [method for method in methods if callable(
            method) and method.__name__.startswith("CFG_V01_") and method.__name__ not in self.excluded_checks]
        for method in target_methods:
            method()
            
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

    def CFG_V01_001(self):
        '''
        Checks that password complexity is enabeld and that is is configured to meet GuidePoint Security's Best Practices.
        '''
        finding_id = 'CFG_V01_001'
        password_complexity = self.configuration.get(
            "system password-policy", None)
        if not password_complexity:
            self.add_finding(finding_id, self.configuration.get(
                "system password-policy", "None"))
            return True
        if password_complexity.get("status", "") != "enable":
            self.add_finding(
                finding_id, "Password complexity is not enabled")
            return True
        if int(password_complexity.get("minimum-length", 0)) < 12:
            self.add_finding(
                finding_id, "Minimum password length is less than 12 characters")
            return True
        if int(password_complexity.get("min-lower-case-letter", 0)) < 2:
            self.add_finding(
                finding_id, "Minimum lower case letters required is set to a value less than two")
            return True
        if int(password_complexity.get("min-upper-case-letter", 0)) < 2:
            self.add_finding(
                finding_id, "Minimum upper case letters required is set to a value less than two")
            return True
        if int(password_complexity.get("min-non-alphanumeric", 0)) < 2:
            self.add_finding(
                finding_id, "Minimum non-alphanumeric characters required is set to a value less than two")
            return True
        if int(password_complexity.get("min-number", 0)) < 2:
            self.add_finding(
                finding_id, "Minimum numbers required is set to a value less than two")
            return True
        if int(password_complexity.get("min-change-characters", 0)) < 3:
            self.add_finding(
                finding_id, "Minimum number of changeable characters required is set to a value less than three")
            return True
        if password_complexity.get("apply-to", "None") != "admin-password" or password_complexity.get("apply-to", "None") != "both":
            self.add_finding(
                finding_id, "Password policy is not applied to admin-password or both")
            return True
        return False

    def CFG_V01_002(self):
        '''
        Checks that admin-telnet has been disabled globally in the configuration.
        '''
        finding_id = 'CFG_V01_002'
        admin_telnet = self.configuration.get(
            "system global", {}).get("admin-telnet", False)
        if admin_telnet != "disable":
            self.add_finding(
                finding_id, "admin-telnet has not been disabled globally")
            return True
        return False

    def CFG_V01_003(self):
        '''
        Checks that idle timeout time for administrators is set to a maxium of 5 minutes.
        '''
        finding_id = 'CFG_V01_003'
        admin_timeout = int(self.configuration.get(
            "system global", {}).get("admintimeout", 60))
        if admin_timeout > 5:
            self.add_finding(
                finding_id, "Admin idle timeout is greater than 5 minutes")
            return True
        return False

    def CFG_V01_004(self):
        '''
        Checks that the minimum ssl protocol is set to a minimum of TLSv1-2
        '''
        finding_id = 'CFG_V01_004'
        minimum_tls_version = self.configuration.get(
            "system global", {}).get("ssl-min-proto-version", "TLSv1-2")
        if minimum_tls_version == "TLSv1-2" or minimum_tls_version == "TLSv1-3":
            return False
        self.add_finding(
            finding_id, "SSL minimum protocol is not set to TLSv1-2 or TLSv1-3")
        return True

    def CFG_V01_005(self):
        '''
        Validate that the command to require TLS 1.2 for HTTPS administrator access to the GUI.
        '''
        finding_id = 'CFG_V01_005'
        admin_https_ssl_versions = self.configuration.get(
            "system global", {}).get("admin-https-ssl-versions", "TLSv1-1")
        if admin_https_ssl_versions.lower().find("tlsv1-1") != -1:
            self.add_finding(
                finding_id, "TLSv1-1 was enabled for HTTPS administrator access")
            return True
        return False

    def CFG_V01_006(self):
        '''
        Administrator access profiles should be configured to prevent administrators from using the FortiGate as a jump host for SSH and Telnet conenctions.
        '''
        finding_id = 'CFG_V01_006'
        acc_profiles = self.configuration.get("system accprofile", {})
        if not acc_profiles:
            self.add_finding(finding_id, "No access profiles found")
            return True

        for k, v in acc_profiles.items():
            if v.get("system-execute-ssh", "") == "enable" or v.get("system-execute-telnet", "") == "enable":
                self.add_finding(
                    finding_id, f"Access profile {k} allows an administrator to execute ssh or telnet connections from the box.")
                return True
        return False

    def CFG_V01_007(self):
        '''
        Strong encryption should be enabled in the system global configuration.
        '''
        finding_id = 'CFG_V01_007'
        strong_crypto = self.configuration.get(
            "system global", {}).get("strong-crypto", "")
        if strong_crypto != "enable":
            self.add_finding(
                finding_id, "Strong encryption is not enabled")
            return True
        return False

    def CFG_V01_008(self):
        '''
        Admin connections should be redirected to use HTTPS.
        '''
        finding_id = 'CFG_V01_008'
        https_redirect = self.configuration.get(
            "system global", {}).get("admin-https-redirect", "")
        if https_redirect != "enable":
            self.add_finding(
                finding_id, "Admin HTTPS redirect is not enabled")
            return True
        return False

    def CFG_V01_009(self):
        '''
        Interfaces should not allow unencrypted protocols.  CIS 2.4.5, Ensure only encrypted access channels are enabled.
        '''
        finding_id = 'CFG_V01_009'
        system_interfaces = self.configuration.get(
            "system interface", {})
        re_http = r'http(?!s)'
        for k, v in system_interfaces.items():
            m = re.search(re_http, v.get("allowaccess", ""))
            if m:
                self.add_finding(
                    finding_id, f"Interface {k} allows HTTP")
                return True
            if v.get("allowaccess", "").find("telnet") != -1:
                self.add_finding(
                    finding_id, f"Interface {k} allows TELNET")
                return True
        return False

    def CFG_V01_010(self):
        '''
        Admin lockout threshold should be set to a value or 3 or lower.
        '''
        finding_id = 'CFG_V01_010'
        admin_lockout_threshold = int(self.configuration.get(
            "system global", {}).get("admin-lockout-threshold", 4))
        if admin_lockout_threshold > 3:
            self.add_finding(
                finding_id, "Admin lockout threshold is set to a value high than 3.")
            return True
        return False

    def CFG_V01_011(self):
        '''
        Admin lockout duration should be set to a value less than 30 minutes.
        '''
        finding_id = 'CFG_V01_011'
        admin_lockout_duration = int(self.configuration.get(
            "system global", {}).get("admin-lockout-duration", 0))
        if admin_lockout_duration < 60:
            self.add_finding(
                finding_id, "Admin lockout duration is set to a value greater than 60 seconds")
            return True
        return False

    def CFG_V01_012(self):
        '''
        Admin SSH Grace Time Should Be Less Than 30 Seconds.
        '''
        finding_id = 'CFG_V01_012'
        admin_ssh_grace_time = int(self.configuration.get(
            "system global", {}).get("admin-ssh-grace-time", 60))
        if admin_ssh_grace_time > 30:
            self.add_finding(
                finding_id, "Admin SSH grace time is set to a value greater than 30 seconds")
            return True
        return False

    def CFG_V01_013(self):
        '''
        Administrative accounts should have two factor authentication configured.
        '''
        finding_id = 'CFG_V01_013'
        system_admins = self.configuration.get(
            "system admin", {})
        if not system_admins:
            return False
        for k, v in system_admins.items():
            if v.get("two-factor", "") != "enable":
                self.add_finding(
                    finding_id, f"Two factor authentication was found not enabled for the administrator account '{k}' ")
                return True
        return False

    def CFG_V01_014(self):
        '''
        Trusted hosts should be configured for all administrator accounts and should not contain either 0.0.0.0 0.0.0.0 or ::/0
        '''
        finding_id = 'CFG_V01_014'
        system_admins = self.configuration.get(
            "system admin", {})
        if not system_admins:
            return False
        for k, v in system_admins.items():
            for i in range(1, 11):
                trusted_ipv4_host = v.get(f"trusthost{i}", "")
                trusted_ipv6_host = v.get(f"ip6-trusthost{i}", "")
                if trusted_ipv4_host.find("0.0.0.0 0.0.0.0") != -1:
                    self.add_finding(
                        finding_id, f"Trusted IPv4 Host{i}  was found configured as '{trusted_ipv4_host}' for administrator account {k}")
                    return True
                if trusted_ipv6_host.find("::/0") != -1:
                    self.add_finding(
                        finding_id, f"Trusted IPv6 Host{i} was found configured as '{trusted_ipv6_host}' for administrator account {k}")
                    return True
        return False

    def CFG_V01_015(self):
        '''
        Pre login and post login banners stating authorization and legal implications should be enabled.
        '''
        finding_id = 'CFG_V01_015'
        pre_login_banner = self.configuration.get(
            "system global", {}).get("pre-login-banner", "")
        post_login_banner = self.configuration.get(
            "system global", {}).get("post-login-banner", "")
        if pre_login_banner != "enable" or post_login_banner != "enable":
            self.add_finding(
                finding_id, "Pre login and post login banners were not enabled.")
            return True
        return False

    def CFG_V01_016(self):
        '''
        Admin HTTPS and SSH ports should be changed from the default values.
        '''
        finding_id = 'CFG_V01_016'
        admin_s_port = int(self.configuration.get(
            "system global", {}).get("admin-sport", 443))
        admin_ssh_port = int(self.configuration.get(
            "system global", {}).get("admin-ssh-port", 22))
        if admin_s_port == 443:
            self.add_finding(
                finding_id, "The default admin https port should be changed from port 443.")
            return True
        if admin_ssh_port == 22:
            self.add_finding(
                finding_id, "The default admin ssh port should be changed from port 22.")
            return True
        return False

    def CFG_V01_017(self):
        '''
        SSH-HMAC-MD5 and SSH-CBC-CIPHER should be disabled.
        '''
        finding_id = 'CFG_V01_017'
        ssh_hmac_md5 = self.configuration.get(
            "system global", {}).get("ssh-hmac-md5", "disable")
        ssh_cbc_cipher = self.configuration.get(
            "system global", {}).get("ssh-cbc-cipher", "disable")
        if ssh_hmac_md5 != "disable" or ssh_cbc_cipher != "disable":
            self.add_finding(
                finding_id, "SSH-HMAC-MD5 and SSH-CBC-CIPHER should be disabled.")
            return True
        return False

    def CFG_V01_018(self):
        '''
        Static keys for TLS should be disabled.
        '''
        finding_id = 'CFG_V01_018'
        ssl_static_key_ciphers = self.configuration.get(
            "system global", {}).get("ssl-static-key-ciphers", "")
        if ssl_static_key_ciphers != "disable":
            self.add_finding(
                finding_id, "Static keys for TLS should be disabled.")
            return True
        return False

    def CFG_V01_019(self):
        '''
        Larger Diffie-Hellman values result in stronger encryption.  Diffie-Hellman exchanges should be set to use 8192 bit values.
        '''
        finding_id = 'CFG_V01_019'
        dh_params = int(self.configuration.get(
            "system global", {}).get("dh-params", 2048))
        if dh_params != 8192:
            self.add_finding(
                finding_id, "Diffie-Hellman exchanges should be set to use 8192 bit values")
            return True
        return False

    def CFG_V01_020(self):
        '''
        USB auto installation should be disabled.
        '''
        finding_id = 'CFG_V01_020'
        auto_install_config = self.configuration.get(
            "system auto-install", {}).get("auto-install-config", "")
        auto_install_image = self.configuration.get(
            "system auto-install", {}).get("auto-install-image", "")
        if auto_install_config != "disable" or auto_install_image != "disable":
            self.add_finding(
                finding_id, "USB auto installation should be disabled.")
            return True
        return False

    def CFG_V01_021(self):
        '''
        At least two NTP servers should be configured.
        '''
        finding_id = 'CFG_V01_021'
        ntp_servers = self.configuration.get(
            "system ntp", {}).get("ntpserver", {})
        if len(ntp_servers) < 2:
            self.add_finding(
                finding_id, "At least two NTP servers should be configured.")
            return True
        return False

    def CFG_V01_022(self):
        '''
        NTP Servers should be configurationed with authentication.
        '''
        finding_id = 'CFG_V01_022'
        ntp_servers = self.configuration.get(
            "system ntp", {}).get("ntpserver", {})
        for k, v in ntp_servers.items():
            if v.get("authentication", "") != "enable":
                self.add_finding(
                    finding_id, f"NTP Server {k} was found not configured with authentication.")
                return True
        return False

    def CFG_V01_023(self):
        '''
        Encryption algorithm for logging should be set to high
        '''
        finding_id = 'CFG_V01_023'
        fortianalyzer1 = self.configuration.get(
            "log fortianalyzer setting", {})
        fortianalyzer2 = self.configuration.get(
            "log fortianalyzer2 setting", {})
        fortianalyzer3 = self.configuration.get(
            "log fortianalyzer3 setting", {})

        if fortianalyzer1.get("status", "") == "enable" and fortianalyzer1.get("enc-algorithm", "") != "high":
            self.add_finding(
                finding_id, "Encryption algorithm for logging should be set to high but was not configured for FortiAnalyzer")
            return True
        if fortianalyzer2.get("status", "") == "enable" and fortianalyzer2.get("enc-algorithm", "") != "high":
            self.add_finding(
                finding_id, "Encryption algorithm for logging should be set to high but was not configured for FortiAnalyzer2")
            return True
        if fortianalyzer3.get("status", "") == "enable" and fortianalyzer3.get("enc-algorithm", "") != "high":
            self.add_finding(
                finding_id, "Encryption algorithm for logging should be set to high but was not configured for FortiAnalyzer3")
            return True
        return False

    def CFG_V01_024(self):
        '''
        Firewall local-in-policy for ALL_ICMP should be set to deny.
        '''
        finding_id = 'CFG_V01_024'
        firewall_local_in_policy = self.configuration.get(
            "firewall local-in-policy", {})
        if not firewall_local_in_policy:
            self.add_finding(
                finding_id, "Firewall local-in-policy for ALL_ICMP was not found")
            return True
        for _, v in firewall_local_in_policy.items():
            if v.get("action", "") == "deny" and v.get("service", "") == "ALL_ICMP":
                return False
        self.add_finding(
            finding_id, "Firewall local-in-policy for ALL_ICMP was not found")
        return True

    def CFG_V01_025(self):
        '''
        Firewall local-in-policy for BGP should be set to deny.
        '''
        finding_id = 'CFG_V01_025'
        firewall_local_in_policy = self.configuration.get(
            "firewall local-in-policy", {})
        if not firewall_local_in_policy:
            self.add_finding(
                finding_id, "Firewall local-in-policy for BGP was not found")
            return True
        for _, v in firewall_local_in_policy.items():
            if v.get("action", "") == "deny" and v.get("service", "") == "BGP":
                return False
        self.add_finding(
            finding_id, "Firewall local-in-policy for BGP was not found")
        return True

    def CFG_V01_026(self):
        '''
        Firewall should have primary and secondary DNS servers configured.
        '''
        finding_id = 'CFG_V01_026'
        system_dns = self.configuration.get(
            "system dns", {})

        if not system_dns.get("primary", "") or not system_dns.get("secondary", ""):
            self.add_finding(
                finding_id, "Firewall primary and secondary DNS servers were not found")
            return True
        return False

    def CFG_V01_027(self):
        '''
        Active interfaces should have a description configured.
        '''
        finding_id = 'CFG_V01_027'
        system_interfaces = self.configuration.get(
            "system interface", {})

        for k, v in system_interfaces.items():
            if v.get("description", "''") == "''" and v.get("status", "") == "up":
                self.add_finding(
                    finding_id, f"Active interface {k} has no description configured")
                return True
        return False

    def CFG_V01_028(self):
        '''
        SNMP v1/v2 community strings should not be used.
        '''
        finding_id = 'CFG_V01_028'
        system_snmp_communities = self.configuration.get(
            "system snmp community", {})

        if not system_snmp_communities:
            return False

        for k, v in system_snmp_communities.items():
            if v.get("status", "") == "enable":
                self.add_finding(
                    finding_id, f"SNMP v1/v2 community string {k} was found")
                return True
        return False

    def CFG_V01_029(self):
        '''
        Notify Hosts should be configured with a valid address that is not 0.0.0.0
        '''
        finding_id = 'CFG_V01_029'
        snmp_users = self.configuration.get(
            "system snmp user", {})

        if not snmp_users:
            return False

        for k, v in snmp_users.items():
            if v.get("notify-hosts", "").find("0.0.0.0") != -1:
                self.add_finding(
                    finding_id, f"Notify hosts was not found configured for SNMP user {k}")
                return True
        return False

    def CFG_V01_030(self):
        '''
        High Availability and/or High Availability Best Practices Not Met.
        '''
        finding_id = 'CFG_V01_030'
        ha = self.configuration.get(
            "system ha", {})

        if not ha:
            self.add_finding(finding_id, "HA was not configured.")
            return True

        # Relevant Configurations To Check
        group_name = ha.get("group-name", "")
        group_id = ha.get("group-id", "")
        password = ha.get("password", "")
        heartbeat = ha.get("hbdev", "")
        monitor_interfaces = ha.get("monitor", "")
        ha_management_status = ha.get("ha-mgmt-status", "")

        if group_name == "" or password == "" or group_id == "":
            self.add_finding(finding_id, "HA was not configured.")
            return True

        if len(heartbeat.split()) < 4:
            self.add_finding(
                finding_id, "HA was not configured with two hearbeat interfaces")
            return True

        if not monitor_interfaces or len(monitor_interfaces.split()) < 2:
            self.add_finding(
                finding_id, "HA was not configured with sufficient monitored interfaces")
            return True

        if ha_management_status != "enable":
            self.add_finding(finding_id, "HA-MGMT-INTERFACES was not enabled.")
            return True
        else:
            mgmt_interfaces = ha.get("ha-mgmt-interfaces", {})
            for _, config in mgmt_interfaces.items():
                if config.get("interface", ""):
                    return False
            self.add_finding(
                finding_id, "HA-MGMT-INTERFACES was not configured with any interfaces.")
            return True

    def CFG_V01_031(self):
        '''
        Ensure Antivirus definition push updates are configured to be automated.
        '''
        finding_id = 'CFG_V01_031'
        auto_update = self.configuration.get(
            "system autoupdate schedule", {})

        if not auto_update:
            return False

        if auto_update.get("status", "") != "enable" or auto_update.get("frequency", "") != "automatic":
            self.add_finding(
                finding_id, "Autoupdate was not configured correctly.")
            return True
        return False

    def CFG_V01_032(self):
        '''
        DOS Policies should be created and utilized.
        '''
        finding_id = 'CFG_V01_032'
        ipv4_dos_policy = self.configuration.get(
            "firewall DoS-policy", {})
        ipv6_dos_policy = self.configuration.get(
            "firewall DoS-policy6", {})

        if not ipv4_dos_policy or not ipv6_dos_policy:
            self.add_finding(
                finding_id, "IPv4 and IPv6 DOS policies were not configured.")
            return True
        return False

    def CFG_V01_033(self):
        '''
        Firewall should be protected gaainst unauthorized deletion of local log files.
        '''
        finding_id = 'CFG_V01_033'
        admin_profiles = self.configuration.get(
            "system accprofile", {})

        for profile, config in admin_profiles.items():
            if config.get("loggrp", "") != "read":
                self.add_finding(
                    finding_id, f"Admin profile {profile} is permitted to delete logs")
                return True
        return False

    def CFG_V01_034(self):
        '''
        The firewall should enforce a strict reverse path forwarding check.
        '''
        finding_id = 'CFG_V01_034'
        system_settings = self.configuration.get(
            "system settings", {})

        asymroute = system_settings.get('asymroute', '')
        asymroute_icmp = system_settings.get('asymroute-icmp', '')
        asymroute6 = system_settings.get('asymroute6', '')
        asymroute6_icmp = system_settings.get('asymroute6-icmp', '')
        strict_src_check = system_settings.get('strict-src-check', '')
        
        if asymroute != 'disable' or asymroute_icmp != 'disable' or asymroute6 != 'disable' or asymroute6_icmp != 'disable':
            self.add_finding(
                finding_id, "Asymmetric Routing was not disabled.")
            return True
        
        if strict_src_check == 'disable':
            self.add_finding(finding_id, 'Strict Source Checking (uRPF) was not enabled.')
        return False
    
    def CFG_V01_035(self):
        '''
        All address objects should be configured with a description.
        '''
        finding_id = 'CFG_V01_035'
        for k, v in self.address_objects.items():
            if v.get("comment", "") == "''":
                self.add_finding(finding_id, k)
                return True
        return False

    def CFG_V01_036(self):
        '''
        All ipmask objects should have a unique subnet value.
        '''
        finding_id = 'CFG_V01_036'

        # If this has already ran for ip mask objects then quit early.
        if self.duplicate_objects.get("ipmask"):
            return False

        # Make the subnets the key and the name of the object the value.
        # Append new object names to subnet key as found.
        reverse_dict = {}
        for key, value in self.address_objects.items():
            if value.get("type", "") == "ipmask":
                reverse_dict.setdefault(value["subnet"], []).append(key)

        # Add items to duplicated objects if there are more then one object with
        # The same subnet configured.  Checked using the length of the keys val.
        self.duplicate_objects["ipmask"] = {
            k: list(v) for k, v in reverse_dict.items() if len(v) > 1}

        # Add duplicate objects as finding 002.
        findings = [v for _, v in reverse_dict.items() if len(v) > 1]
        for item_finding in findings:
            for item in item_finding:
                self.add_finding(
                    finding_id, item)

        if len(findings) > 0:
            return True
        return False

    def CFG_V01_047(self):
        '''
        All fqdn objects should have a unique fqdn value.
        '''
        finding_id = 'CFG_V01_047'

        # If this has already ran for ip mask objects then quit early.
        if self.duplicate_objects.get("fqdn"):
            return False

        # Make the subnets the key and the name of the object the value.
        # Append new object names to subnet key as found.
        reverse_dict = {}
        for key, value in self.address_objects.items():
            if value.get("type", "") == "fqdn":
                reverse_dict.setdefault(value["fqdn"], []).append(key)

        # Add items to duplicated objects if there are more then one object with
        # The same subnet configured.  Checked using the length of the keys val.
        self.duplicate_objects["fqdn"] = {
            k: list(v) for k, v in reverse_dict.items() if len(v) > 1}

        # Add duplicate objects as finding 002.
        findings = [v for _, v in reverse_dict.items() if len(v) > 1]
        for item_finding in findings:
            for item in item_finding:
                self.add_finding(
                    finding_id, item)

        if len(findings) > 0:
            return True
        return False

from api.lib.palo.PaloConfiguration import PaloConfiguration
import xml.etree.ElementTree as ET
import re, os, json, pprint
from typing import List

class PaloAuditConfiguration(PaloConfiguration):
    def __init__(self, xmlconfig, vsys='vsys1', wan_zones=[], excluded_checks=[]):
        super().__init__(xmlconfig, vsys, wan_zones)
        self.cfg_findings = {}
        self.excluded_checks = excluded_checks
        self.run_all_cfg_checks()
        
    @property
    def finding_data(self):
        with open(os.path.abspath(os.path.join(os.path.dirname( __file__ ), 'finding_data', 'configuration.json')), "r") as f:
            return json.load(f)

    def add_cfg_finding(self, finding_id: str, cfg_validation: str):
        parsed_xml_validation_string = self._parse_cfg_validation(cfg_validation)
        self.cfg_findings[finding_id] = parsed_xml_validation_string

    def _parse_cfg_validation(self, xml_string: str) -> str:
        '''Normalizes the indentation, removing the closing brackets spaces and applying that to each other entity'''
        indents = [len(indent.group(1)) for indent in re.finditer(r'\n([\s]*)<\/', xml_string)]
        if len(indents) < 1:
            return xml_string
        min_indent = min(indents)
        return xml_string.replace(' '*min_indent+'<', '<')

    @staticmethod
    def _is_alert_only_profile(name: str) -> bool:
        '''
        Security-profile checks below should not flag profiles that are intentionally
        configured as "alert only" for a specific, approved use case (e.g. a profile
        named "Alert-Only-AV" or "AV-Alert-Only" built on purpose to only log/alert
        rather than block). These are excluded by name pattern rather than a
        constructor flag, consistent with the existing IronSkillet naming convention
        (Outbound-*/Inbound-*/Internal-*/Alert-Only-*) used by CFG_V01_019-025.
        '''
        if not name:
            return False
        return re.search(r'alert[\s_-]*only', name, re.IGNORECASE) is not None

    @staticmethod
    def _profile_rule_action(action_element: ET.Element):
        '''
        Vulnerability/Anti-Spyware profile rules encode their action as a nested,
        self-closing child tag (e.g. <action><reset-both/></action>) rather than
        plain text. Returns the child tag name if present, otherwise the element's
        own text (covers the plain-text action fields used elsewhere, e.g. AV
        decoder actions and DNS Security category actions).
        '''
        if action_element is None:
            return None
        children = list(action_element)
        if children:
            return children[0].tag
        return action_element.text
    
    def run_all_cfg_checks(self):
        methods = [getattr(self, name) for name in dir(self)]
        target_methods = [method for method in methods if callable(method) and method.__name__.startswith("CFG_V01_") and method.__name__ not in self.excluded_checks]
        self.check_errors = []
        for method in target_methods:
            # Individual checks assume specific optional XML elements exist
            # (e.g. <disable-telnet>). Real-world configs frequently omit
            # optional elements when relying on PAN-OS defaults. A single
            # missing element must not abort every other check for this file
            # — record it and keep going.
            try:
                method()
            except Exception as e:
                self.check_errors.append(f"{method.__name__}: {e}")
            
                
    def sort_by_severity(self):
        critical, high, medium, low, bp = ([], [], [], [], [])
        for k, v in self.cfg_findings.items():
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
        Checks that password complexity is enabeld and that is is configured to meet IronSkillet
        best practices.
        '''
        finding_id = 'CFG_V01_001'
        password_complexity = self.configuration.find(".//mgt-config/password-complexity")
        finding_verification = PaloConfiguration._xml_to_string(password_complexity)
        try:
            if not password_complexity.find('enabled').text == 'yes':
                self.add_cfg_finding(finding_id, finding_verification)
                return True
            if not int(password_complexity.find('minimum-length').text) >= 12:
                self.add_cfg_finding(finding_id, finding_verification)
                return True
            if not int(password_complexity.find('minimum-uppercase-letters').text) >= 2:
                self.add_cfg_finding(finding_id, finding_verification)
                return True
            if not int(password_complexity.find('minimum-lowercase-letters').text) >= 2:
                self.add_cfg_finding(finding_id, finding_verification)
                return True
            if not int(password_complexity.find('minimum-numeric-letters').text) >= 2:
                self.add_cfg_finding(finding_id, finding_verification)
                return True
            if not int(password_complexity.find('minimum-special-characters').text) >= 2:
                self.add_cfg_finding(finding_id, finding_verification)
                return True
            if not password_complexity.find('block-username-inclusion').text == 'yes':
                self.add_cfg_finding(finding_id, finding_verification)
                return True
            if not int(password_complexity.find('password-history-count').text) >= 24:
                self.add_cfg_finding(finding_id, finding_verification)
                return True
            if not int(password_complexity.find('new-password-differs-by-characters').text) >= 3:
                self.add_cfg_finding(finding_id, finding_verification)
                return True
        except AttributeError as e:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_002(self):
        '''
        Checks that API Key lifetime has been configured.  Any configured value over 0 will pass.
        '''
        finding_id = 'CFG_V01_002'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//deviceconfig/setting/management"))
        try:
            api_lifetime = self.configuration.find(".//deviceconfig/setting/management/api/key/lifetime").text
        except AttributeError:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if int(api_lifetime) == 0:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_003(self):
        '''
        Checks that an admin lockout has been configured for a maximum of 3 attempts and a minimum
        configured lockout-time between 30 and 45 minutes.
        '''
        finding_id = 'CFG_V01_003'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//deviceconfig/setting/management"))
        try:
            failed_attempts = self.configuration.find(".//deviceconfig/setting/management/admin-lockout/failed-attempts").text
            lockout_time = self.configuration.find(".//deviceconfig/setting/management/admin-lockout/lockout-time").text
        except AttributeError:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if int(lockout_time) < 30:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if int(failed_attempts) > 3 or int(failed_attempts) < 1:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_004(self):
        '''
        Checks that an idle timeout has been configured and is at most 10 minutes in length.
        '''
        finding_id = 'CFG_V01_004'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//deviceconfig/setting/management"))
        try:
            idle_timeout = self.configuration.find(".//deviceconfig/setting/management/idle-timeout").text
        except AttributeError:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if int(idle_timeout) > 10 or int(idle_timeout) == 0:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_005(self):
        '''
        Checks for the inclusion of auto-acquire-commit-lock.  If this is not enabled, this is a finding.
        '''
        finding_id = 'CFG_V01_005'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//deviceconfig/setting/management"))
        try:
            auto_acquire_commit_lock = self.configuration.find(".//deviceconfig/setting/management/auto-acquire-commit-lock").text
        except AttributeError:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if auto_acquire_commit_lock != 'yes':
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_006(self):
        '''
        Checks that IronSkillet best practices have been applied to WildFire size limits.
        '''
        finding_id = 'CFG_V01_006'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//wildfire/file-size-limit"))
        try:
            pe_size_limit = self.configuration.find(".//wildfire/file-size-limit/entry[@name='pe']/size-limit").text
            apk_size_limit = self.configuration.find(".//wildfire/file-size-limit/entry[@name='apk']/size-limit").text
            pdf_size_limit = self.configuration.find(".//wildfire/file-size-limit/entry[@name='pdf']/size-limit").text
            msoffice_size_limit = self.configuration.find(".//wildfire/file-size-limit/entry[@name='ms-office']/size-limit").text
            jar_size_limit = self.configuration.find(".//wildfire/file-size-limit/entry[@name='jar']/size-limit").text
            flash_size_limit = self.configuration.find(".//wildfire/file-size-limit/entry[@name='flash']/size-limit").text
            macosx_size_limit = self.configuration.find(".//wildfire/file-size-limit/entry[@name='MacOSX']/size-limit").text
            archive_size_limit = self.configuration.find(".//wildfire/file-size-limit/entry[@name='archive']/size-limit").text
            linux_size_limit = self.configuration.find(".//wildfire/file-size-limit/entry[@name='linux']/size-limit").text
            script_size_limit = self.configuration.find(".//wildfire/file-size-limit/entry[@name='script']/size-limit").text
        except AttributeError:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if int(pe_size_limit) < 16:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if int(apk_size_limit) < 30:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if int(pdf_size_limit) < 3072:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if int(msoffice_size_limit) < 16384:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if int(jar_size_limit) < 5:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if int(flash_size_limit) < 5:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if int(macosx_size_limit) < 10:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if int(archive_size_limit) < 50:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if int(linux_size_limit) < 50:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if int(script_size_limit) < 20:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_007(self):
        '''
        Checks that IronSkillet best practices have been applied to WildFire reporting for WildFire alerts in regards to benign and grayware files.
        '''
        finding_id = 'CFG_V01_007'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//deviceconfig/setting/wildfire"))
        try:
            report_benign_file = self.configuration.find(".//wildfire/report-benign-file").text
            report_grayware_file = self.configuration.find(".//wildfire/report-grayware-file").text
        except AttributeError:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if report_benign_file != 'yes' or report_grayware_file != 'yes':
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_008(self):
        '''
        Checks that session rematch is enabled.
        '''
        finding_id = 'CFG_V01_008'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//deviceconfig/setting/config/"))
        try:
            session_rematch = self.configuration.find(".//deviceconfig/setting/config/rematch").text
        except AttributeError:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if session_rematch != 'yes':
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_009(self):
        '''
        Checks that log suppression is disabled.
        '''
        finding_id = 'CFG_V01_009'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//deviceconfig/setting/logging"))
        try:
            log_suppression = self.configuration.find(".//deviceconfig/setting/logging/log-suppression").text
        except AttributeError:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if log_suppression != "no":
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_010(self):
        '''
        Checks the device configuration for TCP Settings - IronSkillet best practice configuration.
        '''
        finding_id = 'CFG_V01_010'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//deviceconfig/setting/tcp"))
        try:
            urgent_data = self.configuration.find(".//deviceconfig/setting/tcp/urgent-data").text
            drop_zero_flag = self.configuration.find(".//deviceconfig/setting/tcp/drop-zero-flag").text
            bypass_exceed_oo_queue = self.configuration.find(".//deviceconfig/setting/tcp/bypass-exceed-oo-queue").text
            check_timestamp_option = self.configuration.find(".//deviceconfig/setting/tcp/check-timestamp-option").text
            strip_mptcp_option = self.configuration.find(".//deviceconfig/setting/tcp/strip-mptcp-option").text
        except AttributeError:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if urgent_data != "clear":
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if drop_zero_flag != "yes":
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if bypass_exceed_oo_queue != "no":
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if check_timestamp_option != "yes":
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if strip_mptcp_option != "yes":
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_011(self):
        '''
        Checks that threat update schedule has been configured with IronSkillet best practices.
        '''
        finding_id = 'CFG_V01_011'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//system/update-schedule/threats"))
        threat_update_recurring = self.configuration.find(".//system/update-schedule/threats/recurring/every-30-mins")
        if threat_update_recurring is None:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        try:
            action = self.configuration.find(".//system/update-schedule/threats/recurring/every-30-mins/action").text
        except AttributeError:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if action != 'download-and-install':
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_012(self):
        '''
        Checks that anti-virus update schedule has been configured with IronSkillet best practices.
        '''
        finding_id = 'CFG_V01_012'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//system/update-schedule/anti-virus"))
        anti_virus_update_recurring = self.configuration.find(".//system/update-schedule/anti-virus/recurring/hourly")
        if anti_virus_update_recurring is None:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        try:
            action = self.configuration.find(".//system/update-schedule/anti-virus/recurring/hourly/action").text
        except AttributeError:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if action != 'download-and-install':
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_013(self):
        '''
        Checks that the WildFire update schedule has been configured with IronSKillet best practices.
        '''
        finding_id = 'CFG_V01_013'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//system/update-schedule/wildfire"))
        try:
            wildfire_update_recurring_realtime = self.configuration.find(".//system/update-schedule/wildfire/recurring/real-time")
        except AttributeError:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if wildfire_update_recurring_realtime is None:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_014(self):
        '''
        Checks that SNMP Access Setting is set to v3.
        '''
        finding_id = 'CFG_V01_014'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//deviceconfig/system/snmp-setting/"))
        try:
            snmp_access_setting = self.configuration.find(".//deviceconfig/system/snmp-setting/access-setting/version/v3")
        except AttributeError:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if snmp_access_setting is None:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_015(self):
        '''
        Checks for the existance of two NTP servers.
        '''
        finding_id = 'CFG_V01_015'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//deviceconfig/system/ntp-servers/"))
        try:
            primary_ntp_server = self.configuration.find(".//deviceconfig/system/ntp-servers/primary-ntp-server/ntp-server-address")
            secondary_ntp_server = self.configuration.find(".//deviceconfig/system/ntp-servers/secondary-ntp-server/ntp-server-address")
        except AttributeError:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if primary_ntp_server is None:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if secondary_ntp_server is None:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_016(self):
        '''
        Checks that both NTP servers have authentication configured.
        '''
        finding_id = 'CFG_V01_016'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//deviceconfig/system/ntp-servers/"))
        try:
            primary_ntp_auth_none = self.configuration.find(".//ntp-servers/primary-ntp-server/authentication-type/none")
            primary_ntp_auth_type = self.configuration.find(".//ntp-servers/primary-ntp-server/authentication-type")
            secondary_ntp_auth_none = self.configuration.find(".//ntp-servers/secondary-ntp-server/authentication-type/none")
            secondary_ntp_auth_type = self.configuration.find(".//ntp-servers/secondary-ntp-server/authentication-type")
        except AttributeError:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if not primary_ntp_auth_type or not secondary_ntp_auth_type:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if primary_ntp_auth_none or secondary_ntp_auth_none:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_017(self):
        '''
        Checks that two DNS servers are configured.
        '''
        finding_id = 'CFG_V01_017'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//dns-setting/servers/"))
        try:
            primary_dns_server = self.configuration.find(".//dns-setting/servers/primary").text
            secondary_dns_server = self.configuration.find(".//dns-setting/servers/secondary").text
        except AttributeError:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if not primary_dns_server or not secondary_dns_server:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_018(self):
        '''
        Checks that a system login banner has been configured.
        '''
        finding_id = 'CFG_V01_018'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//deviceconfig/system/login-banner/"))
        try:
            login_banner = self.configuration.find(".//deviceconfig/system/login-banner").text
        except AttributeError:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if not login_banner:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_019(self):
        '''
        Checks for the existance of the IronSkillet best practice file blocking security profiles
        '''
        finding_id = 'CFG_V01_019'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//profiles/file-blocking/"))
        try:
            outbound_fb = self.configuration.find(".//profiles/file-blocking/entry[@name='Outbound-FB']")
            inbound_fb = self.configuration.find(".//profiles/file-blocking/entry[@name='Inbound-FB']")
            internal_fb = self.configuration.find(".//profiles/file-blocking/entry[@name='Internal-FB']")
            alert_only_fb = self.configuration.find(".//profiles/file-blocking/entry[@name='Alert-Only-FB']")
        except AttributeError:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if not outbound_fb or not inbound_fb or not internal_fb or not alert_only_fb:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_020(self):
        '''
        Checks for the existance of the IronSkillet best practice anti-spyware security profiles
        '''
        finding_id = 'CFG_V01_020'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//profiles/spyware/"))
        try:
            outbound_as = self.configuration.find(".//profiles/spyware/entry[@name='Outbound-AS']")
            inbound_as = self.configuration.find(".//profiles/spyware/entry[@name='Inbound-AS']")
            internal_as = self.configuration.find(".//profiles/spyware/entry[@name='Internal-AS']")
            alert_only_as = self.configuration.find(".//profiles/spyware/entry[@name='Alert-Only-AS']")
        except AttributeError:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if not outbound_as or not inbound_as or not internal_as or not alert_only_as:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_021(self):
        '''
        Checks for the existance of the IronSkillet best practice url-filtering security profiles
        '''
        finding_id = 'CFG_V01_021'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//profiles/url-filtering/"))
        try:
            outbound_url = self.configuration.find(".//profiles/url-filtering/entry[@name='Outbound-URL']")
            alert_only_url = self.configuration.find(".//profiles/url-filtering/entry[@name='Alert-Only-URL']")
        except AttributeError:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if not outbound_url or not alert_only_url:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_022(self):
        '''
        Checks for the existance of the IronSkillet best practice anti-virus security profiles
        '''
        finding_id = 'CFG_V01_022'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//profiles/virus/"))
        try:
            outbound_av = self.configuration.find(".//profiles/virus/entry[@name='Outbound-AV']")
            inbound_av = self.configuration.find(".//profiles/virus/entry[@name='Inbound-AV']")
            internal_av = self.configuration.find(".//profiles/virus/entry[@name='Internal-AV']")
            alert_only_av = self.configuration.find(".//profiles/virus/entry[@name='Alert-Only-AV']")
        except AttributeError:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if not outbound_av or not inbound_av or not internal_av or not alert_only_av:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_023(self):
        '''
        Checks for the existance of the IronSkillet best practice vulnerability protection security profiles
        '''
        finding_id = 'CFG_V01_023'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//profiles/vulnerability/"))
        try:
            outbound_vp = self.configuration.find(".//profiles/vulnerability/entry[@name='Outbound-VP']")
            inbound_vp = self.configuration.find(".//profiles/vulnerability/entry[@name='Inbound-VP']")
            internal_vp = self.configuration.find(".//profiles/vulnerability/entry[@name='Internal-VP']")
            alert_only_vp = self.configuration.find(".//profiles/vulnerability/entry[@name='Alert-Only-VP']")
        except AttributeError:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if not outbound_vp or not inbound_vp or not internal_vp or not alert_only_vp:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_024(self):
        '''
        Checks for the existance of the IronSkillet best practice WildFire security profiles
        '''
        finding_id = 'CFG_V01_024'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//profiles/wildfire-analysis/"))
        try:
            outbound_wf = self.configuration.find(".//profiles/wildfire-analysis/entry[@name='Outbound-WF']")
            inbound_wf = self.configuration.find(".//profiles/wildfire-analysis/entry[@name='Inbound-WF']")
            internal_wf = self.configuration.find(".//profiles/wildfire-analysis/entry[@name='Internal-WF']")
            alert_only_wf = self.configuration.find(".//profiles/wildfire-analysis/entry[@name='Alert-Only-WF']")
        except AttributeError:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if not outbound_wf or not inbound_wf or not internal_wf or not alert_only_wf:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_025(self):
        '''
        Checks for the existance of the IronSkillet best practice security profile groups
        '''
        finding_id = 'CFG_V01_025'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//vsys/entry/profile-group/"))

        def _text(el, path):
            '''Safely get text from a sub-element; returns None if element is missing.'''
            node = el.find(path)
            return node.text if node is not None else None

        try:
            outbound  = self.configuration.find(".//profile-group/entry[@name='Outbound']")
            inbound   = self.configuration.find(".//profile-group/entry[@name='Inbound']")
            internal  = self.configuration.find(".//profile-group/entry[@name='Internal']")
            alert_all = self.configuration.find(".//profile-group/entry[@name='Alert-Only']")
            default   = self.configuration.find(".//profile-group/entry[@name='default']")
        except AttributeError:
            self.add_cfg_finding(finding_id, finding_verification)
            return True

        if not outbound or not inbound or not internal or not alert_all or not default:
            self.add_cfg_finding(finding_id, finding_verification)
            return True

        expected = [
            (outbound,  [("virus/member", "Outbound-AV"), ("spyware/member", "Outbound-AS"),
                         ("vulnerability/member", "Outbound-VP"), ("url-filtering/member", "Outbound-URL"),
                         ("file-blocking/member", "Outbound-FB"), ("wildfire-analysis/member", "Outbound-WF")]),
            (inbound,   [("virus/member", "Inbound-AV"), ("spyware/member", "Inbound-AS"),
                         ("vulnerability/member", "Inbound-VP"), ("url-filtering/member", "Inbound-URL"),
                         ("file-blocking/member", "Inbound-FB"), ("wildfire-analysis/member", "Inbound-WF")]),
            (internal,  [("virus/member", "Internal-AV"), ("spyware/member", "Internal-AS"),
                         ("vulnerability/member", "Internal-VP"), ("url-filtering/member", "Internal-URL"),
                         ("file-blocking/member", "Internal-FB"), ("wildfire-analysis/member", "Internal-WF")]),
            (alert_all, [("virus/member", "Alert-Only-AV"), ("spyware/member", "Alert-Only-AS"),
                         ("vulnerability/member", "Alert-Only-VP"), ("url-filtering/member", "Alert-Only-URL"),
                         ("file-blocking/member", "Alert-Only-FB"), ("wildfire-analysis/member", "Alert-Only-WF")]),
            (default,   [("virus/member", "Outbound-AV"), ("spyware/member", "Outbound-AS"),
                         ("vulnerability/member", "Outbound-VP"), ("url-filtering/member", "Outbound-URL"),
                         ("file-blocking/member", "Outbound-FB"), ("wildfire-analysis/member", "Outbound-WF")]),
        ]

        for group_el, members in expected:
            for path, expected_val in members:
                if _text(group_el, path) != expected_val:
                    self.add_cfg_finding(finding_id, finding_verification)
                    return True

        return False
    
    
    def CFG_V01_026(self):
        '''
        Checks for the existance of the IronSkillet best practice zone protection profile
        '''
        finding_id = 'CFG_V01_026'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//network/profiles/zone-protection-profile/"))
        try:
            recommended_zp = self.configuration.find(".//network/profiles/zone-protection-profile/entry[@name='Recommended_Zone_Protection']")
        except AttributeError:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if recommended_zp is None:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_027(self):
        '''
        Checks for the existance of the IronSkillet best practice reports
        '''
        finding_id = 'CFG_V01_027'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//shared/reports/"))
        try:
            host_visit_malicious_sites_plus = self.configuration.find(".//shared/reports/entry[@name='Host-visit malicious sites plus']")
            host_visit_malicious_sites = self.configuration.find(".//shared/reports/entry[@name='Hosts visit malicious sites']")
            host_visit_questionable_sites = self.configuration.find(".//shared/reports/entry[@name='Hosts visit questionable sites']")
            host_visit_quest_sites_plus = self.configuration.find(".//shared/reports/entry[@name='Host-visit quest sites plus']")
            wildfire_malicious_verdicts = self.configuration.find(".//shared/reports/entry[@name='Wildfire malicious verdicts']")
            wildfire_smtp_verdicts = self.configuration.find(".//shared/reports/entry[@name='Wildfire verdicts SMTP']")
            clients_sinkholed = self.configuration.find(".//shared/reports/entry[@name='Clients sinkholed']")
        except AttributeError:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if host_visit_malicious_sites_plus is None:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if host_visit_malicious_sites is None:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if host_visit_questionable_sites is None:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if host_visit_quest_sites_plus is None:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if wildfire_malicious_verdicts is None:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if wildfire_smtp_verdicts is None:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if clients_sinkholed is None:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False

    
    def CFG_V01_028(self):
        '''
        Checks for the existance of the IronSkillet best practice group report
        '''
        finding_id = 'CFG_V01_028'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//shared/report-group/"))
        try:
            report_group = self.configuration.find(".//shared/report-group/entry[@name='Possible Compromise']")
        except AttributeError:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if report_group is None:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_029(self):
        '''
        Checks to make sure each zone has a zone protection profile attached to it.
        '''
        finding_id = 'CFG_V01_029'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//vsys/entry/zone/"))
        zones_missing_zpp = []
        for zone in self.get_zones():
            zpp = self.configuration.find(f".//zone/entry[@name='{zone}']/network/zone-protection-profile")
            if zpp == None:
                zones_missing_zpp.append(zone)
        if len(zones_missing_zpp) > 0:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_030(self):
        '''
        Checks that descriptions are required for policy rules.
        '''
        finding_id = 'CFG_V01_030'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//setting/management/"))
        try:
            desc_required = self.configuration.find(".//setting/management/rule-require-description").text
        except AttributeError:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if desc_required is None or desc_required != 'yes':
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_031(self):
        '''
        Checks IPSEC Crypto Profiles for insecure encryption algorithms.
        '''
        finding_id = 'CFG_V01_031'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//ike/crypto-profiles/ipsec-crypto-profiles/"))
        profiles_with_insecure_encryption = []
        for profile in self.get_ipsec_crypto_profiles():
            encryption_algorithms = [
                alg.text for alg in
                self.configuration.findall(f".//ike/crypto-profiles/ipsec-crypto-profiles/entry[@name='{profile}']/*/encryption/member")
                ]
            for algorithm in encryption_algorithms:
                if '3des' in algorithm:
                    profiles_with_insecure_encryption.append(profile)
                    break
                if 'des' in algorithm:
                    profiles_with_insecure_encryption.append(profile)
                    break
                if 'null' in algorithm:
                    profiles_with_insecure_encryption.append(profile)
                    break
        if len(profiles_with_insecure_encryption) > 0:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_032(self):
        '''
        Checks IPSEC Crypto Profiles for insecure authentication hashes.
        '''
        finding_id = 'CFG_V01_032'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//ike/crypto-profiles/ipsec-crypto-profiles/"))
        profiles_with_insecure_authentication = []
        for profile in self.get_ipsec_crypto_profiles():
            authentication_algorithms = [
                alg.text for alg in
                self.configuration.findall(f".//ike/crypto-profiles/ipsec-crypto-profiles/entry[@name='{profile}']/*/authentication/member")
                ]
            for algorithm in authentication_algorithms:
                if algorithm == 'none' or algorithm == 'md5' or algorithm == 'sha1':
                    profiles_with_insecure_authentication.append(profile)
                    break
        if len(profiles_with_insecure_authentication) > 0:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_033(self):
        '''
        Checks IPSEC Crypto Profiles for insecure diffie helman groups.
        '''
        finding_id = 'CFG_V01_033'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//ike/crypto-profiles/ipsec-crypto-profiles/"))
        profiles_with_insecure_dh = []
        for profile in self.get_ipsec_crypto_profiles():
            try:
                dh_group = self.configuration.find(f".//ike/crypto-profiles/ipsec-crypto-profiles/entry[@name='{profile}']/dh-group").text
            except AttributeError:
                continue
            if dh_group == 'no-pfs' or dh_group == 'group1' or dh_group == 'group2' or dh_group == 'group5':
                profiles_with_insecure_dh.append(profile)
        if len(profiles_with_insecure_dh) > 0:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_034(self):
        '''
        Checks IKE Crypto Profiles for insecure encryption algorithms.
        '''
        finding_id = 'CFG_V01_034'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//ike/crypto-profiles/ike-crypto-profiles/"))
        profiles_with_insecure_encryption = []
        for profile in self.get_ike_crypto_profiles():
            encryption_algorithms = [
                alg.text for alg in
                self.configuration.findall(f".//ike/crypto-profiles/ike-crypto-profiles/entry[@name='{profile}']/encryption/member")
                ]
            for algorithm in encryption_algorithms:
                if '3des' in algorithm:
                    profiles_with_insecure_encryption.append(profile)
                    break
                if 'des' in algorithm:
                    profiles_with_insecure_encryption.append(profile)
                    break
        if len(profiles_with_insecure_encryption) > 0:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    
    def CFG_V01_035(self):
        '''
        Checks IKE Crypto Profiles for insecure authentication hashes.
        '''
        finding_id = 'CFG_V01_035'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//ike/crypto-profiles/ike-crypto-profiles/"))
        profiles_with_insecure_authentication = []
        for profile in self.get_ike_crypto_profiles():
            authentication_algorithms = [
                alg.text for alg in
                self.configuration.findall(f".//ike/crypto-profiles/ike-crypto-profiles/entry[@name='{profile}']/hash/member")
                ]
            for algorithm in authentication_algorithms:
                if algorithm == 'non-auth' or algorithm == 'sha1' or algorithm == 'md5':
                    profiles_with_insecure_authentication.append(profile)
                    break
        if len(profiles_with_insecure_authentication) > 0:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_036(self):
        '''
        Checks IKE Crypto Profiles for insecure diffie helman groups.
        '''
        finding_id = 'CFG_V01_036'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//ike/crypto-profiles/ike-crypto-profiles/"))
        profiles_with_insecure_dh = []
        for profile in self.get_ike_crypto_profiles():
            dh_groups = [
                alg.text for alg in
                self.configuration.findall(f".//ike/crypto-profiles/ike-crypto-profiles/entry[@name='{profile}']/dh-group/member")
                ]
            for dh_group in dh_groups:
                if dh_group == 'group1' or dh_group == 'group2' or dh_group == 'group5':
                    profiles_with_insecure_dh.append(profile)
                    break
        if len(profiles_with_insecure_dh) > 0:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_037(self):
        '''
        Checks for the existance of the IronSkillet best practice recommended decryption profile
        '''
        finding_id = 'CFG_V01_037'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(f".//vsys/entry[@name='{self.vsys}']/profiles/decryption/"))
        try:
            recommended_decryption_profile = self.configuration.find \
                (f".//vsys/entry[@name='{self.vsys}']/profiles/decryption/entry[@name='Recommended_Decryption_Profile']")
            block_expired_certs = recommended_decryption_profile.find("ssl-forward-proxy/block-expired-certificate").text
            block_untrusted_certs = recommended_decryption_profile.find("ssl-forward-proxy/block-untrusted-issuer").text
            block_unknown_certs = recommended_decryption_profile.find("ssl-forward-proxy/block-unknown-cert").text
        except AttributeError:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if not recommended_decryption_profile:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if block_expired_certs != 'yes' or block_untrusted_certs != 'yes' or block_unknown_certs != 'yes':
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_038(self):
        '''
        Checks for the existance of the IronSkillet best practice recommended block rules.
        '''
        finding_id = 'CFG_V01_038'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find\
                    (f".//vsys/entry[@name='{self.vsys}']/rulebase/security/rules/entry[@name='Outbound Block Rule']"))
        try:
            outbound = self.configuration.find(f".//vsys/entry[@name='{self.vsys}']/rulebase/security/rules/entry[@name='Outbound Block Rule']")
            outbound_destinations = [destination.text for destination in outbound.findall('destination/member')]
            inbound = self.configuration.find(".//vsys/entry[@name='vsys1']/rulebase/security/rules/entry[@name='Inbound Block Rule']")
            inbound_sources = [source.text for source in inbound.findall('source/member')]
        except AttributeError:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        # Additional Check to ensure high-risk-ip-list is included per ironskillet conf.  This ensures more then just the
        # Rule name is validated.
        if 'panw-highrisk-ip-list' not in outbound_destinations or 'panw-highrisk-ip-list' not in inbound_sources:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_039(self):
        '''
        Validates the log settings for System, Configuration, User-ID, HIP Match, IP-TAG, 
        and GlobalProtect have send "All Logs" to a valid configured syslog server profile.
        '''
        finding_id = 'CFG_V01_039'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//shared/log-settings"))

        def validate_syslog(logging_entity_list: list):
            while len(logging_entity_list) > 0:
                current_entry = logging_entity_list.pop()
                send_syslog = current_entry.findall('send-syslog/member')
                filter = current_entry.find('filter')
                if filter is None or send_syslog is None:
                    continue
                if filter.text != 'All Logs':
                    continue
                # Rule must have a syslog server and filter set to all logs, return True.
                return True
            return False

        system_logging = validate_syslog([entry for entry in self.configuration.findall('.//shared/log-settings/system/match-list/entry')])
        config_logging = validate_syslog([entry for entry in self.configuration.findall('.//shared/log-settings/config/match-list/entry')])
        userid_logging = validate_syslog([entry for entry in self.configuration.findall('.//shared/log-settings/userid/match-list/entry')])
        hipmatch_logging = validate_syslog([entry for entry in self.configuration.findall('.//shared/log-settings/hipmatch/match-list/entry')])
        gp_logging = validate_syslog([entry for entry in self.configuration.findall('.//shared/log-settings/globalprotect/match-list/entry')])
        iptag_logging = validate_syslog([entry for entry in self.configuration.findall('.//shared/log-settings/iptag/match-list/entry')])
        
        if system_logging != True \
            or config_logging != True \
                or userid_logging != True \
                    or hipmatch_logging != True \
                        or gp_logging != True \
                            or iptag_logging != True:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_040(self):
        '''
        Validates that the option "enable log on high dp load' feature has been enabled.  This allows 
        a system log entry to be created the devices packet processing load reaches 100% utilization.
        '''
        finding_id = 'CFG_V01_040'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//deviceconfig/setting/management"))
        enable_log_high_dp_load = self.configuration.find('.//setting/management/enable-log-high-dp-load')
        if enable_log_high_dp_load is None:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if enable_log_high_dp_load.text != 'yes':
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_041(self):
        '''
        Validates the management interface is configured with a list of permitted addresses and that 0.0.0.0/0
        is not used.
        '''
        finding_id = 'CFG_V01_041'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//deviceconfig/system"))

        mgmt_permitted_ips = [subnet.attrib['name'] for subnet in self.configuration.findall('.//deviceconfig/system/permitted-ip/entry')]
        if '0.0.0.0/0' in mgmt_permitted_ips or len(mgmt_permitted_ips) < 1:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_042(self):
        '''
        Checks for the configuration of password profiles.
        '''
        finding_id = 'CFG_V01_042'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//mgt-config/users"))

        local_user_accounts = self.get_local_user_accounts()
        for user in local_user_accounts:
            password_profile = user.find("password-profile")
            if password_profile is not None:
                self.add_cfg_finding(finding_id, finding_verification)
                return True
        return False
    
    def CFG_V01_043(self):
        '''
        Checks to make sure TELNET, and HTTP are not used for the managing the device through the management interface.
        '''
        finding_id = 'CFG_V01_043'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//deviceconfig/system/service"))
        telnet_disabled = self.configuration.find('.//deviceconfig/system/service/disable-telnet').text
        http_disabled = self.configuration.find('.//deviceconfig/system/service/disable-http').text
        if telnet_disabled != 'yes' or http_disabled != 'yes':
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_044(self):
        '''
        Checks to make sure TELNET, and HTTP are not used in a interface management profile.
        '''
        finding_id = 'CFG_V01_044'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//network/profiles/interface-management-profile"))
        int_management_profiles = [entry for entry in self.configuration.findall('.//network/profiles/interface-management-profile/entry')]
        for profile in int_management_profiles:
            http = profile.find('http').text if profile.find('http') is not None else 'no'
            telnet = profile.find('telnet').text if profile.find('telnet') is not None else 'no'
            if http == 'yes' or telnet == 'yes':
                self.add_cfg_finding(finding_id, finding_verification)
                return True
        return False
    
    def CFG_V01_045(self):
        '''
        Checks to make sure an ssl-tls-service profile that uses tls1.1 and above is assigned to the firewall for device management.
        '''
        finding_id = 'CFG_V01_045'
        finding_verification_1 = PaloConfiguration._xml_to_string(self.configuration.find(".//shared/ssl-tls-service-profile"))
        finding_verification_2 = PaloConfiguration._xml_to_string(self.configuration.find(".//deviceconfig/system"))
        device_tls_profile = self.configuration.find('.//deviceconfig/system/ssl-tls-service-profile')
        if device_tls_profile is None:
            self.add_cfg_finding(finding_id, finding_verification_1+finding_verification_2)
            return True
        try:
            device_tls_profile_name = device_tls_profile.text
        except KeyError:
            self.add_cfg_finding(finding_id, finding_verification_1+finding_verification_2)
            return True
        cert_profile = self.configuration.find(f".//ssl-tls-service-profile/entry[@name='{device_tls_profile_name}']")
        if cert_profile.find('protocol-settings/min-version').text == 'tls1-0':
            self.add_cfg_finding(finding_id, finding_verification_1+finding_verification_2)
            return True
        return False
    
    
    def CFG_V01_046(self):
        '''
        Validates interface management profiles are configured with a list of permitted addresses and that 0.0.0.0/0
        is not used.
        '''
        finding_id = 'CFG_V01_046'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//devices/entry/network/profiles/interface-management-profile"))
        int_mgt_profiles = [profile for profile in self.configuration.findall(".//devices/entry/network/profiles/interface-management-profile/entry")]
        for profile in int_mgt_profiles:
            mgmt_permitted_ips = [subnet.attrib['name'] for subnet in profile.findall('.//permitted-ip/entry')]
            if '0.0.0.0/0' in mgmt_permitted_ips or len(mgmt_permitted_ips) < 1:
                self.add_cfg_finding(finding_id, finding_verification)
                return True
        return False
    
    def CFG_V01_047(self):
        '''
        Checks to ensure that User Identification > User Mapping > User-ID Agent has not enabled WMI probing.
        '''
        finding_id = 'CFG_V01_047'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//vsys/entry/user-id-collector"))
        probing_enabled = self.configuration.find('.//vsys/entry/user-id-collector/setting/enable-probing').text if \
            self.configuration.find('.//vsys/entry/user-id-collector/setting/enable-probing') is not None else ''
        if probing_enabled:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_048(self):
        '''
        Checks to ensure that include/exclude networks has been configured for User-ID and that 0.0.0.0/0 has not been
        included in the list.
        '''
        finding_id = 'CFG_V01_048'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//vsys/entry/user-id-collector"))
        include_exclude_networks = [net for net in self.configuration.findall('.//vsys/entry/user-id-collector/include-exclude-network/entry')]
        if len(include_exclude_networks) < 1 or '0.0.0.0/0' in include_exclude_networks:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_049(self):
        '''
        Checks to ensure that a sinkhole address sinkhole.paloaltonetworks.com is configured for all anti-spyware profiles.
        '''
        finding_id = 'CFG_V01_049'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(f".//vsys/entry[@name='{self.vsys}']/profiles/spyware"))
        for spyware_profile in self.configuration.findall(f".//vsys/entry[@name='{self.vsys}']/profiles/spyware/entry"):
            ipv4_sinkhole = spyware_profile.find('botnet-domains/sinkhole/ipv4-address')
            ipv6_sinkhole = spyware_profile.find('botnet-domains/sinkhole/ipv6-address')
            if ipv4_sinkhole is None or ipv6_sinkhole is None:
                self.add_cfg_finding(finding_id, finding_verification)
                return True
            if ipv4_sinkhole.text != 'pan-sinkhole-default-ip' and \
                ipv4_sinkhole.text != 'sinkhole.paloaltonetworks.com' and \
                    ipv4_sinkhole.text != '72.5.65.111':
                self.add_cfg_finding(finding_id, finding_verification)
                return True
            if ipv6_sinkhole.text != 'pan-sinkhole-default-ip' and \
                ipv6_sinkhole.text != 'sinkhole.paloaltonetworks.com' and \
                    ipv6_sinkhole.text != '2600:5200::1':
                self.add_cfg_finding(finding_id, finding_verification)
                return True
        return False
    
    def CFG_V01_050(self):
        '''
        Checks to ensure that all configured ZPP profiles have best practices configured for packet
        based attack protection.  This includes checks from the CIS framework described as:

        Verify Spoofed IP address is checked. Verify Mismatched overlapping TCP segment is checked. 
        Under IP Option Drop, verify that Strict Source Routing, Loose Source Routing, and Malformed
        are all checked. Additional options may also be checked.
        '''
        finding_id = 'CFG_V01_050'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(f".//network/profiles/zone-protection-profile"))
        zpps = [profile for profile in self.configuration.findall(".//profiles/zone-protection-profile/entry")]
        def check_option(profile: ET.Element, opts: List[str]) -> bool:
            for opt in opts:
                if profile.find(opt) is None:
                    return False
                if profile.find(opt).text != 'yes':
                    return False
            return True
        for profile in zpps:
            if not check_option(profile, [
                    'discard-ip-spoof', 
                    'discard-strict-source-routing',
                    'discard-loose-source-routing',
                    'discard-malformed-option',
                    'discard-overlapping-tcp-segment-mismatch',
                ]):
                self.add_cfg_finding(finding_id, finding_verification)
                return True
        return False

    def CFG_V01_051(self):
        '''
        Checks to ensure alerts are enabled by malicious files detected by WildFire.

        Ensures that a log forwarding profile is defined with a log type of wildfire and filters on (verdict neq benign)
        '''
        finding_id = 'CFG_V01_051'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(f".//entry/log-settings/profiles"))
        log_forwarding_profiles = [profile for profile in self.configuration.findall(".//log-settings/profiles/entry") if \
                                   profile.find('match-list/entry/log-type') is not None]
        for profile in log_forwarding_profiles:
            for match_type in profile.findall('match-list/entry'):
                if match_type.find('log-type') is None:
                    continue
                if match_type.find('filter') is None:
                    continue
                if match_type.find('log-type').text == 'wildfire' and match_type.find('filter').text == '(verdict neq benign)':
                    return False
        self.add_cfg_finding(finding_id, finding_verification)    
        return True
    
    def CFG_V01_052(self):
        '''
        Checks to esnure allow forwarding of decrypted content is allowed for wildfire.
        '''
        finding_id = 'CFG_V01_052'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(f".//vsys/entry[@name='{self.vsys}']/setting"))
        forward_decrypted_content = self.configuration.find(f".//vsys/entry[@name='{self.vsys}']/setting/ssl-decrypt/allow-forward-decrypted-content")
        if forward_decrypted_content is None:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        if forward_decrypted_content.text != 'yes':
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_053(self):
        '''
        Checks to ensure there is a rule configured in the security policy to handle DNS Sinkhole Traffic.  
        '''
        finding_id = 'CFG_V01_053'
        finding_verification = 'No Sinkhole Address Rule Found Configured In Rulebase'
        sinkhole_obj = ''.join([
                add_obj.attrib["name"] for add_obj in \
                self.configuration.findall(f".//entry[@name='{self.vsys}']/address/entry") if \
                add_obj.find(".//fqdn[.='sinkhole.paloaltonetworks.com']") is not None
            ])
        rule_destinations = [
                dst.text for dst in self.configuration.findall(".//security/rules/entry/destination/member") if \
                dst.text == sinkhole_obj or dst.text == 'sinkhole.paloaltonetworks.com'
            ]
        if len(rule_destinations) < 1:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_054(self):
        '''
        Checks to ensure accounts are not configured that would indicate to an attacker that the account has elevated priviledges.  
        '''
        finding_id = 'CFG_V01_054'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(f".//mgt-config/users"))
        bad_account_keywords = ['adm', 'admin', 'root', 'api']
        user_accounts = [account for account in self.configuration.findall(".//mgt-config/users/entry")]
        for acct in user_accounts:
            for keyword in bad_account_keywords:
                if keyword in acct.attrib["name"]:
                    self.add_cfg_finding(finding_id, finding_verification)
                    return True
        return False
    
    def CFG_V01_055(self):
        '''
        Checks to make sure that a backup peer address H2 Primary/Secondary addresses are configured if
        high-availability is enabled.
        '''
        finding_id = 'CFG_V01_055'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(f".//deviceconfig/high-availability"))
        high_availability_settings = self.configuration.find(".//deviceconfig/high-availability")
        if high_availability_settings is None:
            return False
        backup_peer_ip = high_availability_settings.find('group/peer-ip-backup')
        ha2_backup_ip = high_availability_settings.find('interface/ha2-backup/ip-address')
        if backup_peer_ip is None or ha2_backup_ip is None:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        ipv4_regex = r'^((25[0-5]|(2[0-4]|1\d|[1-9]|)\d)\.?\b){4}$'
        if re.match(ipv4_regex, backup_peer_ip.text) is None or re.match(ipv4_regex, ha2_backup_ip.text) is None:
            self.add_cfg_finding(finding_id, finding_verification)
            return True
        return False
    
    def CFG_V01_056(self):
        '''
        Checks to make sure that a link and path monitoring are used when configured for high-availability.  Only checks to make sure 
        one interface has been added for link monitoring and one path has been added for path monitoring at the moment.
        '''
        finding_id = 'CFG_V01_056'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(f".//deviceconfig/high-availability"))
        high_availability_settings = self.configuration.find(".//deviceconfig/high-availability")
        if high_availability_settings is None:
            return False
        path_monitoring_destination = self.configuration.find('.//path-monitoring/path-group/virtual-router/entry/destination-ip-group/entry/destination-ip/member')
        link_monitoring = self.configuration.find('.//link-monitoring/link-group/entry/interface/member')
        if path_monitoring_destination is None or link_monitoring is None:
            self.add_cfg_finding(finding_id, finding_verification)
            return True   
        return False

    def CFG_V01_073(self):
        '''
        Checks that every Antivirus profile's decoder entries (action/wildfire-action/mlav-action)
        are set to "reset-both" for all signature actions, including the WildFire inline ML action.
        Profiles identified as "alert only" by name (e.g. Alert-Only-AV) are intentionally excluded,
        since these are typically built for specific use cases that are not meant to block traffic.
        '''
        finding_id = 'CFG_V01_073'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//profiles/virus"))
        av_profiles = [profile for profile in self.configuration.findall(".//profiles/virus/entry")]
        required_action_tags = ['action', 'wildfire-action', 'mlav-action']
        for profile in av_profiles:
            if self._is_alert_only_profile(profile.attrib.get('name', '')):
                continue
            for decoder in profile.findall('decoder/entry'):
                for tag in required_action_tags:
                    action_element = decoder.find(tag)
                    if action_element is None or action_element.text != 'reset-both':
                        self.add_cfg_finding(finding_id, finding_verification)
                        return True
        return False

    def CFG_V01_075(self):
        '''
        Checks that every Antivirus profile has WildFire Inline ML Models enabled (mlav-policy-action
        set to "enable") rather than disabled or alert-only. Profiles identified as "alert only" by
        name are excluded.
        '''
        finding_id = 'CFG_V01_075'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//profiles/virus"))
        av_profiles = [profile for profile in self.configuration.findall(".//profiles/virus/entry")]
        for profile in av_profiles:
            if self._is_alert_only_profile(profile.attrib.get('name', '')):
                continue
            mlav_models = profile.findall('mlav-engine-filebased-enabled/entry')
            if len(mlav_models) < 1:
                self.add_cfg_finding(finding_id, finding_verification)
                return True
            for model in mlav_models:
                action = model.find('mlav-policy-action')
                if action is None or action.text != 'enable':
                    self.add_cfg_finding(finding_id, finding_verification)
                    return True
        return False

    def CFG_V01_076(self):
        '''
        Checks that every Anti-Spyware profile's critical/high/medium severity rules are configured
        with an action of "reset-both". Profiles identified as "alert only" by name are excluded.
        '''
        finding_id = 'CFG_V01_076'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//profiles/spyware"))
        spyware_profiles = [profile for profile in self.configuration.findall(".//profiles/spyware/entry")]
        target_severities = ['critical', 'high', 'medium']
        for profile in spyware_profiles:
            if self._is_alert_only_profile(profile.attrib.get('name', '')):
                continue
            for rule in profile.findall('rules/entry'):
                severities = [member.text for member in rule.findall('severity/member')]
                if not any(sev in target_severities for sev in severities):
                    continue
                action = self._profile_rule_action(rule.find('action'))
                if action != 'reset-both':
                    self.add_cfg_finding(finding_id, finding_verification)
                    return True
        return False

    def CFG_V01_077(self):
        '''
        Checks that every Anti-Spyware profile has Inline Cloud Analysis enabled (cloud-inline-analysis
        set to "yes") and that all inline cloud analysis models (mica-engine-spyware-enabled) have an
        action of "reset-both". Profiles identified as "alert only" by name are excluded.
        '''
        finding_id = 'CFG_V01_077'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//profiles/spyware"))
        spyware_profiles = [profile for profile in self.configuration.findall(".//profiles/spyware/entry")]
        for profile in spyware_profiles:
            if self._is_alert_only_profile(profile.attrib.get('name', '')):
                continue
            cloud_inline_analysis = profile.find('cloud-inline-analysis')
            if cloud_inline_analysis is None or cloud_inline_analysis.text != 'yes':
                self.add_cfg_finding(finding_id, finding_verification)
                return True
            inline_models = profile.findall('mica-engine-spyware-enabled/entry')
            if len(inline_models) < 1:
                self.add_cfg_finding(finding_id, finding_verification)
                return True
            for model in inline_models:
                action = model.find('inline-policy-action')
                if action is None or action.text != 'reset-both':
                    self.add_cfg_finding(finding_id, finding_verification)
                    return True
        return False

    def CFG_V01_078(self):
        '''
        Checks that every Anti-Spyware profile's DNS Security categories are all set to an action of
        "sinkhole". Profiles identified as "alert only" by name are excluded.
        '''
        finding_id = 'CFG_V01_078'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//profiles/spyware"))
        spyware_profiles = [profile for profile in self.configuration.findall(".//profiles/spyware/entry")]
        for profile in spyware_profiles:
            if self._is_alert_only_profile(profile.attrib.get('name', '')):
                continue
            dns_categories = profile.findall('botnet-domains/dns-security-categories/entry')
            if len(dns_categories) < 1:
                self.add_cfg_finding(finding_id, finding_verification)
                return True
            for category in dns_categories:
                action = category.find('action')
                if action is None or action.text != 'sinkhole':
                    self.add_cfg_finding(finding_id, finding_verification)
                    return True
        return False

    def CFG_V01_079(self):
        '''
        Checks that every Vulnerability Protection profile's critical/high/medium severity rules are
        configured with an action of "reset-both". Profiles identified as "alert only" by name are
        excluded.
        '''
        finding_id = 'CFG_V01_079'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//profiles/vulnerability"))
        vuln_profiles = [profile for profile in self.configuration.findall(".//profiles/vulnerability/entry")]
        target_severities = ['critical', 'high', 'medium']
        for profile in vuln_profiles:
            if self._is_alert_only_profile(profile.attrib.get('name', '')):
                continue
            for rule in profile.findall('rules/entry'):
                severities = [member.text for member in rule.findall('severity/member')]
                if not any(sev in target_severities for sev in severities):
                    continue
                action = self._profile_rule_action(rule.find('action'))
                if action != 'reset-both':
                    self.add_cfg_finding(finding_id, finding_verification)
                    return True
        return False

    def CFG_V01_080(self):
        '''
        Checks that every Vulnerability Protection profile has Inline Cloud Analysis enabled
        (cloud-inline-analysis set to "yes") and that all inline cloud analysis models
        (mica-engine-vulnerability-enabled) have an action of "reset-both". Profiles identified as
        "alert only" by name are excluded.
        '''
        finding_id = 'CFG_V01_080'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//profiles/vulnerability"))
        vuln_profiles = [profile for profile in self.configuration.findall(".//profiles/vulnerability/entry")]
        for profile in vuln_profiles:
            if self._is_alert_only_profile(profile.attrib.get('name', '')):
                continue
            cloud_inline_analysis = profile.find('cloud-inline-analysis')
            if cloud_inline_analysis is None or cloud_inline_analysis.text != 'yes':
                self.add_cfg_finding(finding_id, finding_verification)
                return True
            inline_models = profile.findall('mica-engine-vulnerability-enabled/entry')
            if len(inline_models) < 1:
                self.add_cfg_finding(finding_id, finding_verification)
                return True
            for model in inline_models:
                action = model.find('inline-policy-action')
                if action is None or action.text != 'reset-both':
                    self.add_cfg_finding(finding_id, finding_verification)
                    return True
        return False

    def CFG_V01_081(self):
        '''
        Checks that no URL Filtering profile has a category configured under "allow" (not logged).
        Any category requiring a permissive action should be set to "alert" instead, which is logged.
        Profiles identified as "alert only" by name are excluded, since those profiles are intentionally
        built to only alert on all categories.
        '''
        finding_id = 'CFG_V01_081'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//profiles/url-filtering"))
        url_profiles = [profile for profile in self.configuration.findall(".//profiles/url-filtering/entry")]
        for profile in url_profiles:
            if self._is_alert_only_profile(profile.attrib.get('name', '')):
                continue
            allowed_categories = [member.text for member in profile.findall('allow/member')]
            if len(allowed_categories) > 0:
                self.add_cfg_finding(finding_id, finding_verification)
                return True
        return False

    def CFG_V01_082(self):
        '''
        Checks that every URL Filtering profile has the "questionable" category set to "block" rather
        than a more permissive action. Profiles identified as "alert only" by name are excluded.
        '''
        finding_id = 'CFG_V01_082'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//profiles/url-filtering"))
        url_profiles = [profile for profile in self.configuration.findall(".//profiles/url-filtering/entry")]
        for profile in url_profiles:
            if self._is_alert_only_profile(profile.attrib.get('name', '')):
                continue
            blocked_categories = [member.text for member in profile.findall('block/member')]
            if 'questionable' not in blocked_categories:
                self.add_cfg_finding(finding_id, finding_verification)
                return True
        return False

    def CFG_V01_083(self):
        '''
        Checks that every WildFire Analysis profile has a rule configured that covers any
        application, any file type, and both directions (upload and download), ensuring all
        traffic is submitted for WildFire analysis. Profiles identified as "alert only" by name
        are excluded.

        Note: PAN-OS's newer "Inline Cloud Analysis" WildFire feature (Advanced WildFire license,
        PAN-OS 11.1+) is not checked here. Its underlying XML representation could not be confirmed
        against the current pan-os-codegen spec, terraform-provider-panos schema docs, or real
        sample configs available at the time this check was written, so it has been intentionally
        left out of scope rather than guessed at. Revisit if/when a PAN-OS 11.1+ sample config with
        this feature configured becomes available.
        '''
        finding_id = 'CFG_V01_083'
        finding_verification = PaloConfiguration._xml_to_string(self.configuration.find(".//profiles/wildfire-analysis"))
        wf_profiles = [profile for profile in self.configuration.findall(".//profiles/wildfire-analysis/entry")]
        for profile in wf_profiles:
            if self._is_alert_only_profile(profile.attrib.get('name', '')):
                continue
            covers_any_any_both = False
            for rule in profile.findall('rules/entry'):
                applications = [member.text for member in rule.findall('application/member')]
                file_types = [member.text for member in rule.findall('file-type/member')]
                direction = rule.find('direction')
                direction_text = direction.text if direction is not None else ''
                if 'any' in applications and 'any' in file_types and direction_text == 'both':
                    covers_any_any_both = True
                    break
            if not covers_any_any_both:
                self.add_cfg_finding(finding_id, finding_verification)
                return True
        return False

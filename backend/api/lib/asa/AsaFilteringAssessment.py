from api.lib.asa.AsaConfig import AsaConfig
import re, json, os

re_acl_interfaces = re.compile(r'ifc\s[\w\-\.]+')

class FilteringAssessment(AsaConfig):
    def __init__(self, filename, untrusted_interfaces=[], excluded_checks=[]):
        super().__init__(filename)
        self.filename = filename
        self.untrusted_interfaces = untrusted_interfaces
        self.excluded_checks = excluded_checks
        self.finding_data = self.get_finding_data()
        self.parsed_acls = self.parse_acls()
        self.excluded_checks = excluded_checks
        self.run_all_fil_checks()
        
    def run_all_fil_checks(self):
        methods = [getattr(self, name) for name in dir(self)]
        target_methods = [method for method in methods if callable(
            method) and method.__name__.startswith("FIL_V01") and method.__name__ not in self.excluded_checks]
        for method in target_methods:
            for rule in self.parsed_acls:
                method(rule)
        
    def get_finding_data(self):
        with open(os.path.join(os.path.dirname(__file__), 'finding_data', 'filtering.json'), 'r') as f:
            return json.load(f)
        
    def add_finding(self, finding_id: str, rule: dict)->None:
        '''Adds a finding to the findings dictionary, adds finding_id to rule.'''
        if finding_id not in self.findings:
            self.findings[finding_id] = []
        self.findings[finding_id].append((rule.get('acl_rule_id', ''), rule.get('acl_name', '')))
        self.set_max_severity(rule, self.finding_data[finding_id]["severity"][0])
        rule.setdefault('findings', []).append(finding_id)
        
    def set_max_severity(self, rule, severity):
        current_severity = rule.get("acl_severity", "None")[0].title()
        severity_ranking = {
            "C": "5",
            "H": "4",
            "M": "3",
            "L": "2",
            "B": "1",
            "N": "0",
        }
        if severity_ranking[severity] > severity_ranking[current_severity]:
            rule["acl_severity"] = severity
        
    def source_criteria_used(self, rule):
        users = rule.get("acl_users", "").lower()
        srcaddr = rule.get("acl_source_address", "").lower()
        if users:
            return True
        if srcaddr == 'any' or srcaddr == 'any4' or not srcaddr:
            return False
        return True
    
    def destination_criteria_used(self, rule):
        dst_addr = rule.get("acl_destination_address", "").lower()
        if not dst_addr or dst_addr == 'any' or dst_addr =='any4':
            return False
        return True
    
    def service_criteria_used(self, rule):
        service = rule.get("acl_destination_port", "").lower()
        if not service or service == 'any':
            return False
        return True

        
    def parse_advanced_and_extended_acl(self, acl, id):
        acl = acl.split()
        acl_name = acl[1]
        acl_type = acl[2]
        acl_action = acl[3]
        acl = acl[4:]
        
        ## RULE-ID
        if 'rule-id' in acl:
            acl_rule_id = acl[acl.index('rule-id')+1]
            del acl[acl.index('rule-id')+1]
            del acl[acl.index('rule-id')]
        else:
            acl_rule_id = id
            
        ## EVENT-LOG
        if 'event-log' in acl:
            acl_event_log = acl[acl.index('event-log')+1]
            del acl[acl.index('event-log')+1]
            del acl[acl.index('event-log')]
        else:
            acl_event_log = "n/a"
            
        ## LOG
        if 'log' in acl:
            acl_log = True
            del acl[acl.index('log')]
        else:
            acl_log = False
            
        ## INACTIVE
        if 'inactive' in acl:
            acl_active = False
        else:
            acl_active = True
        
        ## PROTOCOL
        if acl[0] == 'object-group' or acl[0] == 'object':
            acl_protocol = acl[1]
            acl = acl[2:]
        else:
            acl_protocol = acl[0]
            acl = acl[1:]
            
        ## SOURCE INTERFACE
        if acl[0] == 'ifc':
            acl_source_interface = acl[1]
            acl = acl[2:]
        else:
            acl_source_interface = "any"
        
        ## DESTINATION INTERFACE
        if 'ifc' in acl:
            acl_destination_interface = acl[acl.index('ifc')+1]
            del acl[acl.index('ifc')+1]
            del acl[acl.index('ifc')]
        else:
            acl_destination_interface = "any"
            
        ## SOURCE ADDRESS
        re_ip_add = re.compile(r'[\d]{1,3}\.[\d]{1,3}\.[\d]{1,3}\.[\d]{1,3}')
        if acl[0] == 'any':
            acl_source_address = "any"
            acl = acl[1:]
        elif acl[0] == 'any4':
            acl_source_address = "any4"
            acl = acl[1:]
        elif acl[0] == 'object' or acl[0] == 'object-group' or acl[0] == 'host':
            acl_source_address = acl[1]
            acl = acl[2:]
        elif re_ip_add.match(acl[0]) and re_ip_add.match(acl[1]):
            acl_source_address = ' '.join(acl[0:1])
            acl = acl[2:]
        else:
            raise Exception(f'No Source Address Found: {acl}')
        
        ## SOURCE PORT
        if acl[0] == 'eq':
            acl_source_port = acl[1]
            acl = acl[2:]
        elif acl[0] == 'range':
            acl_source_port = acl[1] + '-' + acl[2]
            acl = acl[3:]
        else:
            acl_source_port = 'any'
        

        ## DESTINATION ADDRESS
        if acl[0] == 'any':
            acl_destination_address = "any"
            acl = acl[1:]
        elif acl[0] == 'any4':
            acl_destination_address = "any4"
            acl = acl[1:]
        elif acl[0] == 'object' or acl[0] == 'object-group' or acl[0] == 'host':
            acl_destination_address = acl[1]
            acl = acl[2:]
        elif re_ip_add.match(acl[0]) and re_ip_add.match(acl[1]):
            acl_destination_address = ' '.join(acl[0:1])
            acl = acl[2:]
        else:
            raise Exception(f'No Destination Address Found: {acl}')
        
        ## DESTINATION PORT
        if len(acl) > 1:
            if acl[0] == 'eq':
                acl_destination_port = acl[1]
                acl = acl[2:]
            elif acl[0] == 'range':
                acl_destination_port = acl[1] + '-' + acl[2]
                acl = acl[3:]
            elif acl[0] == 'object-group' or acl[0] == 'object':
                acl_destination_port = acl[1]
                acl = acl[2:]
            else:
                acl_destination_port = 'any'
        else:
            acl_destination_port = 'any'
            
        return {
            'acl_name': acl_name,
            'acl_type': acl_type,
            'acl_protocol': acl_protocol,
            'acl_action': acl_action,
            'acl_source_interface': acl_source_interface,
            'acl_source_address': acl_source_address,
            'acl_source_port': acl_source_port,
            'acl_destination_interface': acl_destination_interface,
            'acl_destination_address': acl_destination_address,
            'acl_destination_port': acl_destination_port if acl_destination_port else 'any',
            'acl_rule_id': acl_rule_id,
            'acl_event_log': acl_event_log,
            'acl_severity': 'n/a',
            'acl_log': acl_log,
            'acl_active': acl_active
        }
        
    def parse_standard_acl(self, acl: re.Match, id ):
        acl_name = acl.group(1)
        acl_type = acl.group(2)
        acl_action = acl.group(3)
        acl_source_address = acl.group(4)
        if 'host ' in acl_source_address or 'object ' in acl_source_address or 'object-group ' in acl_source_address:
            acl_source_address = acl_source_address.split()[1]
        return {
            'acl_name': acl_name,
            'acl_type': acl_type,
            'acl_protocol': 'any',
            'acl_action': acl_action,
            'acl_source_interface': 'n/a',
            'acl_source_address': acl_source_address,
            'acl_source_port': 'any',
            'acl_destination_interface': 'n/a',
            'acl_destination_address': 'any',
            'acl_destination_port': 'any',
            'acl_rule_id': id,
            'acl_event_log': 'n/a',
            'acl_severity': 'n/a',
        }
        
    def parse_acls(self):
        parsed_acls = []
        remark = ''
        rule_id = 0
        current_acl = ''
        standard_acl_match = re.compile(r'access-list\s([\w\-\&\.]+)\s(standard)\s(deny|permit)\s(any|host [\d]{1,3}\.[\d]{1,3}\.[\d]{1,3}\.[\d]{1,3}|[\d]{1,3}\.[\d]{1,3}\.[\d]{1,3}\.[\d]{1,3}\s[\d]{1,3}\.[\d]{1,3}\.[\d]{1,3}\.[\d]{1,3}|[\d]{1,3}\.[\d]{1,3}\.[\d]{1,3}\.[\d]{1,3}|object\s[\w\-\.]+|object-group\s[\w\-\.]+)')
        for line in self.acls:
            line = line.text  # convert to string
            # Strip hit count annotations from 'show access-list' output
            # e.g. "(hitcnt=123) 0xabcdef01" appended at end of line
            line = re.sub(r'\s*\(hitcnt=\d+\)\s*0x[0-9a-fA-F]+', '', line).strip()
            # Strip 'line N' segment from 'show access-list' verbose format
            # e.g. "access-list NAME line 1 extended permit ..." -> "access-list NAME extended permit ..."
            line = re.sub(r'^(access-list\s+\S+)\s+line\s+\d+\s+', r'\1 ', line)
            if line.split()[1] != current_acl:
                current_acl = line.split()[1]
                rule_id = 0
            if line.split()[2] == 'remark':
                remark = line.split()[3]
                continue
            rule_id += 1
            if ' advanced ' in line or ' extended ' in line:
                parsed_acl = self.parse_advanced_and_extended_acl(line, rule_id)
                if remark:
                    parsed_acl['remark'] = remark
                    remark = ''
                parsed_acls.append(parsed_acl)
                continue
            m_standard = re.match(standard_acl_match, line)
            if m_standard:
                parsed_acl = self.parse_standard_acl(m_standard, rule_id)
                if remark:
                    parsed_acl['remark'] = remark
                    remark = ''
                if 'log' in line.split():
                    parsed_acl['acl_log'] = True
                else:
                    parsed_acl['acl_log'] = False
                if 'inactive' in line.split():
                    parsed_acl['acl_active'] = False
                else:
                    parsed_acl['acl_active'] = True
                parsed_acls.append(parsed_acl)
                continue
            if line.split()[2] != 'remark':
                print('---- ERROR OCCURRED PARSING THIS ACL - SKIPPING ------')
                print(line, '\n')
                continue
        return parsed_acls
    
    def FIL_V01_001(self, rule):
        '''Rule should not allow any source address.'''
        finding_id = 'FIL_V01_001'
        if rule.get('acl_source_address', 'any') == 'any' or rule.get('acl_source_address', 'any') == 'any4':
            self.add_finding(finding_id, rule)
    
    def FIL_V01_002(self, rule):
        '''Rule should not allow any destination address.'''
        finding_id = 'FIL_V01_002'
        if rule.get('acl_destination_address', 'any') == 'any' or rule.get('acl_destination_address', 'any') == 'any4':
            self.add_finding(finding_id, rule)
    
    def FIL_V01_003(self, rule):
        '''Rule should not allow any destination port.'''
        finding_id = 'FIL_V01_003'
        if rule.get('acl_destination_port', 'any') == 'any' or rule.get('acl_destination_port', 'any') == 'any4':
            self.add_finding(finding_id, rule)
    
    def FIL_V01_004(self, rule):
        '''Deny rule should have have the log flag enabled.'''
        finding_id = 'FIL_V01_004'
        if rule.get('acl_action') != 'deny' or rule.get('acl_action') != 'drop':
            return
        if not rule.get('acl_log', False):
            self.add_finding(finding_id, rule)
    
    def FIL_V01_005(self, rule):
        '''ACL Entry should have a description // remark'''
        finding_id = 'FIL_V01_005'
        if not rule.get('remark'):
            self.add_finding(finding_id, rule)
    
    def FIL_V01_006(self, rule):
        '''Firewall rules should not permit FTP'''
        finding_id = 'FIL_V01_006'
        destination_port = rule.get('acl_destination_port', '')
        re_ftp = r"(?<![\w])[Ff][Tt][Pp](?!=[\w])"
        if re.search(re_ftp, destination_port) or '21' in str(destination_port) or '20' in str(destination_port):
            if rule.get('acl_action') == 'permit' or rule.get('acl_action') == 'trust':
                self.add_finding(finding_id, rule)
    
    def FIL_V01_007(self, rule):
        '''Firewall rules should not permit Telnet'''
        finding_id = 'FIL_V01_007'
        destination_port = rule.get('acl_destination_port', '')
        re_telnet = r"(?<![\w])[Tt][Ee][Ll][Nn][Ee][Tt](?!=[\w])"
        if re.search(re_telnet, destination_port) or '23' in str(destination_port):
            if rule.get('acl_action') == 'permit' or rule.get('acl_action') == 'trust':
                self.add_finding(finding_id, rule)
                self.add_finding(finding_id, rule)
    
    def FIL_V01_008(self, rule):
        '''Firewall rules should not permit TFTP'''
        finding_id = 'FIL_V01_008'
        destination_port = rule.get('acl_destination_port', '')
        re_tftp = r"(?<![\w])[Tt][Ff][Tt][Pp](?!=[\w])"
        if re.search(re_tftp, destination_port) or '69' in str(destination_port):
            if rule.get('acl_action') == 'permit' or rule.get('acl_action') == 'trust':
                self.add_finding(finding_id, rule)
    
    def FIL_V01_009(self, rule):
        '''Rules should not permit any in two or more filtering categories.'''
        finding_id = 'FIL_V01_009'
        if rule.get('acl_action') == 'deny' or rule.get('acl_action') == 'drop':
            return
        source_criteria = self.source_criteria_used(rule)
        destination_criteria = self.destination_criteria_used(rule)
        service_criteria = self.service_criteria_used(rule)
        any_count = 0
        if not source_criteria:
            any_count += 1
        if not destination_criteria:
            any_count += 1
        if not service_criteria:
            any_count += 1
        if source_criteria + destination_criteria + service_criteria == 2:
            self.add_finding(finding_id, rule)
    
    def FIL_V01_010(self, rule):
        '''Rules should not permit any in three or more filtering categories.'''
        finding_id = 'FIL_V01_009'
        if rule.get('acl_action') == 'deny' or rule.get('acl_action') == 'drop':
            return
        source_criteria = self.source_criteria_used(rule)
        destination_criteria = self.destination_criteria_used(rule)
        service_criteria = self.service_criteria_used(rule)
        any_count = 0
        if not source_criteria:
            any_count += 1
        if not destination_criteria:
            any_count += 1
        if not service_criteria:
            any_count += 1
        if source_criteria + destination_criteria + service_criteria == 3:
            self.add_finding(finding_id, rule)
    
    def FIL_V01_011(self, rule):
        '''Advanced ACL should specify a source interface'''
        finding_id = 'FIL_V01_011'
        if rule.get('acl_type') == 'advanced':
            if not rule.get('acl_source_interface') or rule.get('acl_source_interface') == 'any':
                self.add_finding(finding_id, rule)
    
    def FIL_V01_012(self, rule):
        '''Advanced ACL should specify a destination interface'''
        finding_id = 'FIL_V01_012'
        if rule.get('acl_type') == 'advanced':
            if not rule.get('acl_destination_interface') or rule.get('acl_destination_interface') == 'any':
                self.add_finding(finding_id, rule)
    
    def FIL_V01_013(self, rule):
        '''Firewall policy hsould block QUIC.  NOT IMPLEMENTED'''
        finding_id = 'FIL_V01_013'
        pass
    
    def FIL_V01_014(self, rule):
        '''Filtering rule allows HTTP to a specified destination'''
        finding_id = 'FIL_V01_014'
        destination_port = rule.get('acl_destination_port', '')
        destination_address = rule.get('acl_destination_address', '')
        re_http = r'(?i)http(?!s)'
        if re.search(re_http, destination_port) or '80' in str(destination_port):
            if rule.get('acl_action') == 'permit' or rule.get('acl_action') == 'trust':
                if destination_address != 'any' and destination_address != 'any4':
                    self.add_finding(finding_id, rule)
            
    def FIL_V01_015(self, rule):
        '''Filtering rule is disabled'''
        finding_id = 'FIL_V01_015'
        if not rule.get('acl_active', True):
            self.add_finding(finding_id, rule)
            
    
    def FIL_V01_016(self, rule):
        '''Temporary rule configured'''
        finding_id = 'FIL_V01_016'
        name = rule.get('acl_name', '')
        description = rule.get('remark', '')
        re_test = r'\b(?:[-_]*temp(?:orary)?)\b'
        if re.search(re_test, name) or re.search(re_test, description):
            self.add_finding(finding_id, rule)
    
    def FIL_V01_017(self, rule):
        '''Firewall policy should restrict inbound RFC1918 traffic. NOT IMPLEMENTED'''
        finding_id = 'FIL_V01_017'
        pass
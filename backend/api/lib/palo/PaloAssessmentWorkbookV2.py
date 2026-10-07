import xlsxwriter
import os
import json

from api.lib.palo.PaloAuditSecurityPolicy import PaloAuditSecurityPolicy
from api.lib.palo.PaloAuditConfiguration import PaloAuditConfiguration
from api.lib.workbook.AssessmentWorkbook import AssessmentWorkbook

# from api.lib.fortinet.FortinetFilteringAssessment import FortinetFilteringAssessment
# from api.lib.fortinet.FortinetGlobalAssessment import FortinetGlobalAssessment

class PaloAssessmentWorkbookV2(AssessmentWorkbook):
    def __init__(self, filename):
        self.filename = os.path.abspath(os.path.join(os.path.dirname( __file__ ), 'output',filename))+'.xlsx'
        self.get_finding_data()
        self.wb = self.initialize_workbook()
        self.initialize_formatting()

    def get_finding_data(self):
        finding_data_dir = os.path.abspath(os.path.join(os.path.dirname( __file__ ), 'finding_data'))
        with open(os.path.join(finding_data_dir, 'configuration.json'), 'r') as f:
            self.configuration_finding_data = json.load(f)
        with open(os.path.join(finding_data_dir, 'filtering.json'), 'r') as f:
            self.filtering_finding_data = json.load(f)
        with open(os.path.join(finding_data_dir, 'decryption.json'), 'r') as f:
            self.decryption_finding_data = json.load(f)
                    

        
    def sort_summary_items_by_severity(self, finding_data, findings):
        critical, high, medium, low, bp = ([], [], [], [], [])
        for k, v in findings.items():
            if finding_data[k]['severity'].lower() == 'critical':
                critical.append((k, v))
            if finding_data[k]['severity'].lower() == 'high':
                high.append((k, v))
            if finding_data[k]['severity'].lower() == 'medium':
                medium.append((k, v))
            if finding_data[k]['severity'].lower() == 'low':
                low.append((k, v))
            if finding_data[k]['severity'].lower() == 'best practice':
                bp.append((k, v))
        return critical+high+medium+low+bp
    
    def get_max_severity(self, rule: dict) -> str:
        severitys = {
            'best practice': 0,
            'low': 1,
            'medium': 2,
            'high': 3,
            'critical': 4
        }
        max = 0
        current_max_sev = ''
        for finding in rule['findings']:
            sev = self.filtering_finding_data[finding]['severity']
            if severitys[sev] > max:
                max = severitys[sev]
                current_max_sev = sev

        match_val = current_max_sev.lower()
        if match_val == 'critical':
            return ('C', self.severity_critical_format)
        elif match_val == 'high':
            return ('H', self.severity_high_format)
        elif match_val == 'medium':
            return ('M', self.severity_medium_format)
        elif match_val == 'low':
            return ('L', self.severity_low_format)
        elif match_val == 'best practice':
            return ('B', self.severity_bp_format)
        return ('N', self.severity_none_format)
    
    def convert_finding_ids_to_titles(self, finding_data, findings):
        finding_titles = [finding_data[finding]['title']
                          for finding in findings]
        return ',\n'.join(finding_titles)
        
    def create_summary_worksheet(self, title, ws_name, finding_data, findings):
        ws = self.initialize_worksheet(ws_name)
        ws.set_tab_color("#0070C0")
        critical_findings, high_findings, medium_findings, low_findings, best_practice = self.finding_counts(finding_data, findings)

        ws.merge_range(0, 0, 0, 8, title, self.title_format)
        ws.set_row(0, 80)
        
        ## Adjust Column Widths
        ws.set_column('A:A', width=75)
        ws.set_column('B:B', width=10)
        ws.set_column('C:C', width=85)
        ws.set_column('D:E', width=20)
        ws.set_column('F:F', width=150)
        
        ## Write Summary Headers
        # ws.write(1, 0, "Executive Summary", self.header_format)
        ws.merge_range(1, 0, 1, 2, "Executive Summary", self.header_format)
        ws.write(1, 3, "Severity", self.header_format)
        ws.write(1, 4, "Count", self.header_format)
        ws.write(1, 5, "Summary", self.header_format)
        ws.merge_range(2, 0, 6, 2, self.summary_data["exec_summary"], self.severity_summary_format)
        
        ##Write Finding Headers
        ws.write(7, 0, "Finding", self.header_format)
        ws.write(7, 1, "Sev", self.header_format)
        ws.merge_range(7, 2, 7, 4, "Summary", self.header_format)
        ws.write(7, 5, "Recommendation", self.header_format)
        
        ## Write Finding Counts — COUNTIF formulas so counts stay live if sheet is edited
        ws.set_row(2, 90)
        ws.set_row(3, 90)
        ws.set_row(4, 90)
        ws.set_row(5, 90)
        ws.set_row(6, 90)
        ws.write(2, 3, 'Critical', self.severity_summary_format)
        ws.write_formula(2, 4, '=COUNTIF($B$9:$B$10000,"C")', self.severity_count_format, len(critical_findings))
        ws.write(2, 5, self.summary_data["critical_summary"], self.severity_summary_format)
        ws.write(3, 3, 'High', self.severity_summary_format)
        ws.write_formula(3, 4, '=COUNTIF($B$9:$B$10000,"H")', self.severity_count_format, len(high_findings))
        ws.write(3, 5, self.summary_data["high_summary"], self.severity_summary_format)
        ws.write(4, 3, 'Medium', self.severity_summary_format)
        ws.write_formula(4, 4, '=COUNTIF($B$9:$B$10000,"M")', self.severity_count_format, len(medium_findings))
        ws.write(4, 5, self.summary_data["medium_summary"], self.severity_summary_format)
        ws.write(5, 3, 'Low', self.severity_summary_format)
        ws.write_formula(5, 4, '=COUNTIF($B$9:$B$10000,"L")', self.severity_count_format, len(low_findings))
        ws.write(5, 5, self.summary_data["low_summary"], self.severity_summary_format)
        ws.write(6, 3, 'Best Practice', self.severity_summary_format)
        ws.write_formula(6, 4, '=COUNTIF($B$9:$B$10000,"B")', self.severity_count_format, len(best_practice))
        ws.write(6, 5, self.summary_data["bp_summary"], self.severity_summary_format)

        ## Conditional formatting on the Sev column so cell color updates when letter is edited
        self.apply_severity_conditional_format(ws, 'B9:B10000')
        
        ## Write Finding Data
        next_row = self.write_summary_finding_data(ws, finding_data, findings)

        ## Pre-populate 30 blank entry rows so full-row pastes land inside pre-formatted cells.
        ## Each blank row has the standard format applied to all columns and a Sev dropdown on col B.
        for r in range(next_row, next_row + 30):
            ws.write(r, 0, '', self.standard_format)
            ws.write(r, 1, '', self.standard_format)
            ws.merge_range(r, 2, r, 4, '', self.standard_format)
            ws.write(r, 5, '', self.standard_format)
            ws.set_row(r, 60)

        ## Add data validation on col B so severity can be selected from a dropdown
        ## and blank entry rows for manual additions
        ws.data_validation(8, 1, 10000, 1, {
            'validate': 'list',
            'source':   ['C', 'H', 'M', 'L', 'B'],
            'ignore_blank': True,
        })
        
    def add_filtering_complete_ruleset_as_reviewed(self, rules):
        ws = self.initialize_worksheet("Filtering Policy")
        ws.set_tab_color('#92CDDC')
        ws.merge_range(
            0, 0, 0, 14, "Filtering Ruleset As Reviewed", self.title_format)  # Title
        ws.set_row(0, 80)
        # Write Headers
        ws.write(1, 0, "Sev", self.header_format)
        ws.write(1, 1, "Name", self.header_format)
        ws.write(1, 2, "Findings", self.header_format)
        ws.write(1, 3, "Action", self.header_format)
        ws.write(1, 4, "Source Zones", self.header_format)
        ws.write(1, 5, "Destination Zones", self.header_format)
        ws.write(1, 6, "Source Addresses", self.header_format)
        ws.write(1, 7, "Source Users", self.header_format)
        ws.write(1, 8, "Destination Addresses", self.header_format)
        ws.write(1, 9, "Categories", self.header_format)
        ws.write(1, 10, "Services", self.header_format)
        ws.write(1, 11, "Applications", self.header_format)
        ws.write(1, 12, "Profile Settings", self.header_format)
        ws.write(1, 13, "Log Settings", self.header_format)
        ws.write(1, 14, "Description", self.header_format)

        # Set Column Widths
        ws.set_column('A:L', width=25)  # Default Width
        ws.set_column('A:A', width=5)   # Sev
        ws.set_column('B:B', width=35)  # Name
        ws.set_column('C:C', width=75)  # Findings
        ws.set_column('D:D', width=10)  # Action
        ws.set_column('E:F', width=25)  # Zones, Addresses, Users
        ws.set_column('G:I', width=35)  # Addresses, Users
        ws.set_column('J:J', width=15)  # Categories
        ws.set_column('K:K', width=15)  # Services
        ws.set_column('L:L', width=15)  # Applications
        ws.set_column('M:M', width=35)  # Profile Settings
        ws.set_column('N:N', width=25)  # Logging
        ws.set_column('O:O', width=70)  # Description

        current_row = 2
        for rule in rules:
            criticality, crit_format = self.get_max_severity(rule)
            ws.write(current_row, 0, criticality, crit_format)
            ws.write(current_row, 1, str(rule['name']), self.standard_format)
            ws.write(current_row, 2,
                     self.convert_finding_ids_to_titles(self.filtering_finding_data, rule['findings']), self.standard_format)
            ws.write(current_row, 3, str(rule['action']), self.standard_format)
            ws.write(current_row, 4, ',\n'.join(
                rule['src_zones']), self.standard_format)
            ws.write(current_row, 5, ',\n'.join(
                rule['dst_zones']), self.standard_format)
            ws.write(current_row, 6, ',\n'.join(
                rule['src_addresses']), self.standard_format)
            ws.write(current_row, 7, ',\n'.join(
                rule['src_users']), self.standard_format)
            ws.write(current_row, 8, ',\n'.join(
                rule['dst_addresses']), self.standard_format)
            ws.write(current_row, 9, ',\n'.join(
                rule['categories']), self.standard_format)
            ws.write(current_row, 10, ',\n'.join(
                rule['services']), self.standard_format)
            ws.write(current_row, 11, ',\n'.join(
                rule['application']), self.standard_format)
            ws.write(current_row, 12, ',\n'.join(
                rule['profile_setting']), self.standard_format)
            ws.write(current_row, 13, str(
                rule['log_setting'] or 'None'), self.standard_format)
            ws.write(current_row, 14, str(
                rule['description']), self.standard_format)
            current_row += 1
        self.apply_severity_conditional_format(ws, 'A3:A10000')

    def add_decryption_complete_ruleset_as_reviewed(self, rules):
        ws = self.initialize_worksheet("DEC Ruleset As Reviewed")
        ws.set_tab_color('#344DFB')
        ws.merge_range(
            0, 0, 0, 14, "Decryption Ruleset As Reviewed", self.title_format)  # Title
        ws.set_row(0, 80)
        # Write Headers
        ws.write(1, 0, "Sev", self.header_format)
        ws.write(1, 1, "Name", self.header_format)
        ws.write(1, 2, "Findings", self.header_format)
        ws.write(1, 3, "Action", self.header_format)
        ws.write(1, 4, "Source Zones", self.header_format)
        ws.write(1, 5, "Destination Zones", self.header_format)
        ws.write(1, 6, "Source Addresses", self.header_format)
        ws.write(1, 7, "Source Users", self.header_format)
        ws.write(1, 8, "Destination Addresses", self.header_format)
        ws.write(1, 9, "Categories", self.header_format)
        ws.write(1, 10, "Services", self.header_format)
        ws.write(1, 11, "Log Settings", self.header_format)
        ws.write(1, 12, "Description", self.header_format)

        # Set Column Widths
        ws.set_column('A:L', width=25)  # Default Width
        ws.set_column('A:A', width=5)   # Sev
        ws.set_column('B:B', width=35)  # Name
        ws.set_column('C:C', width=75)  # Findings
        ws.set_column('D:D', width=10)  # Action
        ws.set_column('E:F', width=25)  # Zones, Addresses, Users
        ws.set_column('G:I', width=35)  # Addresses, Users
        ws.set_column('J:J', width=15)  # Categories
        ws.set_column('K:K', width=15)  # Services
        ws.set_column('L:L', width=25)  # Logging
        ws.set_column('M:M', width=70)  # Description

        current_row = 2
        for rule in rules:
            criticality, crit_format = self.get_max_severity(rule)
            ws.write(current_row, 0, criticality, crit_format)
            ws.write(current_row, 1, str(rule['name']), self.standard_format)
            ws.write(current_row, 2,
                     self.convert_finding_ids_to_titles(self.filtering_finding_data, rule['findings']), self.standard_format)
            ws.write(current_row, 3, str(rule['action']), self.standard_format)
            ws.write(current_row, 4, ',\n'.join(
                rule['src_zones']), self.standard_format)
            ws.write(current_row, 5, ',\n'.join(
                rule['dst_zones']), self.standard_format)
            ws.write(current_row, 6, ',\n'.join(
                rule['src_addresses']), self.standard_format)
            ws.write(current_row, 7, ',\n'.join(
                rule['src_users']), self.standard_format)
            ws.write(current_row, 8, ',\n'.join(
                rule['dst_addresses']), self.standard_format)
            ws.write(current_row, 9, ',\n'.join(
                rule['categories']), self.standard_format)
            ws.write(current_row, 10, ',\n'.join(
                rule['services']), self.standard_format)
            ws.write(current_row, 11, str(
                rule['log_setting'] or None), self.standard_format)
            ws.write(current_row, 12, str(
                rule['description']), self.standard_format)
            current_row += 1
        self.apply_severity_conditional_format(ws, 'A3:A10000')
        
    def write_rule_criticality(self, ws: xlsxwriter.Workbook.worksheet_class, row: int, criticaliaty: str, column = 0):
        c = criticaliaty.lower()
        if c == 'n':
            ws.write(row, column, criticaliaty.upper(), self.severity_none_format)
        elif c == 'b':
            ws.write(row, column, criticaliaty.upper(), self.severity_bp_format)
        elif c == 'l':
            ws.write(row, column, criticaliaty.upper(), self.severity_low_format)
        elif c == 'm':
            ws.write(row, column, criticaliaty.upper(), self.severity_medium_format)
        elif c == 'h':
            ws.write(row, column, criticaliaty.upper(), self.severity_high_format)
        elif c == 'c':
            ws.write(row, column, criticaliaty.upper(), self.severity_critical_format)
                
    def create_fw_review_ws(self, title: str, ws_name: str, assessment: PaloAuditConfiguration):
        ws = self.initialize_worksheet(ws_name)
        ws.set_tab_color("#92CDDC")
        
        ## Write Header
        ws.merge_range(0, 0, 0, 8, title, self.title_format)
        ws.set_row(0, 80)
        
        ## Set Column Widths
        ws.set_column('A:A', width=15)
        ws.set_column('B:B', width=100)
        ws.set_column('C:C', width=25)
        ws.set_column('D:D', width=150)
        current_row = 1
        for item in assessment.sort_by_severity():
            id = item[0]
            findings = item[1]
            self.write_rule_criticality(ws, current_row, self.filtering_finding_data.get(id, {}).get('severity', 'N/A')[0])
            ws.merge_range(current_row, 1, current_row, 3, self.filtering_finding_data.get(id, {}).get('title', ''), cell_format=self.header_format)
            ws.set_row(current_row, 40)
            current_row +=1
            ## Headers
            ws.merge_range(current_row, 0, current_row, 1, 'NAME', self.secondary_header_format)
            ws.write(current_row, 2, 'STATUS', self.secondary_header_format)
            ws.write(current_row, 3, 'COMMENTS', self.secondary_header_format)
            current_row +=1
            for finding in findings:
                ws.merge_range(current_row, 0, current_row, 1, finding[0], self.standard_format)
                ws.write(current_row, 2, 'Not Reviewed', self.standard_format)
                ws.data_validation(current_row, 2, current_row, 2, {
                    'validate': 'list',
                    'source': ['Not Reviewed', 'In Progress', 'Complete', 'Accepted'],
                    'ignore_blank': True
                })
                ws.write(current_row, 2, 'Not Reviewed', self.standard_format)
                ws.write(current_row, 3, '', self.standard_format)
                current_row +=1

            current_row+=2
        self.apply_severity_conditional_format(ws, 'A2:A10000')
                
    def create_cfg_review_ws(self, title: str, ws_name: str, assessment: PaloAuditConfiguration):
        ws = self.initialize_worksheet(ws_name)
        ws.set_tab_color("#92CDDC")
        
        ## Write Header
        ws.merge_range(0, 0, 0, 8, title, self.title_format)
        ws.set_row(0, 80)
        
        ## Set Column Widths
        ws.set_column('A:A', width=15)
        ws.set_column('B:B', width=15)
        ws.set_column('C:C', width=100)
        ws.set_column('D:D', width=100)
        current_row = 1
        for item in assessment.sort_by_severity():
            id = item[0]
            self.write_rule_criticality(ws, current_row, self.configuration_finding_data.get(id, {}).get('severity', 'N/A')[0])
            ws.merge_range(current_row, 1, current_row, 3, self.configuration_finding_data.get(id, {}).get('title', ''), cell_format=self.header_format)
            ws.set_row(current_row, 40)
            current_row +=1
            ## Headers
            ws.merge_range(current_row, 0, current_row, 1, 'STATUS', self.secondary_header_format)
            ws.merge_range(current_row, 2, current_row, 3, 'COMMENTS', self.secondary_header_format)
            current_row +=1
 
            ws.merge_range(current_row, 0, current_row, 1, "Not Reviewed", self.standard_format)            
            ws.merge_range(current_row, 2, current_row, 3, "", self.standard_format)            
            ws.data_validation(current_row, 0, current_row, 1, {
                    'validate': 'list',
                    'source': ['Not Reviewed', 'In Progress', 'Complete', 'Accepted'],
                    'ignore_blank': True,
                    'input_title': 'Not Reviewed',
                })
            current_row+=3
        self.apply_severity_conditional_format(ws, 'A2:A10000')
    
    def create_duplicate_object_ws(self, title: str, ws_name: str, assessment: dict):
        ws = self.initialize_worksheet(ws_name)
        ws.set_tab_color("#92CDDC")
        
        ## Write Header
        ws.merge_range(0, 0, 0, 8, title, self.title_format)
        ws.set_row(0, 80)
        
        ## Set Column Widths
        ws.set_column('A:D', width=20)
        ws.set_column('F:I', width=20)

        current_row = 1
        if bool(assessment.get('fqdn', {})):
            ws.merge_range(current_row, 0, current_row, 8, 'Duplicate FQDN Objects', self.header_format)
            ws.set_row(current_row, 40)
            current_row +=1
            ws.merge_range(current_row, 0, current_row, 3, 'Duplicated Value', self.secondary_header_format)
            ws.merge_range(current_row, 4, current_row, 8, "Object Names Containing Duplicated Value", self.secondary_header_format)
            current_row +=1
        for k, v in assessment.get('fqdn', {}).items():
            ws.merge_range(current_row, 0, current_row, 3, k, self.standard_format)
            ws.merge_range(current_row, 4, current_row, 8, str(v), self.standard_format)
            ws.set_row(current_row, 40)
            current_row +=1
        if bool(assessment.get('fqdn', {})):
            current_row+=2
        if bool(assessment.get('ipmask', {})):
            ws.merge_range(current_row, 0, current_row, 8, 'Duplicate IPMASK Objects', self.header_format)
            ws.set_row(current_row, 40)     
            current_row +=1       
            ws.merge_range(current_row, 0, current_row, 3, 'Duplicated Value', self.secondary_header_format)
            ws.merge_range(current_row, 4, current_row, 8, "Object Names Containing Duplicated Value", self.secondary_header_format)
            current_row +=1
        for k, v in assessment.get('ipmask', {}).items():
            ws.merge_range(current_row, 0, current_row, 3, k, self.standard_format)
            ws.merge_range(current_row, 4, current_row, 8, str(v), self.standard_format)
            ws.set_row(current_row, 40)
            current_row +=1
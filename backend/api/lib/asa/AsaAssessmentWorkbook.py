from api.lib.workbook.AssessmentWorkbook import AssessmentWorkbook
from api.lib.asa.AsaGlobalAsessment import GlobalAssessment
from api.lib.asa.AsaFilteringAssessment import FilteringAssessment
import os


class AsaAssessmentWorkbook(AssessmentWorkbook):
    def __init__(self, filename):
        # Write to asa/output/ like other vendor workbooks, not the shared workbook/output/
        self.filename = os.path.abspath(os.path.join(os.path.dirname(__file__), 'output', filename)) + '.xlsx'
        self.wb = self.initialize_workbook()
        self.initialize_formatting()
        
    def write_header(self, ws, header):
        ws.merge_range(0, 0, 0, 8, header, self.title_format)
        ws.set_row(0, 80)
        
    def parse_findings(self, findings: list, finding_data: dict):
        return '\n'.join([finding_data[finding].get('title', '') for finding in findings])
        
    def create_summary_worksheet(self, title, ws_name, assessment: GlobalAssessment):
        ws = self.initialize_worksheet(ws_name)
        ws.set_tab_color("#0070C0")
        critical_findings, high_findings, medium_findings, low_findings, best_practice = self.finding_counts(assessment.finding_data, assessment.findings)
        
        ## Write Header
        ws.merge_range(0, 0, 0, 5, title, self.title_format)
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
        self.write_summary_finding_data(ws, assessment.finding_data, assessment.findings)
        
    def create_cfg_review_ws(self, title: str, ws_name: str, assessment: GlobalAssessment):
        ws = self.initialize_worksheet(ws_name)
        ws.set_tab_color("#92CDDC")
        
        ## Write Header
        ws.merge_range(0, 0, 0, 3, title, self.title_format)
        ws.set_row(0, 80)
        
        ## Set Column Widths
        ws.set_column('A:A', width=15)
        ws.set_column('B:B', width=15)
        ws.set_column('C:C', width=100)
        ws.set_column('D:D', width=100)
        current_row = 1
        for item in assessment.sort_by_severity(assessment.findings, assessment.finding_data):
            id = item[0]
            self.write_rule_criticality(ws, current_row, assessment.finding_data.get(id, {}).get('severity', 'N/A')[0])
            ws.merge_range(current_row, 1, current_row, 3, assessment.finding_data.get(id, {}).get('title', ''), cell_format=self.header_format)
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
            
    def create_fw_review_ws(self, title: str, ws_name: str, assessment: FilteringAssessment):
        ws = self.initialize_worksheet(ws_name)
        ws.set_tab_color("#92CDDC")
        
        ## Write Header
        ws.merge_range(0, 0, 0, 3, title, self.title_format)
        ws.set_row(0, 80)
        
        ## Set Column Widths
        ws.set_column('A:A', width=15)
        ws.set_column('B:B', width=100)
        ws.set_column('C:C', width=25)
        ws.set_column('D:D', width=150)
        current_row = 1
        for item in assessment.sort_by_severity(assessment.findings, assessment.finding_data):
            id = item[0]
            findings = item[1]
            self.write_rule_criticality(ws, current_row, assessment.finding_data.get(id, {}).get('severity', 'N/A')[0])
            ws.merge_range(current_row, 1, current_row, 3, assessment.finding_data.get(id, {}).get('title', ''), cell_format=self.header_format)
            ws.set_row(current_row, 40)
            current_row +=1
            ## Headers
            ws.write(current_row, 0, 'RULE ID', self.secondary_header_format)
            ws.write(current_row, 1, 'NAME', self.secondary_header_format)
            ws.write(current_row, 2, 'STATUS', self.secondary_header_format)
            ws.write(current_row, 3, 'COMMENTS', self.secondary_header_format)
            current_row +=1
            for finding in findings:
                ws.write(current_row, 0, finding[0], self.standard_format)
                ws.write(current_row, 1, finding[1], self.standard_format)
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
            
    def create_filtering_ruleset_ws(self, title: str, tabname:str, assessment:FilteringAssessment)->None:
        ws = self.initialize_worksheet(tabname)
        ws.set_tab_color("#92CDDC")
        
        ## Write Header
        ws.merge_range(0, 0, 0, 14, title, self.title_format)
        ws.set_row(0, 80)
        
        ## Adjust Columns
        ws.set_column('A:A', width=7)
        ws.set_column('B:B', width=12)
        ws.set_column('C:C', width=50)
        ws.set_column('D:D', width=12)
        ws.set_column('E:E', width=12)
        ws.set_column('F:F', width=22)
        ws.set_column('G:G', width=35)
        ws.set_column('H:H', width=50)
        ws.set_column('I:I', width=35)
        ws.set_column('J:J', width=35)
        ws.set_column('K:K', width=50)
        ws.set_column('L:L', width=35)
        ws.set_column('M:M', width=15)
        ws.set_column('N:N', width=50)
        ws.set_column('O:O', width=75)
        
        current_row = 1
        ws.write(current_row, 0, "SEV", self.header_format) #A
        ws.write(current_row, 1, "Rule-ID", self.header_format) #B
        ws.write(current_row, 2, "Name", self.header_format) #C
        ws.write(current_row, 3, "Type", self.header_format) #D
        ws.write(current_row, 4, "Protocol", self.header_format) #E
        ws.write(current_row, 5, "Action", self.header_format) #F
        ws.write(current_row, 6, "Source Interface", self.header_format) #G
        ws.write(current_row, 7, "Source Address", self.header_format) #H
        ws.write(current_row, 8, "Source Port", self.header_format) #I
        ws.write(current_row, 9, "Destination Interface", self.header_format) #J
        ws.write(current_row, 10, "Destination Address", self.header_format) #K
        ws.write(current_row, 11, "Destination Port", self.header_format) #L
        ws.write(current_row, 12, "Event-Log", self.header_format) #M
        ws.write(current_row, 13, "Remark", self.header_format) #N
        ws.write(current_row, 14, "GPS Comments", self.header_format) #O
        current_row += 1
        current_acl = ''
        for acl in assessment.parsed_acls:
            if current_acl != acl['acl_name']:
                ws.merge_range(current_row, 0, current_row, 14, acl['acl_name'], self.secondary_header_format)
                ws.set_row(current_row, 30) #default height)
                current_row += 1
                current_acl = acl['acl_name']
            self.write_rule_criticality(ws, current_row, acl['acl_severity'])
            ws.write(current_row, 1, acl['acl_rule_id'], self.standard_rule_format)
            ws.write(current_row, 2, acl['acl_name'], self.standard_rule_format)
            ws.write(current_row, 3, acl['acl_type'], self.standard_rule_format)
            ws.write(current_row, 4, acl['acl_protocol'], self.standard_rule_format)
            ws.write(current_row, 5, acl['acl_action'], self.standard_rule_format)
            ws.write(current_row, 6, acl['acl_source_interface'], self.standard_rule_format)
            ws.write(current_row, 7, acl['acl_source_address'], self.standard_rule_format)
            ws.write(current_row, 8, acl['acl_source_port'], self.standard_rule_format)
            ws.write(current_row, 9, acl['acl_destination_interface'], self.standard_rule_format)
            ws.write(current_row, 10, acl['acl_destination_address'], self.standard_rule_format)
            ws.write(current_row, 11, acl['acl_destination_port'], self.standard_rule_format)
            ws.write(current_row, 12, acl['acl_event_log'], self.standard_rule_format)
            ws.write(current_row, 13, acl.get('remark', ''), self.standard_rule_format)
            ws.write(current_row, 14, self.parse_findings(acl.get('findings', []), assessment.finding_data), self.standard_rule_format)
            ws.set_row(current_row, 30) #default height
            current_row += 1
        self.apply_severity_conditional_format(ws, 'A3:A10000')
            
    def create_duplicate_object_ws(self, title:str, tabname: str, duplicated_objects: dict, max_col=8):
        if not duplicated_objects.get('network', {}) and not duplicated_objects.get('service', {}):
            return ## No Duplicated Objects, No Reason To Make WS.
        
        ws = self.initialize_worksheet(tabname)
        ws.set_tab_color("#92CDDC")
        
        ## Write Header
        ws.merge_range(0, 0, 0, max_col, title, self.title_format)
        ws.set_row(0, 80)
        
        ## Adjust Columns
        ws.set_column('A:A', width=25)
        ws.set_column('B:B', width=25)
        ws.set_column('C:C', width=25)
        ws.set_column('D:D', width=25)
        ws.set_column('E:E', width=25)
        ws.set_column('F:F', width=25)
        ws.set_column('G:G', width=25)
        ws.set_column('H:H', width=25)
        
        current_row = 1
        for duplicate_type, values in duplicated_objects.items():
            if duplicate_type == 'network' and values:
                ws.merge_range(current_row, 0, current_row, max_col, 'Duplicated Objects',  self.secondary_header_format)
                ws.set_row(current_row, 40)
                for name, value in values.items():
                    current_row+=1
                    ws.merge_range(current_row, 0, current_row, 3, str(name), self.standard_format)
                    ws.merge_range(current_row, 4, current_row, max_col, str(value), self.standard_format)
                    ws.set_row(current_row, 40)
            if duplicate_type == 'service' and values:
                if current_row != 1: # move one if network was already written, else write to first line.
                    current_row += 1 
                ws.merge_range(current_row, 0, current_row, 3, 'Duplicated Objects',  self.secondary_header_format)
                ws.set_row(current_row, 40)
                for value in values:
                    current_row+=1
                    ws.merge_range(current_row, 0, current_row, 3, value, self.standard_format)
                    ws.merge_range(current_row, 4, current_row, max_col, value, self.standard_format)
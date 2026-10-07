import xlsxwriter
import os
import json
from api.lib.fortinet.FortinetFilteringAssessment import FortinetFilteringAssessment
from api.lib.fortinet.FortinetGlobalAssessment import FortinetGlobalAssessment
from api.lib.workbook.AssessmentWorkbook import AssessmentWorkbook

class FortinetAssessmentWorkbook(AssessmentWorkbook):
    def __init__(self, filename):
        self.filename = os.path.abspath(os.path.join(os.path.dirname( __file__ ), 'output',filename))+'.xlsx'
        self.get_finding_data()
        self.wb = self.initialize_workbook()
        self.initialize_formatting()

    def get_finding_data(self):
        finding_data_dir = os.path.abspath(os.path.join(os.path.dirname( __file__ ), 'finding_data'))
        for filename in os.listdir(finding_data_dir):
            f = os.path.join(finding_data_dir, filename)
            with open(f, 'r') as file:
                data = f.split("/")[-1][:-5]
                if data == "configuration":
                    self.configuration_finding_data = json.load(file)
                elif data == "filtering":
                    self.filtering_finding_data = json.load(file)
                elif data == "object":
                    self.object_finding_data = json.load(file)
                else:
                    continue
                    
    def create_summary_worksheet(self, title, ws_name, assessment: FortinetGlobalAssessment):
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

    def create_filtering_ruleset_worksheet(self, title, ws_name, ruleset):
        ws = self.initialize_worksheet(ws_name)
        ws.set_tab_color("#92CDDC")
        ws.freeze_panes(2, 0)
        ws.merge_range(0, 0, 0, 8, title, self.title_format)
        ws.set_row(0, 80)
        
        ## Set Column Widths
        ws.set_column('A:A', width=6)
        ws.set_column('C:C', width=40)
        ws.set_column('D:E', width=12)
        ws.set_column('F:K', width=30)
        ws.set_column('L:L', width=15)
        ws.set_column('N:N', width=30)
        ws.set_column('O:O', width=50)
        ws.set_column('P:P', width=100)
        
        ## Write Headers
        ws.write(1, 0, "Sev", self.header_format)
        ws.write(1, 1, "ID", self.header_format)
        ws.write(1, 2, "Rule", self.header_format)
        ws.write(1, 3, "Status", self.header_format)
        ws.write(1, 4, "Action", self.header_format)
        ws.write(1, 5, "Users", self.header_format)
        ws.write(1, 6, "Source Int", self.header_format)
        ws.write(1, 7, "Source Addr", self.header_format)
        ws.write(1, 8, "Destination Int", self.header_format)
        ws.write(1, 9, "Destination Addr", self.header_format)
        ws.write(1, 10, "Services", self.header_format)
        ws.write(1, 11, "Logging", self.header_format)
        ws.write(1, 12, "UTM", self.header_format)
        ws.write(1, 13, "UTM-Profiles", self.header_format)
        ws.write(1, 14, "Description", self.header_format)
        ws.write(1, 15, "GPS Comments", self.header_format)
        
        current_row = 2
        for k, v in ruleset.items():
            ws.set_row(current_row, 150)
            self.write_rule_criticality(ws, current_row, v.get("severity", "N"))
            ws.write(current_row, 1, k, self.standard_rule_format)
            ws.write(current_row, 2, v.get("name", ""), self.standard_rule_format)
            ws.write(current_row, 3, v.get("status", "disable"), self.standard_rule_format)
            ws.write(current_row, 4, v.get("action", ""), self.standard_rule_format)
            ws.write(current_row, 5, str(v.get("parsed_users", "any")), self.standard_rule_format)
            ws.write(current_row, 6, str(v.get("srcintf", "any")), self.standard_rule_format)
            ws.write(current_row, 7, str(v.get("srcaddr", "all")), self.standard_rule_format)
            ws.write(current_row, 8, str(v.get("dstintf", "any")), self.standard_rule_format)
            ws.write(current_row, 9, str(v.get("parsed_combined_dst", "all")), self.standard_rule_format)
            ws.write(current_row, 10, str(v.get("parsed_combined_services", "")), self.standard_rule_format)
            ws.write(current_row, 11, v.get("logtraffic", ""), self.standard_rule_format)
            ws.write(current_row, 12, v.get("utm-status", "disable"), self.standard_rule_format)
            ws.write(current_row, 13, v.get("utm-profiles", "None"), self.standard_rule_format)
            ws.write(current_row, 14, v.get("comments", ""), self.standard_rule_format)
            ws.write(current_row, 15, '\n'.join([f"{self.filtering_finding_data[finding]['title']}" for finding in v["findings"]]).strip(), self.standard_rule_format)
            current_row += 1
        self.apply_severity_conditional_format(ws, 'A3:A10000')
                
    def create_fw_review_ws(self, title: str, ws_name: str, assessment: FortinetFilteringAssessment):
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
        for item in assessment.sort_by_severity():
            id = item[0]
            findings = item[1]
            self.write_rule_criticality(ws, current_row, self.filtering_finding_data.get(id, {}).get('severity', 'N/A')[0])
            ws.merge_range(current_row, 1, current_row, 3, self.filtering_finding_data.get(id, {}).get('title', ''), cell_format=self.header_format)
            ws.set_row(current_row, 40)
            current_row +=1
            ## Headers
            ws.write(current_row, 0, 'RULE ID', self.secondary_header_format)
            ws.write(current_row, 1, 'NAME', self.secondary_header_format)
            ws.write(current_row, 2, 'STATUS', self.secondary_header_format)
            ws.write(current_row, 3, 'COMMENTS', self.secondary_header_format)
            current_row +=1
            for finding in findings:
                if assessment.firewall_rules.get(finding, ''):
                    ws.write(current_row, 0, finding, self.standard_format)
                    ws.write(current_row, 1, assessment.firewall_rules.get(finding, {}).get('name', ''), self.standard_format)
                    ws.write(current_row, 2, 'Not Reviewed', self.standard_format)
                    ws.data_validation(current_row, 2, current_row, 2, {
                        'validate': 'list',
                        'source': ['Not Reviewed', 'In Progress', 'Complete', 'Accepted'],
                        'ignore_blank': True
                    })
                    ws.write(current_row, 2, 'Not Reviewed', self.standard_format)
                    ws.write(current_row, 3, '', self.standard_format)
                    current_row +=1

                else:
                    ws.write(current_row, 0, 'N/A', self.standard_format)
                    ws.write(current_row, 1, finding, self.standard_format)
                    ws.write(current_row, 2, 'Not Reviewed', self.standard_format)
                    ws.data_validation(current_row, 2, current_row, 2, {
                        'validate': 'list',
                        'source': ['Not Reviewed', 'In Progress', 'Complete', 'Accepted'],
                        'ignore_blank': True,
                        'input_title': 'Not Reviewed',
                    })
                    ws.write(current_row, 3, '', self.standard_format)
                    current_row +=1
            current_row+=2
        self.apply_severity_conditional_format(ws, 'A2:A10000')
                
    def create_cfg_review_ws(self, title: str, ws_name: str, assessment: FortinetGlobalAssessment):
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
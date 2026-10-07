import xlsxwriter
import os
import json


class PaloAssessmentWorkbook():
    def __init__(self, findings, security_rules, decryption_rules, filename='Palo_Assessment_Workbook.xlsx'):
        self.filename = os.path.abspath(os.path.join(os.path.dirname( __file__ ), 'output',filename))+'.xlsx'
        self.finding_data = self.get_finding_data()
        self.wb = self.initialize_workbook()
        self.initialize_formatting()

        # Summaries
        self.create_summary_worksheet(
            "Configuration Findings Summary", "CFG Findings Summary", findings["configuration"])
        self.create_summary_worksheet(
            "Filtering Findings Summary", "FIL Findings Summary", findings["filtering"])
        self.create_summary_worksheet(
            "Decryption Findings Summary", "DEC Findings Summary", findings["decryption"])

        # Complete Rulesets
        self.add_filtering_complete_ruleset_as_reviewed(security_rules)
        self.add_decryption_complete_ruleset_as_reviewed(decryption_rules)

    def get_finding_data(self):
        finding_data_dir = os.path.abspath(os.path.join(os.path.dirname( __file__ ), 'finding_data'))
        #'/Users/zachary.cook/Desktop/dev/fw_assessment_tool/backend/api/lib/palo/finding_data/configuration/cfg_finding_data.json'
        with open(os.path.join(finding_data_dir, 'configuration', 'cfg_finding_data.json'), 'r') as f:
            configuration_finding_data = json.load(f)
        with open(os.path.join(finding_data_dir, 'decryption_policy', 'dec_finding_data.json'), 'r') as f:
            decryption_finding_data = json.load(f)
        with open(os.path.join(finding_data_dir, 'security_policy', 'fil_finding_data.json'), 'r') as f:
            filtering_finding_data = json.load(f)
        return {
            **configuration_finding_data,
            **filtering_finding_data,
            **decryption_finding_data,
        }

    def initialize_workbook(self) -> xlsxwriter.Workbook:
        wb = xlsxwriter.Workbook(filename=self.filename)
        wb.set_size(2500, 1600)
        return wb

    def initialize_worksheet(self, worksheet_name: str):
        ws = self.wb.add_worksheet(worksheet_name)
        ws.hide_gridlines(2)
        return ws

    def initialize_formatting(self):
        self.secondary_color = '#3C9EF9'
        self.dark_text_color = '#203764'
        self.primary_color = '#344DFB'
        self.crit_sev_color = 'red'
        self.high_sev_color = '#C00000'
        self.medium_sev_color = 'orange'
        self.low_sev_color = 'green'
        self.bp_sev_color = 'green'
        self.title_format = self.wb.add_format({
            'border': 0,
            'align': 'left',
            'valign': 'vcenter',
            'font_name': 'IBM Plex Sans',
            'font_size': '36',
            'font_color': self.dark_text_color,
        })
        self.title_format_bold = self.wb.add_format({
            'border': 0,
            'align': 'center',
            'valign': 'vcenter',
            'font_name': 'IBM Plex Sans',
            'font_size': '36',
            'font_color': self.dark_text_color,
            'bold': True,
            'italic': True,
        })
        self.header_format = self.wb.add_format({
            'border': 0,
            'align': 'left',
            'valign': 'vcenter',
            'font_name': 'IBM Plex Sans',
            'font_size': '16',
            'font_color': 'white',
            'bg_color': self.dark_text_color
        })
        self.standard_format = self.wb.add_format({
            'border': 0,
            'align': 'left',
            'valign': 'vcenter',
            'font_name': 'IBM Plex Sans',
            'font_size': '16',
            'num_format': '@',
            'bottom': 1,
            'right': 1,
            'text_wrap': 'wrap'
        })
        self.standard_align_top_format = self.wb.add_format({
            'border': 0,
            'align': 'left',
            'valign': 'top',
            'font_name': 'IBM Plex Sans',
            'font_size': '16',
            'num_format': '@',
            'bottom': 1,
            'right': 1,
            'text_wrap': 'wrap'
        })
        self.severity_summary_format = self.wb.add_format({
            'border': 0,
            'align': 'left',
            'valign': 'vcenter',
            'font_name': 'IBM Plex Sans',
            'font_size': '16',
            'num_format': '@',
            'bottom': 1,
            'right': 1,
            'text_wrap': 'wrap',
            'indent': 3,
        })
        self.severity_critical_format = self.wb.add_format({
            'border': 0,
            'align': 'center',
            'valign': 'vcenter',
            'font_name': 'IBM Plex Sans',
            'font_size': '16',
            'bold': True,
            'font_color': 'white',
            'num_format': '@',
            'bottom': 1,
            'right': 1,
            'text_wrap': 'wrap',
            'bg_color': self.crit_sev_color
        })
        self.severity_high_format = self.wb.add_format({
            'border': 0,
            'align': 'center',
            'valign': 'vcenter',
            'font_name': 'IBM Plex Sans',
            'font_size': '16',
            'bold': True,
            'font_color': 'white',
            'num_format': '@',
            'bottom': 1,
            'right': 1,
            'text_wrap': 'wrap',
            'bg_color': self.high_sev_color
        })
        self.severity_medium_format = self.wb.add_format({
            'border': 0,
            'align': 'center',
            'valign': 'vcenter',
            'font_name': 'IBM Plex Sans',
            'font_size': '16',
            'bold': True,
            'font_color': 'white',
            'num_format': '@',
            'bottom': 1,
            'right': 1,
            'text_wrap': 'wrap',
            'bg_color': self.medium_sev_color
        })
        self.severity_low_format = self.wb.add_format({
            'border': 0,
            'align': 'center',
            'valign': 'vcenter',
            'font_name': 'IBM Plex Sans',
            'font_size': '16',
            'bold': True,
            'font_color': 'white',
            'num_format': '@',
            'bottom': 1,
            'right': 1,
            'text_wrap': 'wrap',
            'bg_color': self.low_sev_color
        })
        self.severity_bp_format = self.wb.add_format({
            'border': 0,
            'align': 'center',
            'valign': 'vcenter',
            'font_name': 'IBM Plex Sans',
            'font_size': '16',
            'bold': True,
            'font_color': 'white',
            'num_format': '@',
            'bottom': 1,
            'right': 1,
            'text_wrap': 'wrap',
            'bg_color': self.bp_sev_color
        })
        self.severity_none_format = self.wb.add_format({
            'border': 0,
            'align': 'center',
            'valign': 'vcenter',
            'font_name': 'IBM Plex Sans',
            'font_size': '16',
            'bold': True,
            'font_color': 'white',
            'num_format': '@',
            'bottom': 1,
            'right': 1,
            'text_wrap': 'wrap',
            'bg_color': 'gray'
        })

    def save(self):
        self.wb.close()

    def delete(self):
        os.remove(self.filename)

    def add_configuration_findings(self, findings):
        for finding_id, finding_validation in findings.items():
            ws = self.initialize_worksheet(finding_id)
            self.write_finding_details_to_worksheet(ws, finding_id)
            self.create_cfg_finding_validation(ws, finding_validation)

    def add_filtering_findings(self, findings):
        for finding_id, finding_validation in findings.items():
            ws = self.initialize_worksheet(finding_id)
            self.write_finding_details_to_worksheet(ws, finding_id)
            self.create_filtering_finding_validation(ws, finding_validation)

    def create_title(self, ws, title: str):
        ws.merge_range(0, 0, 0, 8, title, self.title_format)
        ws.set_row(0, 80)

    def create_headers(self, ws):
        ws.write(1, 0, 'Sev', self.header_format)
        ws.write(1, 1, 'Rule-ID', self.header_format)
        ws.write(1, 2, 'Active', self.header_format)
        ws.write(1, 3, 'Action', self.header_format)
        ws.write(1, 4, 'Source', self.header_format)
        ws.write(1, 5, 'Destination', self.header_format)
        ws.write(1, 6, 'Ports', self.header_format)
        ws.write(1, 7, 'Logging', self.header_format)
        ws.write(1, 8, 'Description', self.header_format)
        ws.write(1, 9, 'UTM Profiles', self.header_format)
        ws.write(1, 10, 'Findings', self.header_format)
        ws.set_row(1, 25)

    def create_finding_severity(self, ws: xlsxwriter.Workbook.worksheet_class, severity):
        s = severity.lower()
        if s == 'critical':
            ws.merge_range(1, 0, 1, 8, 'Critical', self.severity_critical_format)
            ws.set_tab_color(self.crit_sev_color)
        elif s == 'high':
            ws.merge_range(1, 0, 1, 8, 'High', self.severity_high_format)
            ws.set_tab_color(self.high_sev_color)
        elif s == 'medium':
            ws.merge_range(1, 0, 1, 8, 'Medium', self.severity_medium_format)
            ws.set_tab_color(self.medium_sev_color)
        elif s == 'low':
            ws.merge_range(1, 0, 1, 8, 'Low', self.severity_low_format)
            ws.set_tab_color(self.low_sev_color)
        elif s == 'best practice':
            ws.merge_range(1, 0, 1, 8, 'Best Practice', self.severity_bp_format)
            ws.set_tab_color(self.bp_sev_color)

    def write_finding_details_to_worksheet(self, ws: xlsxwriter.Workbook.worksheet_class, id: str) -> None:
        self.set_finding_column_widths(ws)
        self.create_title(ws, self.finding_data[id]["title"])
        self.create_finding_severity(ws, self.finding_data[id]["severity"])
        self.create_finding_summary(ws, self.finding_data[id]["summary"])
        self.create_finding_recommendation(
            ws, self.finding_data[id]["recommendation"])

    def create_finding_summary(self, ws: xlsxwriter.Workbook.worksheet_class, summary: str):
        ws.merge_range(2, 0, 2, 5, "Summary", self.header_format)
        ws.merge_range(3, 0, 3, 5, summary, self.severity_summary_format)
        ws.set_row(3, 350)

    def create_finding_recommendation(self, ws: xlsxwriter.Workbook.worksheet_class, recommendation: str):
        ws.merge_range(2, 6, 2, 8, "Recommendation", self.header_format)
        ws.merge_range(3, 6, 3, 8, recommendation,
                       self.severity_summary_format)
        ws.set_row(3, 350)

    def create_cfg_finding_validation(self, ws: xlsxwriter.Workbook.worksheet_class, validation: str):
        ws.set_row(5, 400)
        ws.set_row(6, 400)
        ws.set_row(7, 400)
        ws.set_row(8, 400)
        ws.set_row(9, 400)
        ws.merge_range(4, 0, 4, 8, 'Configuration Validation',
                       self.header_format)
        ws.merge_range(5, 0, 9, 8, validation, self.standard_align_top_format)

    def create_filtering_finding_validation(self, ws: xlsxwriter.Workbook.worksheet_class, validation_data: list[object]):
        current_row = 4
        # Create Headers
        ws.merge_range(current_row, 0, current_row, 3,
                       'Rule Name', self.header_format)
        ws.merge_range(current_row, 4, current_row, 8,
                       'Configuration Validation', self.header_format)
        current_row += 1
        for rule in validation_data:
            ws.set_row(current_row, 40)
            ws.merge_range(current_row, 0, current_row, 3,
                           rule[0], self.standard_format)
            ws.merge_range(current_row, 4, current_row, 8,
                           rule[1], self.standard_format)
            current_row += 1

    def set_column_widths(self, ws):
        ws.set_column('A:A', width=5)
        ws.set_column('B:D', width=10)
        ws.set_column('E:G', width=45)
        ws.set_column('H:H', width=15)
        ws.set_column('I:I', width=45)
        ws.set_column('J:J', width=55)
        ws.set_column('K:K', width=70)

    def set_finding_column_widths(self, ws):
        ws.set_column('A:C', width=10)
        ws.set_column('D:F', width=45)
        ws.set_column('G:G', width=15)
        ws.set_column('H:H', width=45)
        ws.set_column('I:I', width=55)

    def write_rule_criticality(self, ws: xlsxwriter.Workbook.worksheet_class, row: int, criticaliaty: str):
        c = criticaliaty.lower()
        if c == 'n':
            ws.write(row, 0, criticaliaty.upper(), self.severity_none_format)
        elif c == 'best practice':
            ws.write(row, 0, criticaliaty.upper(), self.severity_bp_format)
        elif c == 'low':
            ws.write(row, 0, criticaliaty.upper(), self.severity_low_format)
        elif c == 'medium':
            ws.write(row, 0, criticaliaty.upper(), self.severity_medium_format)
        elif c == 'high':
            ws.write(row, 0, criticaliaty.upper(), self.severity_high_format)
        elif c == 'critical':
            ws.write(row, 0, criticaliaty.upper(), self.severity_critical_format)

    def create_policy_finding_headers(self, ws):
        ws.write(4, 0, 'Rule-ID', self.header_format)
        ws.write(4, 1, 'Active', self.header_format)
        ws.write(4, 2, 'Action', self.header_format)
        ws.write(4, 3, 'Source', self.header_format)
        ws.write(4, 4, 'Destination', self.header_format)
        ws.write(4, 5, 'Ports', self.header_format)
        ws.write(4, 6, 'Logging', self.header_format)
        ws.write(4, 7, 'Description', self.header_format)
        ws.set_row(1, 25)

    def create_summary_worksheet(self, title: str, sheetname: str, findings: list[str]) -> None:
        '''
        Given a list of finding IDs, creates a summary worksheet listnig out all of the finding id's,
        severity, and summary text.
        '''
        # Initialize Worksheet
        ws = self.initialize_worksheet(sheetname)
        ws.set_tab_color('#344DFB')
        # Write Title
        ws.merge_range(0, 0, 0, 3, title, self.title_format)
        ws.set_row(0, 80)
        # Set Column Widths
        ws.set_column('A:A', width=75)
        ws.set_column('B:B', width=25)
        ws.set_column('C:C', width=25)
        ws.set_column('D:D', width=150)
        # Write Critical Summary
        critical_summary = "This level indicates that the finding represents a severe vulnerability that could result in the complete compromise of the system or data. A critical finding should be addressed immediately and given the highest priority to remediate."
        high_summary = "This level indicates that the finding represents a significant vulnerability that could result in a major security breach or data loss. A high finding should also be addressed quickly, and remediation should be given high priority."
        medium_summary = "This level indicates that the finding represents a moderate vulnerability that could result in some security risk or data loss. A medium finding should be addressed in a timely manner, but remediation may not require immediate attention."
        low_summary = "This level indicates that the finding represents a minor vulnerability that could result in a limited security risk or data loss. A low finding should be addressed as resources permit, and remediation may not be a top priority."
        bp_summary = "This level does not represent a vulnerability, but rather an area where best practices should be implemented to ensure the system's security and data protection. Best practice findings are not urgent, but they should still be addressed to improve the overall security posture of the system."
        exec_summary = f"A firewall assessment is an appraisal of a firewall’s architecture fitness to support both its current intended functions as well as any changes in intended functions in the future.\n\nIt also identifies firewall security control strengths as well as weaknesses, to improve the existing firewall security posture.  Furthermore, the firewall review process is designed to enhance the overall security posture of a firewall by reviewing the firewall security policies, firewall rulebases, logs and monitoring, firewall self-protection capabilities, and administrative access to the firewall.\n\nGuidePoint Security identified a total of {len(findings)} items in the device configuration that GuidePoint feels needed to be improved.  Each item was placed into one of the five categorizations shown on the right."
        # Write Exec Summary Headers
        ws.write(1, 0, "Executive Summary", self.header_format)
        ws.write(1, 1, "Severity", self.header_format)
        ws.write(1, 2, "Count", self.header_format)
        ws.write(1, 3, "Summary", self.header_format)
        # Write Exec Summary
        ws.merge_range(2, 0, 6, 0, exec_summary, self.severity_summary_format)
        # Write Criticality Info
        finding_counts = {"critical": 0, "high": 0,
                          "medium": 0, "low": 0, "best practice": 0}
        # Write Headers
        ws.write(7, 0, "Finding", self.header_format)
        ws.write(7, 1, "Finding ID", self.header_format)
        ws.write(7, 2, "Severity", self.header_format)
        ws.write(7, 3, "Summary", self.header_format)
        # Write Findings
        current_row = 8
        for finding in findings:
            severity = self.finding_data[finding]["severity"].lower()
            finding_counts[severity] += 1
            ws.write(
                current_row, 0, self.finding_data[finding]["title"], self.severity_summary_format)
            ws.write(current_row, 1, finding, self.severity_summary_format)
            ws.write(current_row, 2, self.finding_data[finding]["severity"].title(
            ), self.severity_summary_format)
            ws.write(
                current_row, 3, self.finding_data[finding]["summary"], self.severity_summary_format)
            current_row += 1
        ws.set_row(2, 90)
        ws.set_row(3, 90)
        ws.set_row(4, 90)
        ws.set_row(5, 90)
        ws.set_row(6, 90)
        ws.write(2, 1, 'Critical', self.severity_summary_format)
        ws.write(2, 2, finding_counts["critical"],
                 self.severity_summary_format)
        ws.write(2, 3, critical_summary, self.severity_summary_format)
        ws.write(3, 1, 'High', self.severity_summary_format)
        ws.write(3, 2, finding_counts["high"], self.severity_summary_format)
        ws.write(3, 3, high_summary, self.severity_summary_format)
        ws.write(4, 1, 'Medium', self.severity_summary_format)
        ws.write(4, 2, finding_counts["medium"], self.severity_summary_format)
        ws.write(4, 3, medium_summary, self.severity_summary_format)
        ws.write(5, 1, 'Low', self.severity_summary_format)
        ws.write(5, 2, finding_counts["low"], self.severity_summary_format)
        ws.write(5, 3, low_summary, self.severity_summary_format)
        ws.write(6, 1, 'Best Practice', self.severity_summary_format)
        ws.write(6, 2, finding_counts["best practice"],
                 self.severity_summary_format)
        ws.write(6, 3, bp_summary, self.severity_summary_format)

    def add_filtering_complete_ruleset_as_reviewed(self, rules):
        ws = self.initialize_worksheet("FIL Ruleset As Reviewed")
        ws.set_tab_color('#344DFB')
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
                     self.convert_finding_ids_to_titles(rule['findings']), self.standard_format)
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
                     self.convert_finding_ids_to_titles(rule['findings']), self.standard_format)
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

    def convert_finding_ids_to_titles(self, findings):
        finding_titles = [self.finding_data[finding]['title']
                          for finding in findings]
        return ',\n'.join(finding_titles)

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
            sev = self.finding_data[finding]['severity']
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
            return ('BP', self.severity_bp_format)
        return ('N', self.severity_none_format)

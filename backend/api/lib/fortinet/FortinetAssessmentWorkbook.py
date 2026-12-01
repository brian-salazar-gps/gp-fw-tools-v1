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
        # Reusable "Data Caveats" registry (see create_data_caveats_ws) -
        # see PaloAssessmentWorkbookV2's identical field for the full
        # rationale.
        self._caveats = []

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

    # --- Full-redesign tabs (Top 10 Findings / In-Scope Inventory / combined
    # Configuration+Filtering finding-block tabs / combined Duplicate Objects /
    # Data Caveats), mirroring Palo Alto's PaloAssessmentWorkbookV2. Everything
    # above this point (create_summary_worksheet, create_filtering_ruleset_worksheet,
    # create_fw_review_ws, create_cfg_review_ws, create_duplicate_object_ws) is
    # now dead code - kept, not deleted, in case a future caller still needs the
    # old tab layout (same policy Palo's old methods follow).

    # Column headers/widths for the "Filtering Policy" ruleset-as-reviewed
    # sheet. Fortinet has no device-group/Panorama concept at all (every
    # rule gets patched with device_group = this firewall's own hostname -
    # see fortinet.py's _patch_standalone_rule_attribution - purely so the
    # shared Configuration/Filtering/Top-Findings tabs have a label to
    # show), so a "Device Group" column on Fortinet's OWN ruleset tab is
    # meaningless/redundant with "Applicable Firewalls" and has been
    # removed (2026-11-30, boss request). Kept for Palo/ASA, which have a
    # real device-group concept.
    FILTERING_RULE_COLUMNS = [
        ("Sev", 5), ("ID", 8), ("Name", 35), ("Status", 10), ("Action", 10),
        ("Users", 25), ("Source Int", 20), ("Source Addr", 30), ("Destination Int", 20),
        ("Destination Addr", 30), ("Services", 25), ("Logging", 12), ("UTM", 10),
        ("UTM Profiles", 40), ("Description", 50),
        ("Applicable Firewalls", 45),
    ]

    def _write_filtering_columns(self, ws):
        for i, (header, width) in enumerate(self.FILTERING_RULE_COLUMNS):
            ws.write(1, i, header, self.header_format)
            ws.set_column(i, i, width=width)

    def _write_filtering_rule_row(self, ws, current_row, rule_id, rule):
        self.write_rule_criticality(ws, current_row, rule.get("severity", "N")[0], 0)
        ws.write(current_row, 1, rule_id, self.standard_rule_format)
        ws.write(current_row, 2, rule.get("name", ""), self.standard_rule_format)
        ws.write(current_row, 3, rule.get("status", "disable"), self.standard_rule_format)
        ws.write(current_row, 4, rule.get("action", ""), self.standard_rule_format)
        ws.write(current_row, 5, str(rule.get("parsed_users", "any")), self.standard_rule_format)
        ws.write(current_row, 6, str(rule.get("srcintf", "any")), self.standard_rule_format)
        ws.write(current_row, 7, str(rule.get("srcaddr", "all")), self.standard_rule_format)
        ws.write(current_row, 8, str(rule.get("dstintf", "any")), self.standard_rule_format)
        ws.write(current_row, 9, str(rule.get("parsed_combined_dst", "all")), self.standard_rule_format)
        ws.write(current_row, 10, str(rule.get("parsed_combined_services", "")), self.standard_rule_format)
        ws.write(current_row, 11, rule.get("logtraffic", ""), self.standard_rule_format)
        ws.write(current_row, 12, rule.get("utm-status", "disable"), self.standard_rule_format)
        ws.write(current_row, 13, rule.get("utm-profiles", "None"), self.standard_rule_format)
        ws.write(current_row, 14, rule.get("comments", ""), self.standard_rule_format)
        ws.write(current_row, 15, ',\n'.join(rule.get('applicable_firewalls') or []), self.standard_rule_format)

    def add_filtering_complete_ruleset_as_reviewed(self, firewall_rules, ws_name="Filtering Policy"):
        '''
        "Filtering Policy" ruleset-as-reviewed sheet: every rule, in
        config order, with its Sev/Findings precomputed elsewhere (see
        FortinetFilteringAssessment.set_max_severity). Mirrors Palo's
        add_filtering_complete_ruleset_as_reviewed - single-firewall
        equivalent, no fleet-wide/device-group variant needed.

        firewall_rules: FortinetFilteringAssessment.firewall_rules dict
        ({rule_id: rule_dict}), each rule_dict already patched with
        device_group/applicable_firewalls (see fortinet.py) - device_group
        is only used by the shared cross-vendor tabs now, not rendered on
        this sheet (see FILTERING_RULE_COLUMNS comment above).

        ws_name: defaults to 'Filtering Policy' (every existing caller's
        behavior, unchanged) - the mixed-vendor combined batch workbook
        passes a vendor-prefixed name instead (e.g. 'Fortinet - Filtering
        Policy'), since this stays per-vendor rather than shared there.
        '''
        ws = self.initialize_worksheet(ws_name)
        ws.set_tab_color('#92CDDC')
        ws.freeze_panes(2, 0)
        ws.merge_range(0, 0, 0, 15, "Filtering Ruleset As Reviewed", self.title_format)
        ws.set_row(0, 80)
        self._write_filtering_columns(ws)

        current_row = 2
        for rule_id, rule in firewall_rules.items():
            self._write_filtering_rule_row(ws, current_row, rule_id, rule)
            current_row += 1
        self.apply_severity_conditional_format(ws, 'A3:A10000')

    def add_combined_filtering_ruleset(self, rules_by_hostname, ws_name="Fortinet - Filtering Policy"):
        '''
        Fleet-wide equivalent of add_filtering_complete_ruleset_as_reviewed:
        ONE "Filtering Policy"-style sheet covering every rule from every
        Fortinet firewall in a mixed-vendor combined batch, grouped by
        hostname (bold divider row per firewall) instead of one sheet per
        file. Mirrors PaloAssessmentWorkbookV2.add_combined_filtering_ruleset,
        grouping by hostname instead of device-group since Fortinet has no
        device-group concept (every rule's 'device_group' field is already
        patched to its own firewall's hostname - see fortinet.py's
        _patch_standalone_rule_attribution).

        rules_by_hostname: list of (hostname, firewall_rules_dict) tuples,
        one per Fortinet file in the batch - NOT a flat rule list, since
        Fortinet rule dicts are keyed by rule_id within each file and
        _write_filtering_rule_row needs that rule_id.
        '''
        ws = self.initialize_worksheet(ws_name)
        ws.set_tab_color('#92CDDC')
        ws.merge_range(0, 0, 0, 15, "Filtering Ruleset As Reviewed - All Fortinet Firewalls", self.title_format)
        ws.set_row(0, 80)
        self._write_filtering_columns(ws)

        current_row = 2
        for hostname, firewall_rules in rules_by_hostname:
            ws.merge_range(current_row, 0, current_row, 15,
                            f"Firewall: {hostname}  ({len(firewall_rules)} rule(s))", self.secondary_header_format)
            ws.set_row(current_row, 30)
            current_row += 1
            for rule_id, rule in firewall_rules.items():
                self._write_filtering_rule_row(ws, current_row, rule_id, rule)
                current_row += 1
        self.apply_severity_conditional_format(ws, 'A3:A10000')
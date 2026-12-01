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
        # Reusable "Data Caveats" registry (see create_data_caveats_ws) -
        # see PaloAssessmentWorkbookV2's identical field for the full
        # rationale.
        self._caveats = []
        
    def write_header(self, ws, header):
        ws.merge_range(0, 0, 0, 8, header, self.title_format)
        ws.set_row(0, 80)
        
    def parse_findings(self, findings: list, finding_data: dict):
        return '\n'.join([finding_data[finding].get('title', '') for finding in findings])

    # --- Full-redesign tabs (Top 10 Findings / In-Scope Inventory / combined
    # Configuration+Filtering finding-block tabs / combined Duplicate Objects /
    # Data Caveats), mirroring Palo Alto's PaloAssessmentWorkbookV2 (and
    # Fortinet's identically-named methods). Everything below this point in
    # the class (create_summary_worksheet, create_cfg_review_ws,
    # create_fw_review_ws, create_filtering_ruleset_ws,
    # create_duplicate_object_ws) is now dead code - kept, not deleted, in
    # case a future caller still needs the old tab layout.

    # Column headers/widths for the "Filtering Policy" ruleset-as-reviewed
    # sheet. ASA has no device-group/Panorama concept, but every rule IS
    # patched with device_group/applicable_firewalls/name (both the former
    # just this firewall's own hostname - see asa.py's
    # _patch_standalone_rule_attribution) so the layout stays in lockstep
    # with Palo's/Fortinet's.
    FILTERING_RULE_COLUMNS = [
        ("Sev", 5), ("Rule ID", 10), ("Name", 35), ("Type", 12), ("Protocol", 12),
        ("Action", 10), ("Source Int", 18), ("Source Addr", 30), ("Source Port", 15),
        ("Destination Int", 18), ("Destination Addr", 30), ("Destination Port", 15),
        ("Logging", 12), ("Active", 10), ("Remark", 40), ("Device Group", 25),
        ("Applicable Firewalls", 45),
    ]

    def _write_filtering_columns(self, ws):
        for i, (header, width) in enumerate(self.FILTERING_RULE_COLUMNS):
            ws.write(1, i, header, self.header_format)
            ws.set_column(i, i, width=width)

    def _write_filtering_rule_row(self, ws, current_row, rule):
        self.write_rule_criticality(ws, current_row, rule.get("acl_severity", "N/A")[0], 0)
        ws.write(current_row, 1, rule.get("acl_rule_id", ""), self.standard_rule_format)
        ws.write(current_row, 2, rule.get("acl_name", ""), self.standard_rule_format)
        ws.write(current_row, 3, rule.get("acl_type", ""), self.standard_rule_format)
        ws.write(current_row, 4, rule.get("acl_protocol", ""), self.standard_rule_format)
        ws.write(current_row, 5, rule.get("acl_action", ""), self.standard_rule_format)
        ws.write(current_row, 6, rule.get("acl_source_interface", "n/a"), self.standard_rule_format)
        ws.write(current_row, 7, rule.get("acl_source_address", ""), self.standard_rule_format)
        ws.write(current_row, 8, rule.get("acl_source_port", "any"), self.standard_rule_format)
        ws.write(current_row, 9, rule.get("acl_destination_interface", "n/a"), self.standard_rule_format)
        ws.write(current_row, 10, rule.get("acl_destination_address", ""), self.standard_rule_format)
        ws.write(current_row, 11, rule.get("acl_destination_port", "any"), self.standard_rule_format)
        ws.write(current_row, 12, 'Yes' if rule.get("acl_log") else 'No', self.standard_rule_format)
        ws.write(current_row, 13, 'Yes' if rule.get("acl_active", True) else 'No', self.standard_rule_format)
        ws.write(current_row, 14, rule.get("remark", ""), self.standard_rule_format)
        ws.write(current_row, 15, str(rule.get('device_group') or ''), self.standard_rule_format)
        ws.write(current_row, 16, ',\n'.join(rule.get('applicable_firewalls') or []), self.standard_rule_format)

    def add_filtering_complete_ruleset_as_reviewed(self, parsed_acls, ws_name="Filtering Policy"):
        '''
        "Filtering Policy" ruleset-as-reviewed sheet: every parsed ACL
        entry, in config order, with its Sev/Findings precomputed
        elsewhere (see FilteringAssessment.set_max_severity). Mirrors
        Palo's/Fortinet's add_filtering_complete_ruleset_as_reviewed -
        single-firewall equivalent, no fleet-wide/device-group variant
        needed.

        parsed_acls: FilteringAssessment.parsed_acls list, each rule dict
        already patched with device_group/applicable_firewalls/name (see
        asa.py).

        ws_name: defaults to 'Filtering Policy' (every existing caller's
        behavior, unchanged) - the mixed-vendor combined batch workbook
        passes a vendor-prefixed name instead (e.g. 'ASA - Filtering
        Policy'), since this stays per-vendor rather than shared there.
        '''
        ws = self.initialize_worksheet(ws_name)
        ws.set_tab_color('#92CDDC')
        ws.freeze_panes(2, 0)
        ws.merge_range(0, 0, 0, 16, "Filtering Ruleset As Reviewed", self.title_format)
        ws.set_row(0, 80)
        self._write_filtering_columns(ws)

        current_row = 2
        for rule in parsed_acls:
            self._write_filtering_rule_row(ws, current_row, rule)
            current_row += 1
        self.apply_severity_conditional_format(ws, 'A3:A10000')

    def add_combined_filtering_ruleset(self, rules, ws_name="ASA - Filtering Policy"):
        '''
        Fleet-wide equivalent of add_filtering_complete_ruleset_as_reviewed:
        ONE "Filtering Policy"-style sheet covering every ACL rule from
        every ASA firewall in a mixed-vendor combined batch, grouped by
        each rule's 'device_group' field (bold divider row per group) -
        mirrors PaloAssessmentWorkbookV2.add_combined_filtering_ruleset.
        ASA has no real device-group concept, but every rule's
        'device_group' is already patched to its own firewall's hostname
        (see asa.py's _patch_standalone_rule_attribution), so grouping by
        that field naturally groups by firewall here.

        rules: flat list of parsed_acls entries from every ASA file in
        the batch, each already patched with device_group/
        applicable_firewalls/name.
        '''
        ws = self.initialize_worksheet(ws_name)
        ws.set_tab_color('#92CDDC')
        ws.merge_range(0, 0, 0, 16, "Filtering Ruleset As Reviewed - All ASA Firewalls", self.title_format)
        ws.set_row(0, 80)
        self._write_filtering_columns(ws)

        groups = {}
        order = []
        for rule in rules:
            dg = rule.get('device_group') or '(none)'
            if dg not in groups:
                groups[dg] = []
                order.append(dg)
            groups[dg].append(rule)

        current_row = 2
        for dg in order:
            ws.merge_range(current_row, 0, current_row, 16,
                            f"Firewall: {dg}  ({len(groups[dg])} rule(s))", self.secondary_header_format)
            ws.set_row(current_row, 30)
            current_row += 1
            for rule in groups[dg]:
                self._write_filtering_rule_row(ws, current_row, rule)
                current_row += 1
        self.apply_severity_conditional_format(ws, 'A3:A10000')
        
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
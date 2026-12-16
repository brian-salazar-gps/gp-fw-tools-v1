import xlsxwriter
import os
import json

from api.lib.palo.PaloAuditSecurityPolicy import PaloAuditSecurityPolicy
from api.lib.palo.PaloAuditConfiguration import PaloAuditConfiguration
from api.lib.workbook.AssessmentWorkbook import AssessmentWorkbook

# from api.lib.fortinet.FortinetFilteringAssessment import FortinetFilteringAssessment
# from api.lib.fortinet.FortinetGlobalAssessment import FortinetGlobalAssessment

# Shared overview paragraphs for the sample-style Configuration/Filtering/
# Decryption tabs (create_combined_configuration_findings_ws /
# create_combined_rule_findings_ws). Originally written for the one-off
# Primo Brands combined-assessment script; promoted here as the standard
# text for every Palo Alto workbook (single-file AND batch) so every
# caller shows the same, vetted overview language instead of each caller
# re-writing (or forgetting to write) its own.
CFG_OVERVIEW_TEXT = (
    "A firewall policy outlines how firewalls should manage network traffic for specific IP addresses, "
    "protocols, applications, and content types in alignment with an organization's information security "
    "policies. This policy creation should follow a prior risk analysis, categorizing required traffic and "
    "specifying how it should be secured based on threat assessments, vulnerabilities, and available "
    "countermeasures. This policy, documented in the system security plan, should be regularly updated to "
    "adapt to evolving threats and changing network application requirements. It should also provide clear "
    "guidance on rule-set modifications.\n\nThe fundamental principle is to employ a \"deny by default\" "
    "approach, blocking all inbound and outbound traffic unless explicitly permitted by the policy, reducing "
    "the risk of attacks and minimizing network traffic, considering the dynamic nature of hosts, networks, "
    "and protocols. This approach is generally more secure than permitting all traffic not explicitly forbidden."
)
FILTERING_OVERVIEW_TEXT = CFG_OVERVIEW_TEXT
DECRYPTION_OVERVIEW_TEXT = (
    "Decryption policies determine which traffic the firewall decrypts for inspection versus which traffic is "
    "excluded from decryption. Because encrypted traffic can conceal malware, command-and-control activity, and "
    "data exfiltration, a decryption policy that is too narrow (or absent) leaves significant blind spots in "
    "threat prevention, URL filtering, and data loss prevention coverage.\n\nDecryption rules should be scoped "
    "as broadly as business, legal, and privacy requirements allow, with explicit, well-documented exclusions "
    "(e.g. regulated categories, pinned certificates) rather than broad, undocumented no-decrypt rules."
)

class PaloAssessmentWorkbookV2(AssessmentWorkbook):
    def __init__(self, filename):
        self.filename = os.path.abspath(os.path.join(os.path.dirname( __file__ ), 'output',filename))+'.xlsx'
        self.get_finding_data()
        self.wb = self.initialize_workbook()
        self.initialize_formatting()
        # Reusable "Data Caveats" registry (see create_data_caveats_ws): every
        # call to _write_comment_and_log appends one entry here, so a single
        # dedicated tab can list every per-cell data-gap/caveat comment in
        # the workbook in one hard-to-miss place, instead of relying on the
        # reader to notice and hover each individual cell comment.
        self._caveats = []

    def get_finding_data(self):
        finding_data_dir = os.path.abspath(os.path.join(os.path.dirname( __file__ ), 'finding_data'))
        with open(os.path.join(finding_data_dir, 'configuration.json'), 'r') as f:
            self.configuration_finding_data = json.load(f)
        with open(os.path.join(finding_data_dir, 'filtering.json'), 'r') as f:
            self.filtering_finding_data = json.load(f)
        with open(os.path.join(finding_data_dir, 'decryption.json'), 'r') as f:
            self.decryption_finding_data = json.load(f)
                    

        
    def sort_summary_items_by_severity(self, finding_data, findings):
        flat = []
        for _, rows in self.group_findings_by_severity(finding_data, findings):
            flat.extend(rows)
        return flat

    def group_findings_by_severity(self, finding_data, findings):
        '''
        Like sort_summary_items_by_severity, but preserves each severity
        tier as its own (tier_label, [(finding_id, value), ...]) group
        instead of flattening everything into one list - used wherever a
        sheet needs to know where one severity tier ends and the next
        begins, e.g. to insert a collapsible-group divider row or a
        "Jump To Finding" index grouped by severity (see
        _write_finding_jump_index). Only non-empty tiers are returned,
        in Critical -> High -> Medium -> Low -> Best Practice order.
        '''
        tiers = [('Critical', []), ('High', []), ('Medium', []), ('Low', []), ('Best Practice', [])]
        tier_index = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'best practice': 4}
        for k, v in findings.items():
            idx = tier_index.get(finding_data[k]['severity'].lower())
            if idx is not None:
                tiers[idx][1].append((k, v))
        return [(label, rows) for label, rows in tiers if rows]

    def _set_row_outline(self, ws, row, height, level=0):
        '''
        Thin wrapper around xlsxwriter's set_row that tags a row with a
        collapsible-group outline level (used by the Configuration/
        Filtering/Decryption combined sheets so an entire severity tier's
        finding blocks can be collapsed/expanded at once via Excel's
        native row-grouping +/- controls) without changing its height
        when level is 0 - set_row's options dict isn't additive across
        calls (each call replaces the row's stored height/level/etc as a
        whole), so height and level must always be set together in the
        same call rather than in two separate set_row calls on the same
        row.
        '''
        if level:
            ws.set_row(row, height, None, {'level': level})
        else:
            ws.set_row(row, height)

    def _finding_block_row_count(self, rows):
        '''
        Total sheet rows a per-finding block will occupy once written:
        _write_finding_block_header's fixed 5 rows (severity title bar +
        SUMMARY label + SUMMARY text + RECOMMENDATION label +
        RECOMMENDATION text) + 1 table-column-header row + one row per
        attribution/name row + 2 trailing spacer rows. Used to precompute
        each finding's target row BEFORE anything is written, so the
        "Jump To Finding" index (written first, higher up the sheet) can
        link forward to content that doesn't exist yet. Must stay in sync
        with _write_finding_block_header and the per-finding writing
        loops in create_combined_configuration_findings_ws /
        create_combined_rule_findings_ws.
        '''
        return 5 + 1 + len(rows) + 2

    def _write_finding_jump_index(self, ws, grouped_tiers, finding_data, last_col, start_row, finding_row_map):
        '''
        Writes a compact, severity-grouped "Jump To Finding" index just
        below a sheet's overview/severity-count block: one tier-label row
        per non-empty severity tier, then one hyperlinked row per finding
        in that tier linking to that finding's own block further down the
        same sheet (via an Excel-internal hyperlink) - lets a reviewer
        confirm every finding a sheet's severity counts claim to have
        without scrolling past every block to find them, and jump
        straight to any one of them.

        grouped_tiers: group_findings_by_severity's return value.
        finding_row_map: {finding_id: target_row} - the 0-indexed row
        each finding's own severity title bar will be written at (see
        _finding_block_row_count), already computed by the caller before
        this method or the real blocks are written.

        Returns the next free row after the index.
        '''
        sheet_name = ws.get_name()
        tier_format_map = {
            'Critical': self.severity_critical_format,
            'High': self.severity_high_format,
            'Medium': self.severity_medium_format,
            'Low': self.severity_low_format,
            'Best Practice': self.severity_bp_format,
        }
        hyperlink_format = self.wb.add_format({
            'border': 0, 'align': 'left', 'valign': 'vcenter',
            'font_name': 'IBM Plex Sans', 'font_size': '14',
            'font_color': 'blue', 'underline': True,
            'bottom': 1, 'right': 1, 'indent': 1, 'text_wrap': 'wrap',
        })

        current_row = start_row
        ws.merge_range(current_row, 0, current_row, last_col,
                        'Jump To Finding (click any row below to go straight to that finding)',
                        self.header_format)
        self._set_row_outline(ws, current_row, 40)
        current_row += 1

        for tier_label, rows in grouped_tiers:
            ws.merge_range(current_row, 0, current_row, last_col,
                            f'{tier_label} ({len(rows)})',
                            tier_format_map.get(tier_label, self.secondary_header_format))
            current_row += 1
            for finding_id, _ in rows:
                title = finding_data[finding_id]['title']
                target_row = finding_row_map[finding_id]
                ws.merge_range(current_row, 0, current_row, last_col, title, self.standard_format)
                ws.write_url(current_row, 0, f"internal:'{sheet_name}'!A{target_row + 1}",
                             hyperlink_format, string=title)
                self._set_row_outline(ws, current_row, 30)
                current_row += 1

        current_row += 1  # spacer row between the index and the first finding block
        return current_row

    def _jump_index_row_count(self, grouped_tiers):
        '''
        Total sheet rows _write_finding_jump_index will occupy once
        written for the given tiers: 1 "Jump To Finding" header row + 1
        tier-label row per non-empty tier + 1 row per finding across all
        tiers + 1 trailing spacer row. Used the same way as
        _finding_block_row_count - to precompute row positions before
        anything is actually written. Must stay in sync with
        _write_finding_jump_index.
        '''
        return 1 + len(grouped_tiers) + sum(len(rows) for _, rows in grouped_tiers) + 1

    
    def get_max_severity(self, rule: dict, finding_data: dict = None) -> str:
        if finding_data is None:
            finding_data = self.filtering_finding_data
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
            sev = finding_data[finding]['severity']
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
        
    def write_combined_summary_finding_data(self, ws, finding_data, aggregated_findings, current_row=8):
        '''
        Same row-writing logic as write_summary_finding_data, plus a 7th
        column ("Device Groups / Firewalls Affected") listing, per finding,
        every device-group this finding was observed in and which firewalls
        sit under that device-group - one line per device-group, so a
        finding shared across many device-groups fans out visibly rather
        than being collapsed into an undifferentiated firewall list.
        '''
        sorted_findings = self.sort_summary_items_by_severity(finding_data, aggregated_findings)
        for finding_id, attributions in sorted_findings:
            sev = finding_data[finding_id]["severity"]
            ws.write(current_row, 0, finding_data[finding_id]["title"], self.standard_format)
            self.write_rule_criticality(ws, current_row, sev[0], 1)
            ws.merge_range(current_row, 2, current_row, 4, finding_data[finding_id]["summary"], self.standard_format)
            ws.write(current_row, 5, finding_data[finding_id]["recommendation"], self.standard_format)
            lines = []
            for a in attributions:
                dg = a.get('device_group') or '(none)'
                fws = a.get('firewalls') or []
                lines.append(f"{dg}: {', '.join(fws)}" if fws else dg)
            ws.write(current_row, 6, '\n'.join(lines), self.standard_format)
            ws.set_row(current_row, 400)
            current_row += 1
        return current_row

    def create_combined_summary_worksheet(self, title, ws_name, finding_data, aggregated_findings):
        '''
        Fleet-wide equivalent of create_summary_worksheet: ONE summary sheet
        (used for Configuration/Filtering/Decryption) covering every finding
        across all firewalls/device-groups in the combined workbook, with an
        added "Device Groups / Firewalls Affected" column so a finding
        shared by many device-groups (and the firewalls under each) is
        called out explicitly instead of being split into separate
        per-firewall tabs.

        aggregated_findings: {finding_id: [{"device_group": str,
        "firewalls": [str, ...]}, ...]} — build with
        build_aggregated_findings() below from a list of per-unit
        (device_group, firewalls, findings_dict) tuples.
        '''
        ws = self.initialize_worksheet(ws_name)
        ws.set_tab_color("#0070C0")
        critical_findings, high_findings, medium_findings, low_findings, best_practice = self.finding_counts(finding_data, aggregated_findings)

        ws.merge_range(0, 0, 0, 9, title, self.title_format)
        ws.set_row(0, 80)

        ws.set_column('A:A', width=75)
        ws.set_column('B:B', width=10)
        ws.set_column('C:C', width=70)
        ws.set_column('D:E', width=20)
        ws.set_column('F:F', width=110)
        ws.set_column('G:G', width=90)

        ws.merge_range(1, 0, 1, 2, "Executive Summary", self.header_format)
        ws.write(1, 3, "Severity", self.header_format)
        ws.write(1, 4, "Count", self.header_format)
        ws.write(1, 5, "Summary", self.header_format)
        ws.write(1, 6, "", self.header_format)
        ws.merge_range(2, 0, 6, 2, self.summary_data["exec_summary"], self.severity_summary_format)

        ws.write(7, 0, "Finding", self.header_format)
        ws.write(7, 1, "Sev", self.header_format)
        ws.merge_range(7, 2, 7, 4, "Summary", self.header_format)
        ws.write(7, 5, "Recommendation", self.header_format)
        ws.write(7, 6, "Device Groups / Firewalls Affected", self.header_format)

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

        self.apply_severity_conditional_format(ws, 'B9:B10000')

        next_row = self.write_combined_summary_finding_data(ws, finding_data, aggregated_findings)

        for r in range(next_row, next_row + 30):
            ws.write(r, 0, '', self.standard_format)
            ws.write(r, 1, '', self.standard_format)
            ws.merge_range(r, 2, r, 4, '', self.standard_format)
            ws.write(r, 5, '', self.standard_format)
            ws.write(r, 6, '', self.standard_format)
            ws.set_row(r, 60)

        ws.data_validation(8, 1, 10000, 1, {
            'validate': 'list',
            'source':   ['C', 'H', 'M', 'L', 'B'],
            'ignore_blank': True,
        })

    @staticmethod
    def build_aggregated_cfg_findings(units):
        '''
        Aggregator for CONFIGURATION findings (not rule-based, so there's no
        per-rule device_group/applicable_firewalls to read directly).

        units: list of (device_group, firewalls, findings_dict) tuples, one
        per device-group/firewall-group in the batch — findings_dict is
        whatever PaloAuditConfiguration.cfg_findings already produced for
        that unit (only its key set, i.e. the finding IDs, is used here).
        device_group should be each unit's OWN device-group (template-stack
        scope — see PaloPanoramaSplitter.find_direct_device_group_for_serial
        for the directly-managed-Panorama batch, where config scope is a
        firewall's direct device-group, not the full rule-inheritance
        subtree used for filtering/decryption).

        Returns {finding_id: [{"device_group": dg, "firewalls": [...]},
        ...]} suitable for create_combined_summary_worksheet, with one
        entry per device-group that triggered that finding (not
        per-firewall) — so a template-config finding shared by every
        firewall under one device-group shows up as a single line listing
        that device-group's full firewall roster, rather than N duplicate
        per-firewall rows.

        De-duplicates by (finding_id, device_group): when several
        firewalls share the same direct device-group (e.g. a device-group
        with many standalone members, not just an HA pair), each firewall
        contributes its own 'units' tuple carrying the SAME full sibling
        roster and the SAME template-derived findings — without
        de-duplication this would otherwise repeat one identical row per
        member firewall instead of a single line for that device-group.
        '''
        # finding_id -> device_group -> set(firewalls) (merged across every
        # unit tuple naming that device_group, in case rosters ever differ)
        by_finding_dg: dict = {}
        order: dict = {}  # finding_id -> [device_group, ...] in first-seen order
        for device_group, firewalls, findings_dict in units:
            for finding_id in findings_dict.keys():
                dg_map = by_finding_dg.setdefault(finding_id, {})
                if device_group not in dg_map:
                    dg_map[device_group] = set()
                    order.setdefault(finding_id, []).append(device_group)
                dg_map[device_group].update(firewalls or [])

        aggregated = {}
        for finding_id, dg_map in by_finding_dg.items():
            aggregated[finding_id] = [
                {'device_group': dg, 'firewalls': sorted(dg_map[dg])}
                for dg in order[finding_id]
            ]
        return aggregated

    @staticmethod
    def build_aggregated_rule_findings(rules):
        '''
        Aggregator for FILTERING/DECRYPTION findings, built directly from a
        combined rule list (the same list fed to add_combined_filtering_ruleset
        / add_combined_decryption_ruleset) rather than per-unit tuples —
        each rule already carries its own 'device_group' (from the loc=
        attribute / device-group split) and 'applicable_firewalls' (every
        firewall in that device-group's subtree), which is the precise,
        rule-level version of the same device-group/firewall attribution
        build_aggregated_cfg_findings approximates at the per-unit level.

        A finding triggered by rules in several different device-groups
        naturally fans out to one line per device-group (deduplicated, with
        each device-group's applicable_firewalls union merged across every
        rule in that group that triggered the finding) - this is the
        mechanism satisfying "if shared device groups, likely covers more
        than a pair of firewalls" for security-policy findings.
        '''
        # finding_id -> device_group -> set(firewalls)
        by_finding_dg: dict = {}
        for rule in rules:
            dg = rule.get('device_group') or '(none)'
            fws = rule.get('applicable_firewalls') or []
            for finding_id in rule.get('findings') or []:
                dg_map = by_finding_dg.setdefault(finding_id, {})
                dg_map.setdefault(dg, set()).update(fws)

        aggregated = {}
        for finding_id, dg_map in by_finding_dg.items():
            aggregated[finding_id] = [
                {'device_group': dg, 'firewalls': sorted(fws)}
                for dg, fws in dg_map.items()
            ]
        return aggregated

    @staticmethod
    def build_aggregated_rule_findings_by_name(rules):
        '''
        Aggregator for the sample-style ("FW_ASSESSMENT_Workbook_Sample.xlsx")
        Filtering/Decryption finding-block worksheets: unlike
        build_aggregated_rule_findings (which fans a finding out to one line
        PER DEVICE GROUP), the boss's sample lists ONE ROW PER RULE NAME per
        finding, with a single comma-separated AFFECTED DEVICE(S) list - so
        this groups by (finding_id, rule name) instead, merging device
        groups + firewalls from every rule sharing that exact name that
        triggered that finding (the same named rule commonly recurs across
        many device-groups/firewall-pairs, e.g. "ANY-Outbound").

        Returns {finding_id: [{"name": rule_name, "device_groups": [...],
        "firewalls": [...]}, ...]}, rows ordered by first appearance.
        '''
        # finding_id -> rule_name -> {'device_groups': set, 'firewalls': set}
        by_finding_name: dict = {}
        order: dict = {}  # finding_id -> [rule_name, ...] in first-seen order
        for rule in rules:
            dg = rule.get('device_group') or '(none)'
            fws = rule.get('applicable_firewalls') or []
            name = rule.get('name', '')
            for finding_id in rule.get('findings') or []:
                name_map = by_finding_name.setdefault(finding_id, {})
                if name not in name_map:
                    name_map[name] = {'device_groups': set(), 'firewalls': set()}
                    order.setdefault(finding_id, []).append(name)
                name_map[name]['device_groups'].add(dg)
                name_map[name]['firewalls'].update(fws)

        aggregated = {}
        for finding_id, name_map in by_finding_name.items():
            aggregated[finding_id] = [
                {
                    'name': name,
                    'device_groups': sorted(name_map[name]['device_groups']),
                    'firewalls': sorted(name_map[name]['firewalls']),
                }
                for name in order[finding_id]
            ]
        return aggregated

    @staticmethod
    def _summarize_finding_attribution(aggregated):
        '''
        Normalizes build_aggregated_cfg_findings'/build_aggregated_rule_findings's
        shape ({'device_group': str, 'firewalls': [...]}) and
        build_aggregated_rule_findings_by_name's shape
        ({'name': str, 'device_groups': [...], 'firewalls': [...]}) into a
        single (metric_count, device_groups, firewalls) tuple so a finding
        from any of these three aggregators can be ranked/displayed the
        same way:
          - metric_count: number of rows this finding occupies in its
            source worksheet (one row per device-group for config/
            device-group-fanned findings, one row per distinct rule NAME
            for name-fanned filtering/decryption findings) - used as the
            tiebreaker ("breadth of impact") when ranking findings of
            equal severity against each other.
          - device_groups / firewalls: deduplicated, sorted union across
            every attribution entry for this finding.
        '''
        device_groups = set()
        firewalls = set()
        for entry in aggregated:
            if 'device_groups' in entry:
                device_groups.update(entry.get('device_groups') or [])
            elif entry.get('device_group'):
                device_groups.add(entry['device_group'])
            firewalls.update(entry.get('firewalls') or [])
        return len(aggregated), sorted(device_groups), sorted(firewalls)

    def build_top_findings(self, sections, top_n=10, extra_candidates=None):
        '''
        Fleet-wide "Top N Findings" ranking - reusable by any future Palo
        Alto combined-assessment build (not specific to any one client).
        Ranks every finding that fired anywhere in the assessment by
        severity first (Critical > High > Medium > Low > Best Practice),
        then by breadth of impact (see _summarize_finding_attribution) as
        a tiebreaker within a severity tier - matching how a reviewer
        would naturally prioritize remediation (most severe, then most
        pervasive).

        sections: list of (source_label, finding_data, aggregated) tuples,
        one per sheet, e.g.:
            [('Configuration', wb.configuration_finding_data, cfg_aggregated),
             ('Filtering', wb.filtering_finding_data, filtering_aggregated),
             ('Decryption', wb.decryption_finding_data, decryption_aggregated)]
        finding_data is the usual {finding_id: {title, severity, summary,
        recommendation}} dict loaded from finding_data/*.json; aggregated
        is build_aggregated_cfg_findings'/build_aggregated_rule_findings'/
        build_aggregated_rule_findings_by_name's return value for that
        sheet (a {finding_id: [attribution, ...]} dict).

        extra_candidates: optional list of pre-built finding dicts to fold
        into the ranking alongside `sections`, already shaped exactly like
        this method's own output rows ({source, finding_id, title,
        severity, summary, recommendation, metric_count, device_groups,
        firewalls}) - for finding sources that don't fit the
        finding_data/aggregated shape (e.g. PAN-OS CVE/EOL findings from
        PanOsVulnerabilityLookup.build_software_top_finding_candidates(),
        which are per-CVE/per-train rather than per-(device-group or rule
        name)). Lets any future non-standard finding source compete for a
        Top N slot without this method needing to know its internals.

        Returns the top_n list of dicts: {source, finding_id, title,
        severity, summary, recommendation, metric_count, device_groups,
        firewalls}, ordered most-to-least severe/impactful.
        '''
        severity_rank = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'best practice': 4}
        ranked = []
        for source_label, finding_data, aggregated in sections:
            for finding_id, attributions in aggregated.items():
                metric_count, device_groups, firewalls = self._summarize_finding_attribution(attributions)
                fd = finding_data[finding_id]
                ranked.append({
                    'source': source_label,
                    'finding_id': finding_id,
                    'title': fd['title'],
                    'severity': fd['severity'],
                    'summary': fd['summary'],
                    'recommendation': fd['recommendation'],
                    'metric_count': metric_count,
                    'device_groups': device_groups,
                    'firewalls': firewalls,
                })
        ranked.extend(extra_candidates or [])
        ranked.sort(key=lambda f: (severity_rank.get(f['severity'].lower(), 99), -f['metric_count']))
        return ranked[:top_n]

    def create_top_findings_ws(self, ranked_findings, ws_name='Top 10 Findings', title=None):
        '''
        Reusable "Top N Findings" worksheet - one block per finding (same
        severity-title / SUMMARY / RECOMMENDATION layout used by the
        Configuration/Filtering/Decryption sheets' per-finding blocks, so
        readers see a familiar format), ranked #1 (most severe/impactful)
        to #N, with an extra IMPACT block showing which sheet it came
        from and how many rows/device-groups/firewalls it affects.

        ranked_findings: build_top_findings' return value (already ranked
        and sliced to the desired top N) - this method just renders it.
        '''
        ws = self.initialize_worksheet(ws_name)
        ws.set_tab_color('#C00000')
        last_col = 4

        # Local title format: identical to the shared title_format but with a
        # right border on the merge's rightmost cell, so the header box's
        # right edge is continuous with the bordered intro-paragraph row
        # directly below it (which uses standard_format's right/bottom
        # border) instead of showing a gap at the top-right corner (E1).
        title_format_bordered = self.wb.add_format({
            'border': 0,
            'align': 'left',
            'valign': 'vcenter',
            'font_name': 'IBM Plex Sans',
            'font_size': 36,
            'font_color': self.dark_text_color,
            'right': 1,
        })

        title = title or f"Top {len(ranked_findings)} Findings"
        ws.merge_range(0, 0, 0, last_col, title, title_format_bordered)
        ws.set_row(0, 80)
        ws.merge_range(
            1, 0, 1, last_col,
            "Findings below are ranked by severity first, then by breadth of impact "
            "(number of affected rules/device-groups) as a tiebreaker within each severity "
            "tier. Every finding should still be independently validated by an analyst before "
            "being presented as final - see each source sheet's own STATUS column.\n\n"
            "Note on AFFECTED ROWS: this count matches how the finding is tallied on its own "
            "source sheet, which differs by source - Configuration counts one row per "
            "device group; Filtering/Decryption count one row per distinct rule NAME (a rule "
            "redeployed with the same name across multiple device groups counts once here, "
            "even though the full Filtering/Decryption Policy sheet lists it once per "
            "deployment); Software counts one row per distinct CVE or per EOL-flagged PAN-OS "
            "train. The FIREWALLS list below always shows every individual firewall affected, "
            "regardless of how AFFECTED ROWS is counted.",
            self.standard_format)
        ws.set_row(1, 110)

        ws.set_column('A:A', width=22)
        ws.set_column('B:B', width=50)
        ws.set_column('C:C', width=20)
        ws.set_column('D:D', width=20)
        ws.set_column('E:E', width=60)

        current_row = 3
        for rank, f in enumerate(ranked_findings, start=1):
            self.write_rule_criticality(ws, current_row, f['severity'][0], 0)
            ws.merge_range(current_row, 1, current_row, last_col,
                            f"#{rank}  {f['title']}", self.header_format)
            ws.set_row(current_row, 40)
            current_row += 1

            ws.write(current_row, 0, 'SOURCE', self.secondary_header_format)
            ws.write(current_row, 1, f['source'], self.standard_format)
            ws.write(current_row, 2, 'AFFECTED ROWS', self.secondary_header_format)
            ws.merge_range(current_row, 3, current_row, 4, f['metric_count'], self.standard_format)
            current_row += 1

            device_groups = f['device_groups']
            if device_groups:
                ws.write(current_row, 0, 'DEVICE GROUPS', self.secondary_header_format)
                ws.merge_range(current_row, 1, current_row, last_col,
                                self._format_name_list(device_groups),
                                self.standard_format)
                ws.set_row(current_row, self._list_cell_row_height(len(device_groups)))
                current_row += 1

            firewalls = f['firewalls']
            ws.write(current_row, 0, 'FIREWALLS', self.secondary_header_format)
            ws.merge_range(current_row, 1, current_row, last_col,
                            self._format_name_list(firewalls),
                            self.standard_format)
            ws.set_row(current_row, self._list_cell_row_height(len(firewalls)))
            current_row += 1

            ws.merge_range(current_row, 0, current_row, last_col, 'SUMMARY', self.secondary_header_format)
            current_row += 1
            ws.merge_range(current_row, 0, current_row, last_col, f['summary'], self.standard_format)
            ws.set_row(current_row, self._wrapped_text_row_height(f['summary'], width_chars=172, min_height=150))
            current_row += 1

            ws.merge_range(current_row, 0, current_row, last_col, 'RECOMMENDATION', self.secondary_header_format)
            current_row += 1
            ws.merge_range(current_row, 0, current_row, last_col, f['recommendation'], self.standard_format)
            ws.set_row(current_row, self._wrapped_text_row_height(f['recommendation'], width_chars=172, min_height=150))
            current_row += 1

            current_row += 2  # 2 blank spacer rows between findings

        self.apply_severity_conditional_format(ws, 'A4:A10000')

    def _write_finding_block_header(self, ws, finding_id, finding_data, last_col, level=0):
        '''
        Shared SUMMARY/RECOMMENDATION block-header writer for the
        sample-style Configuration/Filtering/Decryption worksheets: a
        severity-colored title row, then a SUMMARY row + paragraph, then a
        RECOMMENDATION row + paragraph. Returns the next free row.

        level: optional Excel row-outline level (1-7) applied to every
        row this method writes, so the whole block can be collapsed/
        expanded as a unit along with the rest of its severity tier - see
        _set_row_outline. 0 (default) leaves rows ungrouped, matching the
        original behavior for any caller that doesn't pass it.
        '''
        current_row = self._combined_block_row
        sev = finding_data[finding_id]['severity']
        self.write_rule_criticality(ws, current_row, sev[0], 0)
        ws.merge_range(current_row, 1, current_row, last_col, finding_data[finding_id]['title'], self.header_format)
        self._set_row_outline(ws, current_row, 40, level)
        current_row += 1

        ws.merge_range(current_row, 0, current_row, last_col, 'SUMMARY', self.secondary_header_format)
        self._set_row_outline(ws, current_row, None, level)
        current_row += 1
        ws.merge_range(current_row, 0, current_row, last_col, finding_data[finding_id]['summary'], self.standard_format)
        self._set_row_outline(ws, current_row, 150, level)
        current_row += 1

        ws.merge_range(current_row, 0, current_row, last_col, 'RECOMMENDATION', self.secondary_header_format)
        self._set_row_outline(ws, current_row, None, level)
        current_row += 1
        ws.merge_range(current_row, 0, current_row, last_col, finding_data[finding_id]['recommendation'], self.standard_format)
        self._set_row_outline(ws, current_row, 150, level)
        current_row += 1
        return current_row

    def _write_overview_block(self, ws, title, overview_text, finding_data, findings_or_aggregated, last_col):
        '''
        Shared title/overview/severity-count header block for the
        sample-style Configuration/Filtering/Decryption worksheets (mirrors
        the top of FW_ASSESSMENT_Workbook_Sample.xlsx's Configuration/
        Filtering sheets). Returns the next free row.
        '''
        ws.merge_range(0, 0, 0, last_col, title, self.title_format)
        ws.set_row(0, 80)
        ws.merge_range(1, 0, 1, last_col, 'Overview', self.header_format)
        ws.merge_range(2, 0, 2, last_col, overview_text, self.standard_format)
        ws.set_row(2, 200)

        critical, high, medium, low, bp = self.finding_counts(finding_data, findings_or_aggregated)
        ws.write(3, 0, 'Count', self.secondary_header_format)
        ws.write(3, 1, 'Severity', self.secondary_header_format)
        ws.merge_range(3, 2, 3, last_col, 'Summary Of Severity', self.secondary_header_format)
        counts_and_text = [
            (len(critical), 'Critical', self.summary_data['critical_summary'], self.severity_critical_format),
            (len(high), 'High', self.summary_data['high_summary'], self.severity_high_format),
            (len(medium), 'Medium', self.summary_data['medium_summary'], self.severity_medium_format),
            (len(low), 'Low', self.summary_data['low_summary'], self.severity_low_format),
            (len(bp), 'Best Practice', self.summary_data['bp_summary'], self.severity_bp_format),
        ]
        current_row = 4
        for count, label, text, fmt in counts_and_text:
            ws.write(current_row, 0, count, fmt)
            ws.write(current_row, 1, label, fmt)
            ws.merge_range(current_row, 2, current_row, last_col, text, self.standard_format)
            ws.set_row(current_row, 90)
            current_row += 1
        current_row += 2  # 2 blank spacer rows between this box and the next
        return current_row

    def create_combined_configuration_findings_ws(self, cfg_finding_data, cfg_units, overview_text, ws_name='Configuration'):
        '''
        Sample-style "Configuration" worksheet (matches the layout of the
        boss's FW_ASSESSMENT_Workbook_Sample.xlsx Configuration sheet):
        title/overview/severity-count block, then a "Jump To Finding"
        index grouped by severity (see _write_finding_jump_index), then
        one block per finding (severity-colored title + SUMMARY +
        RECOMMENDATION), then an AFFECTED DEVICE / STATUS / COMMENTS /
        DEVICE GROUP(S) table - one row per cfg unit that triggered that
        finding. Every finding block's rows are tagged with an Excel
        row-outline level (see _set_row_outline) so an entire severity
        tier's findings can be collapsed/expanded as a single unit via
        Excel's native row-grouping +/- controls, making it possible to
        isolate (for example) only the High findings without scrolling
        past every Critical/Medium/Low/Best Practice block to count them.
        STATUS is left 'Not Reviewed' and COMMENTS blank for manual
        analyst write-up, matching this tool's existing per-firewall
        review-sheet design (create_cfg_review_ws discards the
        auto-generated verification string the same way).

        cfg_units: list of (device_group, firewalls, findings_dict) tuples
        - see build_aggregated_cfg_findings, which this calls directly.

        ws_name: defaults to 'Configuration' (every existing caller's
        behavior, unchanged) - the mixed-vendor combined batch workbook
        passes 'Palo - Configuration' instead, since this stays
        per-vendor rather than shared there.
        '''
        ws = self.initialize_worksheet(ws_name)
        ws.set_tab_color("#92CDDC")
        ws.outline_settings(symbols_below=True)
        last_col = 4  # A..E

        aggregated = self.build_aggregated_cfg_findings(cfg_units)
        self._combined_block_row = self._write_overview_block(ws, 'Configuration Findings', overview_text, cfg_finding_data, aggregated, last_col)

        ws.set_column('A:A', width=18)
        ws.set_column('B:B', width=15)
        ws.set_column('C:C', width=77)
        ws.set_column('D:D', width=55)
        ws.set_column('E:E', width=45)

        grouped_tiers = self.group_findings_by_severity(cfg_finding_data, aggregated)

        # Precompute every finding's eventual target row (jump index is
        # written above the blocks it links to, so this must be worked
        # out before either is written) by walking the same tier/finding
        # order and row-accounting the real writing loop below will use.
        finding_row_map = {}
        probe_row = self._combined_block_row + self._jump_index_row_count(grouped_tiers)
        for _, tier_rows in grouped_tiers:
            for finding_id, attributions in tier_rows:
                finding_row_map[finding_id] = probe_row
                probe_row += self._finding_block_row_count(attributions)

        self._combined_block_row = self._write_finding_jump_index(
            ws, grouped_tiers, cfg_finding_data, last_col, self._combined_block_row, finding_row_map)

        for tier_label, tier_rows in grouped_tiers:
            for i, (finding_id, attributions) in enumerate(tier_rows):
                self._combined_block_row = self._write_finding_block_header(ws, finding_id, cfg_finding_data, last_col, level=1)
                current_row = self._combined_block_row

                ws.merge_range(current_row, 0, current_row, 1, 'AFFECTED DEVICE', self.secondary_header_format)
                ws.write(current_row, 2, 'STATUS', self.secondary_header_format)
                ws.write(current_row, 3, 'COMMENTS', self.secondary_header_format)
                ws.write(current_row, 4, 'DEVICE GROUP(S)', self.secondary_header_format)
                self._set_row_outline(ws, current_row, None, 1)
                current_row += 1

                for a in attributions:
                    fws = a.get('firewalls') or []
                    if fws:
                        device_label = self._format_name_list(fws, prefix_count=False)
                        row_height = self._list_cell_row_height(len(fws), prefix_count=False)
                    else:
                        device_label = a.get('device_group') or '(none)'
                        row_height = 60
                    ws.merge_range(current_row, 0, current_row, 1, device_label, self.standard_format)
                    ws.write(current_row, 2, 'Not Reviewed', self.standard_format)
                    ws.data_validation(current_row, 2, current_row, 2, {
                        'validate': 'list',
                        'source': ['Not Reviewed', 'In Progress', 'Complete', 'Accepted'],
                        'ignore_blank': True,
                    })
                    ws.write(current_row, 3, '', self.standard_format)
                    ws.write(current_row, 4, a.get('device_group') or '(none)', self.standard_format)
                    self._set_row_outline(ws, current_row, row_height, 1)
                    current_row += 1

                # 2 blank spacer rows between findings - kept at outline
                # level 1 (grouped with the tier) unless this is the last
                # finding in the tier, in which case they're left at the
                # default level 0 so they form the boundary that lets
                # Excel treat each severity tier as its own collapsible
                # group instead of merging every tier into one.
                is_last_in_tier = (i == len(tier_rows) - 1)
                if not is_last_in_tier:
                    self._set_row_outline(ws, current_row, None, 1)
                    self._set_row_outline(ws, current_row + 1, None, 1)
                current_row += 2
                self._combined_block_row = current_row

        self.apply_severity_conditional_format(ws, 'A5:A10000')

    def create_combined_rule_findings_ws(self, ws_name, tab_color, title, overview_text,
                                           rule_finding_data, name_aggregated):
        '''
        Sample-style "Filtering"/"Decryption" worksheet (matches the layout
        of the boss's FW_ASSESSMENT_Workbook_Sample.xlsx Filtering sheet):
        title/overview/severity-count block, then a "Jump To Finding"
        index grouped by severity (see _write_finding_jump_index), then
        one block per finding, then a NAME / STATUS / AFFECTED DEVICE(S) /
        COMMENTS / DEVICE GROUP(S) table - one row per distinct rule NAME
        that triggered that finding, fanned out across every
        device-group/firewall that rule name was seen on (see
        build_aggregated_rule_findings_by_name). Every finding block's
        rows are tagged with an Excel row-outline level (see
        _set_row_outline) so an entire severity tier's findings can be
        collapsed/expanded as a single unit via Excel's native
        row-grouping +/- controls, making it possible to isolate (for
        example) only the High findings without scrolling past every
        Critical/Medium/Low/Best Practice block to count them. STATUS
        stays 'Not Reviewed' and COMMENTS stays blank for manual analyst
        write-up (matches create_fw_review_ws's existing design, which
        likewise discards the auto-generated verification string).
        '''
        ws = self.initialize_worksheet(ws_name)
        ws.set_tab_color(tab_color)
        ws.outline_settings(symbols_below=True)
        last_col = 5  # A..F

        self._combined_block_row = self._write_overview_block(ws, title, overview_text, rule_finding_data, name_aggregated, last_col)

        ws.set_column('A:A', width=35)
        ws.set_column('B:B', width=15)
        ws.set_column('C:C', width=60)
        ws.set_column('D:D', width=35)
        ws.set_column('E:E', width=35)
        ws.set_column('F:F', width=35)

        grouped_tiers = self.group_findings_by_severity(rule_finding_data, name_aggregated)

        finding_row_map = {}
        probe_row = self._combined_block_row + self._jump_index_row_count(grouped_tiers)
        for _, tier_rows in grouped_tiers:
            for finding_id, rows in tier_rows:
                finding_row_map[finding_id] = probe_row
                probe_row += self._finding_block_row_count(rows)

        self._combined_block_row = self._write_finding_jump_index(
            ws, grouped_tiers, rule_finding_data, last_col, self._combined_block_row, finding_row_map)

        for tier_label, tier_rows in grouped_tiers:
            for i, (finding_id, rows) in enumerate(tier_rows):
                self._combined_block_row = self._write_finding_block_header(ws, finding_id, rule_finding_data, last_col, level=1)
                current_row = self._combined_block_row

                ws.merge_range(current_row, 0, current_row, 1, 'NAME', self.secondary_header_format)
                ws.write(current_row, 2, 'STATUS', self.secondary_header_format)
                ws.write(current_row, 3, 'AFFECTED DEVICE(S)', self.secondary_header_format)
                ws.write(current_row, 4, 'COMMENTS', self.secondary_header_format)
                ws.write(current_row, 5, 'DEVICE GROUP(S)', self.secondary_header_format)
                self._set_row_outline(ws, current_row, None, 1)
                current_row += 1

                for r in rows:
                    firewalls = r.get('firewalls') or []
                    device_groups = r.get('device_groups') or []
                    ws.merge_range(current_row, 0, current_row, 1, r['name'], self.standard_format)
                    ws.write(current_row, 2, 'Not Reviewed', self.standard_format)
                    ws.data_validation(current_row, 2, current_row, 2, {
                        'validate': 'list',
                        'source': ['Not Reviewed', 'In Progress', 'Complete', 'Accepted'],
                        'ignore_blank': True,
                    })
                    ws.write(current_row, 3, self._format_name_list(firewalls, prefix_count=False), self.standard_format)
                    ws.write(current_row, 4, '', self.standard_format)
                    ws.write(current_row, 5, self._format_name_list(device_groups, prefix_count=False), self.standard_format)
                    self._set_row_outline(ws, current_row, self._list_cell_row_height(max(len(firewalls), len(device_groups)), prefix_count=False), 1)
                    current_row += 1

                # 2 blank spacer rows between findings - see the matching
                # comment in create_combined_configuration_findings_ws for
                # why the last finding in a tier leaves these at level 0.
                is_last_in_tier = (i == len(tier_rows) - 1)
                if not is_last_in_tier:
                    self._set_row_outline(ws, current_row, None, 1)
                    self._set_row_outline(ws, current_row + 1, None, 1)
                current_row += 2
                self._combined_block_row = current_row

        self.apply_severity_conditional_format(ws, 'A6:A10000')

    def create_in_scope_inventory_ws(self, units, total_rules=None):
        '''
        "In-Scope Inventory" worksheet matching the layout of the boss's
        FW_ASSESSMENT_Workbook_Sample.xlsx In-Scope Inventory sheet: one row
        per in-scope device.

        units: list of dicts, each with keys:
            device_name, model, pan_os, serial, mgmt_address, device_group,
            template, gp_agent, config_date, ha
        Any missing field is written as empty/"N/A" as given by the caller
        (see combined-builder script for which fields are real per batch vs
        "N/A"/blank placeholders - this method just renders whatever it's
        given).

        Optional per-unit key 'vendor': if ANY unit in the list carries
        this key, a leading "Vendor" column is rendered (units without it
        show blank) - used by the mixed-vendor combined batch workbook,
        where this ONE tab covers every vendor in the batch. Single-vendor
        callers that never set this key get the exact same layout as
        before (no Vendor column), so this is purely additive.

        Optional per-unit key 'mgmt_address_note': if present, attached as
        a cell comment on that row's MGMT Address cell AND registered in
        self._caveats (via _write_comment_and_log) - for flagging caveats
        about a specific value (e.g. a blank MGMT Address that's
        genuinely absent from the source export, as opposed to a
        generation bug) both in-context (hovering the cell) and in the
        dedicated "Data Caveats" tab (see create_data_caveats_ws) that a
        reader is far more likely to actually see.

        Optional per-unit key 'model_note': same mechanism, attached to
        that row's Model cell - e.g. explaining that 'N/A' means no
        MSP-side device-inventory export (with hardware Model) was
        available for this device, as opposed to a lookup failure.

        Optional per-unit key 'serial_note': same mechanism, attached to
        that row's Serial Number cell - e.g. explaining that a blank
        value means the serial number isn't present anywhere in a
        standard firewall configuration export (only Panorama/device-
        inventory exports carry it), not a report-generation gap.

        Optional per-unit key 'pan_os_note': same mechanism, attached to
        that row's PAN-OS cell - e.g. explaining that PAN-OS version
        couldn't be resolved for a device-group-scoped Panorama batch
        unit with no per-firewall version source available.

        Optional per-unit keys 'config_date_note' / 'ha_note': same
        mechanism, attached to that row's Config / HA cell - for a short
        placeholder value (e.g. "N/A" / "Unknown") whose full explanation
        (e.g. "device is disconnected, see Supporting Notes") would
        otherwise force Config/HA's column width to balloon out past
        every other column just to avoid wrapping that one cell.

        total_rules: optional pre-formatted string written next to the
        'Total Rules:' label (column K) - e.g. "2,539 security + 19
        decryption". Left blank (just the bare label, no value) if omitted,
        which previously was the ONLY possible outcome since this method
        had no parameter for a value at all.
        '''
        ws = self.initialize_worksheet('In-Scope Inventory')
        ws.set_tab_color("#002060")

        show_vendor = any(u.get('vendor') for u in units)
        offset = 1 if show_vendor else 0
        last_col = 9 + offset

        ws.merge_range(0, 0, 0, last_col, 'Inventory of Assessed Devices', self.title_format)
        ws.set_row(0, 80)

        headers = ['Device Name', 'Model', 'PAN-OS', 'Serial Number', 'MGMT Address',
                   'Device Group', 'Template', 'GP Agent', 'Config', 'HA']
        # Serial Number/MGMT Address widened vs. the original 20/20: this
        # sheet's font (14pt IBM Plex Sans, indented 1 level) renders
        # noticeably wider per character than the Calibri-11 default that
        # xlsxwriter's column "width" units are calibrated against, so a
        # 15-char serial number or a 20-char "x.x.x.x (DHCP)" MGMT address
        # was wrapping to a second line even at what looked like generous
        # widths. Config/HA widened slightly too, for the longest real
        # values ("2026-09-29" / "Unknown") now that the much longer
        # "Disconnected" placeholder text has moved to a cell-comment
        # caveat (config_date_note/ha_note above) instead of being spelled
        # out inline.
        widths = [35, 15, 15, 28, 32, 30, 35, 12, 20, 16]
        if show_vendor:
            headers = ['Vendor'] + headers
            widths = [16] + widths
        for i, (h, w) in enumerate(zip(headers, widths)):
            ws.write(1, i, h, self.header_format)
            ws.set_column(i, i, width=w)

        current_row = 2
        for u in units:
            col = 0
            if show_vendor:
                ws.write(current_row, col, u.get('vendor', ''), self.standard_format)
                col += 1
            ws.write(current_row, col, u.get('device_name', ''), self.standard_format)
            ws.write(current_row, col + 1, u.get('model', ''), self.standard_format)
            model_note = u.get('model_note')
            if model_note:
                self._write_comment_and_log(ws, 'In-Scope Inventory', current_row, col + 1, model_note,
                                             row_label=u.get('device_name', ''), field_label='Model',
                                             vendor=u.get('vendor'))
            ws.write(current_row, col + 2, u.get('pan_os', ''), self.standard_format)
            pan_os_note = u.get('pan_os_note')
            if pan_os_note:
                self._write_comment_and_log(ws, 'In-Scope Inventory', current_row, col + 2, pan_os_note,
                                             row_label=u.get('device_name', ''), field_label='PAN-OS',
                                             vendor=u.get('vendor'))
            ws.write(current_row, col + 3, u.get('serial', ''), self.standard_format)
            serial_note = u.get('serial_note')
            if serial_note:
                self._write_comment_and_log(ws, 'In-Scope Inventory', current_row, col + 3, serial_note,
                                             row_label=u.get('device_name', ''), field_label='Serial Number',
                                             vendor=u.get('vendor'))
            ws.write(current_row, col + 4, u.get('mgmt_address', ''), self.standard_format)
            mgmt_note = u.get('mgmt_address_note')
            if mgmt_note:
                self._write_comment_and_log(ws, 'In-Scope Inventory', current_row, col + 4, mgmt_note,
                                             row_label=u.get('device_name', ''), field_label='MGMT Address',
                                             vendor=u.get('vendor'))
            ws.write(current_row, col + 5, u.get('device_group', ''), self.standard_format)
            ws.write(current_row, col + 6, u.get('template', ''), self.standard_format)
            ws.write(current_row, col + 7, u.get('gp_agent', ''), self.standard_format)
            ws.write(current_row, col + 8, u.get('config_date', ''), self.standard_format)
            config_date_note = u.get('config_date_note')
            if config_date_note:
                self._write_comment_and_log(ws, 'In-Scope Inventory', current_row, col + 8, config_date_note,
                                             row_label=u.get('device_name', ''), field_label='Config',
                                             vendor=u.get('vendor'))
            ws.write(current_row, col + 9, u.get('ha', ''), self.standard_format)
            ha_note = u.get('ha_note')
            if ha_note:
                self._write_comment_and_log(ws, 'In-Scope Inventory', current_row, col + 9, ha_note,
                                             row_label=u.get('device_name', ''), field_label='HA',
                                             vendor=u.get('vendor'))
            current_row += 1

        ws.write(current_row, offset + 0, 'Total Rules:', self.standard_format)
        ws.write(current_row, offset + 1, total_rules or '', self.standard_format)
        for col in range(offset + 2, last_col + 1):
            ws.write(current_row, col, '', self.standard_format)

    def _write_comment_and_log(self, ws, sheet_name, row, col, text, row_label=None, field_label=None, vendor=None):
        '''
        Writes an xlsxwriter cell comment AND registers it in
        self._caveats, so it shows up both in-context (hovering the cell)
        and in the dedicated "Data Caveats" tab (see create_data_caveats_ws)
        - the two are kept in sync by construction rather than by callers
        remembering to update both places separately.

        sheet_name: display name of the sheet the comment is on (e.g.
        'In-Scope Inventory') - shown in the Data Caveats tab's SHEET
        column, since that tab aggregates caveats across every sheet in
        the workbook.
        row_label / field_label: optional human-readable identifiers for
        the affected row/field (e.g. a device name, a column header) -
        shown in the Data Caveats tab so a reader can find the row without
        having to go hunt for a cell reference. Both default to the raw
        row/column if not given.

        vendor: optional - tags this caveat with a vendor label (e.g.
        'Palo Alto') so the combined batch workbook's one shared "Data
        Caveats" tab can show which vendor each row came from.
        '''
        ws.write_comment(row, col, text, {'width': 320, 'height': 120, 'author': 'GuidePoint Security'})
        self._caveats.append({
            'sheet': sheet_name,
            'row_label': row_label if row_label is not None else f"row {row + 1}",
            'field_label': field_label if field_label is not None else xlsxwriter.utility.xl_col_to_name(col),
            'cell': xlsxwriter.utility.xl_rowcol_to_cell(row, col),
            'text': text,
            'vendor': vendor,
        })

    def create_data_caveats_ws(self, ws_name='Data Caveats'):
        '''
        Reusable "Data Caveats" worksheet - reusable by any future Palo
        Alto combined-assessment build (not specific to any one client).
        One row per caveat registered via _write_comment_and_log (e.g. a
        blank MGMT Address or a Model of "N/A" caused by a genuine source-
        export gap rather than a report bug), gathered from every sheet in
        the workbook into one visible, scrollable list - the existing cell
        comments stay in place as an in-context pointer, but a reader
        skimming the workbook front-to-back will see this tab rather than
        having to notice and hover individual cells.

        Call this LAST, after every other create_*_ws method that might
        register a caveat, so self._caveats is complete. If no caveats
        were registered, still writes the sheet with just a "no data
        caveats were flagged" row rather than skipping it, so the tab's
        presence/absence doesn't itself become a signal readers have to
        learn to interpret.

        If any registered caveat carries a 'vendor' tag (see
        _write_comment_and_log), a leading VENDOR column is rendered -
        used by the mixed-vendor combined batch workbook, where this ONE
        tab covers every vendor's caveats. Single-vendor callers that
        never tag a vendor get the exact same layout as before.
        '''
        if not hasattr(self, '_caveats'):
            self._caveats = []
        ws = self.initialize_worksheet(ws_name)
        ws.set_tab_color('#808080')
        show_vendor = any(c.get('vendor') for c in self._caveats)
        last_col = 4 if show_vendor else 3

        ws.merge_range(0, 0, 0, last_col, 'Data Caveats', self.title_format)
        ws.set_row(0, 80)
        ws.merge_range(
            1, 0, 1, last_col,
            "This tab lists every known data gap or caveat flagged elsewhere in this workbook as a "
            "cell comment (e.g. a field that is blank or \"N/A\" because the source export was "
            "incomplete, not because of a report-generation error). The same note is also attached "
            "as a comment on the affected cell for in-context reference.",
            self.standard_format)
        ws.set_row(1, 60)

        col = 0
        if show_vendor:
            ws.set_column('A:A', width=16)
            col = 1
        ws.set_column(chr(ord('A') + col) + ':' + chr(ord('A') + col), width=22)
        ws.set_column(chr(ord('A') + col + 1) + ':' + chr(ord('A') + col + 1), width=28)
        ws.set_column(chr(ord('A') + col + 2) + ':' + chr(ord('A') + col + 2), width=18)
        ws.set_column(chr(ord('A') + col + 3) + ':' + chr(ord('A') + col + 3), width=90)

        headers = ['SHEET', 'ROW / DEVICE', 'FIELD', 'CAVEAT']
        if show_vendor:
            headers = ['VENDOR'] + headers
        for i, h in enumerate(headers):
            ws.write(3, i, h, self.header_format)

        current_row = 4
        if not self._caveats:
            ws.merge_range(current_row, 0, current_row, last_col,
                            'No data caveats were flagged in this workbook.',
                            self.muted_note_format)
            ws.set_row(current_row, 30)
            return

        for caveat in self._caveats:
            c = 0
            if show_vendor:
                ws.write(current_row, c, caveat.get('vendor') or '', self.standard_format)
                c += 1
            ws.write(current_row, c, caveat['sheet'], self.standard_format)
            ws.write(current_row, c + 1, caveat['row_label'], self.standard_format)
            ws.write(current_row, c + 2, caveat['field_label'], self.standard_format)
            ws.write(current_row, c + 3, caveat['text'], self.standard_format)
            ws.set_row(current_row, self._wrapped_text_row_height(caveat['text'], width_chars=90, min_height=60))
            current_row += 1

    @staticmethod
    def _format_name_list(names, prefix_count=True):
        '''
        Renders a list of names (firewalls, device groups, object names,
        etc.) as one name per line instead of a single comma-separated
        run-on string - the comma-joined version becomes an unreadable
        wrapped paragraph once there are more than a handful of entries.
        When prefix_count is True (the default), prepends a "(N)" count
        on its own first line, matching the existing "(13) name, name..."
        convention used across these sheets.
        '''
        names = list(names)
        lines = [f"({len(names)})"] if prefix_count else []
        lines.extend(names)
        return '\n'.join(lines)

    @staticmethod
    def _list_cell_row_height(count, prefix_count=True, line_height=20, min_height=60, max_height=800):
        '''
        Row height (in points) tall enough to show every line _format_name_list
        produces for `count` names without clipping - one line per name, plus
        one more line if _format_name_list's "(N)" count prefix is included.
        Clamped to a sane max so one outlier list doesn't blow out the sheet.
        '''
        lines = count + (1 if prefix_count else 0)
        return max(min_height, min(max_height, line_height * max(lines, 1)))

    @staticmethod
    def find_duplicate_object_values(objects: dict) -> dict:
        '''
        Given {object_name: {'value': str, ...}} (the shape returned by
        get_device_group_address_objects / get_address_objects /
        get_device_group_service_objects / get_service_objects), returns
        {duplicated_value: [object_name, ...]} for every value shared by
        2+ differently-named objects - matching the boss's sample's
        'DUPLICATED VALUE' / 'OBJECTS CONTAINING DUPLICATED VALUE' columns.
        '''
        by_value: dict = {}
        for name, info in objects.items():
            value = info.get('value') if isinstance(info, dict) else info
            if not value:
                continue
            by_value.setdefault(value, []).append(name)
        return {v: names for v, names in by_value.items() if len(names) > 1}

    def create_combined_duplicate_objects_ws(self, ws_name, tab_color, title, units_duplicates):
        '''
        Sample-style "Duplicate Address Objects"/"Duplicate Service
        Objects" worksheet (matches FW_ASSESSMENT_Workbook_Sample.xlsx's
        layout exactly): one section PER unit (firewall or device-group),
        each with its own 'DUPLICATED VALUE' / 'OBJECTS CONTAINING
        DUPLICATED VALUE' table - duplicate detection is scoped to that
        unit's own object set, not fleet-wide, matching the sample.

        units_duplicates: list of (unit_label, duplicates_dict) tuples,
        duplicates_dict shaped like find_duplicate_object_values()'s
        return value: {duplicated_value: [object_name, ...]}. Every unit
        gets a header row; units with no duplicates get a single italic
        "No duplicate objects found" row instead of an empty, truncated
        table header.
        '''
        ws = self.initialize_worksheet(ws_name)
        ws.set_tab_color(tab_color)

        ws.merge_range(0, 0, 0, 1, title, self.title_format)
        ws.set_row(0, 40)
        ws.set_column('A:A', width=45)
        ws.set_column('B:B', width=90)

        current_row = 1
        for unit_label, duplicates in units_duplicates:
            ws.merge_range(current_row, 0, current_row, 1, unit_label, self.header_format)
            current_row += 1
            if not duplicates:
                ws.merge_range(current_row, 0, current_row, 1, 'No duplicate objects found', self.muted_note_format)
                current_row += 1
                current_row += 2  # 2 blank spacer rows between unit sections
                continue
            ws.write(current_row, 0, 'DUPLICATED VALUE', self.secondary_header_format)
            ws.write(current_row, 1, 'OBJECTS CONTAINING DUPLICATED VALUE', self.secondary_header_format)
            current_row += 1
            for value, names in duplicates.items():
                ws.write(current_row, 0, value, self.standard_format)
                ws.write(current_row, 1, self._format_name_list(names, prefix_count=False), self.standard_format)
                ws.set_row(current_row, self._list_cell_row_height(len(names), prefix_count=False))
                current_row += 1
            current_row += 2  # 2 blank spacer rows between unit sections

    # Column headers/widths shared by add_filtering_complete_ruleset_as_reviewed
    # (per-firewall) and add_combined_filtering_ruleset (fleet-wide, grouped by
    # device group) so both sheets stay in lockstep if a column is ever added.
    FILTERING_RULE_COLUMNS = [
        ("Sev", 5), ("Name", 35), ("Findings", 75), ("Action", 10), ("Status", 10),
        ("Source Zones", 25), ("Destination Zones", 25), ("Source Addresses", 35),
        ("Source Users", 35), ("Destination Addresses", 35), ("Categories", 15),
        ("Services", 15), ("Applications", 15), ("Profile Settings", 35),
        ("Log Settings", 25), ("Description", 70), ("Device Group", 25),
        ("Applicable Firewalls", 45),
    ]

    def _write_filtering_columns(self, ws):
        for i, (header, width) in enumerate(self.FILTERING_RULE_COLUMNS):
            ws.write(1, i, header, self.header_format)
            ws.set_column(i, i, width=width)

    def _write_filtering_rule_row(self, ws, current_row, rule):
        criticality, crit_format = self.get_max_severity(rule)
        ws.write(current_row, 0, criticality, crit_format)
        ws.write(current_row, 1, str(rule['name']), self.standard_format)
        ws.write(current_row, 2,
                 self.convert_finding_ids_to_titles(self.filtering_finding_data, rule['findings']), self.standard_format)
        ws.write(current_row, 3, str(rule['action']), self.standard_format)
        ws.write(current_row, 4, 'Disabled' if rule.get('disabled') == 'yes' else 'Enabled', self.standard_format)
        ws.write(current_row, 5, ',\n'.join(rule['src_zones']), self.standard_format)
        ws.write(current_row, 6, ',\n'.join(rule['dst_zones']), self.standard_format)
        ws.write(current_row, 7, ',\n'.join(rule['src_addresses']), self.standard_format)
        ws.write(current_row, 8, ',\n'.join(rule['src_users']), self.standard_format)
        ws.write(current_row, 9, ',\n'.join(rule['dst_addresses']), self.standard_format)
        ws.write(current_row, 10, ',\n'.join(rule['categories']), self.standard_format)
        ws.write(current_row, 11, ',\n'.join(rule['services']), self.standard_format)
        ws.write(current_row, 12, ',\n'.join(rule['application']), self.standard_format)
        ws.write(current_row, 13, ',\n'.join(rule['profile_setting']), self.standard_format)
        ws.write(current_row, 14, str(rule['log_setting'] or 'None'), self.standard_format)
        ws.write(current_row, 15, str(rule['description']), self.standard_format)
        ws.write(current_row, 16, str(rule.get('device_group') or ''), self.standard_format)
        ws.write(current_row, 17, ',\n'.join(rule.get('applicable_firewalls') or []), self.standard_format)

    def add_filtering_complete_ruleset_as_reviewed(self, rules, ws_name="Filtering Policy"):
        ws = self.initialize_worksheet(ws_name)
        ws.set_tab_color('#92CDDC')
        ws.merge_range(
            0, 0, 0, 17, "Filtering Ruleset As Reviewed", self.title_format)  # Title
        ws.set_row(0, 80)
        self._write_filtering_columns(ws)

        current_row = 2
        for rule in rules:
            self._write_filtering_rule_row(ws, current_row, rule)
            current_row += 1
        self.apply_severity_conditional_format(ws, 'A3:A10000')

    def add_combined_filtering_ruleset(self, rules, ws_name="Filtering Policy"):
        '''
        Fleet-wide equivalent of add_filtering_complete_ruleset_as_reviewed:
        ONE "Filtering Policy" sheet covering every rule from every
        firewall/device-group in the combined workbook, grouped by each
        rule's 'device_group' field (bold divider row per group) instead of
        one sheet per firewall. Rules keep their original relative order
        within a group.

        ws_name: defaults to 'Filtering Policy' (every existing caller's
        behavior, unchanged) - the mixed-vendor combined batch workbook
        passes 'Palo - Filtering Policy' instead, since this stays
        per-vendor rather than shared there.
        '''
        ws = self.initialize_worksheet(ws_name)
        ws.set_tab_color('#92CDDC')
        ws.merge_range(
            0, 0, 0, 17, "Filtering Ruleset As Reviewed - All Device Groups", self.title_format)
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
            ws.merge_range(current_row, 0, current_row, 17,
                            f"Device Group: {dg}  ({len(groups[dg])} rule(s))", self.secondary_header_format)
            ws.set_row(current_row, 30)
            current_row += 1
            for rule in groups[dg]:
                self._write_filtering_rule_row(ws, current_row, rule)
                current_row += 1
        self.apply_severity_conditional_format(ws, 'A3:A10000')

    # Column headers/widths shared by add_decryption_complete_ruleset_as_reviewed
    # (per-firewall) and add_combined_decryption_ruleset (fleet-wide, grouped
    # by device group).
    DECRYPTION_RULE_COLUMNS = [
        ("Sev", 5), ("Name", 35), ("Findings", 75), ("Action", 10), ("Status", 10),
        ("Source Zones", 25), ("Destination Zones", 25), ("Source Addresses", 35),
        ("Source Users", 35), ("Destination Addresses", 35), ("Categories", 15),
        ("Services", 15), ("Log Settings", 25), ("Description", 70),
        ("Device Group", 25), ("Applicable Firewalls", 45),
    ]

    def _write_decryption_columns(self, ws):
        for i, (header, width) in enumerate(self.DECRYPTION_RULE_COLUMNS):
            ws.write(1, i, header, self.header_format)
            ws.set_column(i, i, width=width)

    def _write_decryption_rule_row(self, ws, current_row, rule):
        criticality, crit_format = self.get_max_severity(rule, self.decryption_finding_data)
        ws.write(current_row, 0, criticality, crit_format)
        ws.write(current_row, 1, str(rule['name']), self.standard_format)
        ws.write(current_row, 2,
                 self.convert_finding_ids_to_titles(self.decryption_finding_data, rule['findings']), self.standard_format)
        ws.write(current_row, 3, str(rule['action']), self.standard_format)
        ws.write(current_row, 4, 'Disabled' if rule.get('disabled') == 'yes' else 'Enabled', self.standard_format)
        ws.write(current_row, 5, ',\n'.join(rule['src_zones']), self.standard_format)
        ws.write(current_row, 6, ',\n'.join(rule['dst_zones']), self.standard_format)
        ws.write(current_row, 7, ',\n'.join(rule['src_addresses']), self.standard_format)
        ws.write(current_row, 8, ',\n'.join(rule['src_users']), self.standard_format)
        ws.write(current_row, 9, ',\n'.join(rule['dst_addresses']), self.standard_format)
        ws.write(current_row, 10, ',\n'.join(rule['categories']), self.standard_format)
        ws.write(current_row, 11, ',\n'.join(rule['services']), self.standard_format)
        ws.write(current_row, 12, str(rule['log_setting'] or None), self.standard_format)
        ws.write(current_row, 13, str(rule['description']), self.standard_format)
        ws.write(current_row, 14, str(rule.get('device_group') or ''), self.standard_format)
        ws.write(current_row, 15, ',\n'.join(rule.get('applicable_firewalls') or []), self.standard_format)

    def add_decryption_complete_ruleset_as_reviewed(self, rules, ws_name="DEC Ruleset As Reviewed"):
        ws = self.initialize_worksheet(ws_name)
        ws.set_tab_color('#344DFB')
        ws.merge_range(
            0, 0, 0, 15, "Decryption Ruleset As Reviewed", self.title_format)  # Title
        ws.set_row(0, 80)
        self._write_decryption_columns(ws)

        current_row = 2
        for rule in rules:
            self._write_decryption_rule_row(ws, current_row, rule)
            current_row += 1
        self.apply_severity_conditional_format(ws, 'A3:A10000')

    def add_combined_decryption_ruleset(self, rules, ws_name="DEC Ruleset As Reviewed"):
        '''
        Fleet-wide equivalent of add_decryption_complete_ruleset_as_reviewed:
        ONE "DEC Ruleset As Reviewed" sheet covering every decryption rule
        from every firewall/device-group in the combined workbook, grouped
        by each rule's 'device_group' field (bold divider row per group).

        ws_name: defaults to 'DEC Ruleset As Reviewed' (every existing
        caller's behavior, unchanged) - the mixed-vendor combined batch
        workbook passes 'Palo - DEC Ruleset As Reviewed' instead.
        '''
        ws = self.initialize_worksheet(ws_name)
        ws.set_tab_color('#344DFB')
        ws.merge_range(
            0, 0, 0, 15, "Decryption Ruleset As Reviewed - All Device Groups", self.title_format)
        ws.set_row(0, 80)
        self._write_decryption_columns(ws)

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
            ws.merge_range(current_row, 0, current_row, 15,
                            f"Device Group: {dg}  ({len(groups[dg])} rule(s))", self.secondary_header_format)
            ws.set_row(current_row, 30)
            current_row += 1
            for rule in groups[dg]:
                self._write_decryption_rule_row(ws, current_row, rule)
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
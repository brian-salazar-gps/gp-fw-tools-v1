import xlsxwriter
import os

class AssessmentWorkbook():
    def __init__(self, filename):
        self.filename = os.path.abspath(os.path.join(os.path.dirname( __file__ ), 'output',filename))+'.xlsx'
        self.wb = self.initialize_workbook()
        self.initialize_formatting()
    
    @property
    def summary_data(self):
        return {
            "critical_summary": "This level indicates that the finding represents a severe vulnerability that could result in the complete compromise of the system or data. A critical finding should be addressed immediately and given the highest priority to remediate.",
            "high_summary": "This level indicates that the finding represents a significant vulnerability that could result in a major security breach or data loss. A high finding should also be addressed quickly, and remediation should be given high priority.",
            "medium_summary": "This level indicates that the finding represents a moderate vulnerability that could result in some security risk or data loss. A medium finding should be addressed in a timely manner, but remediation may not require immediate attention.",
            "low_summary": "This level indicates that the finding represents a minor vulnerability that could result in a limited security risk or data loss. A low finding should be addressed as resources permit, and remediation may not be a top priority.",
            "bp_summary": "This level does not represent a vulnerability, but rather an area where best practices should be implemented to ensure the system's security and data protection. Best practice findings are not urgent, but they should still be addressed to improve the overall security posture of the system.",
            "exec_summary": "A firewall policy outlines how firewalls should manage network traffic for specific IP addresses, protocols, applications, and content types in alignment with an organization's information security policies. This policy creation should follow a prior risk analysis, categorizing required traffic and specifying how it should be secured based on threat assessments, vulnerabilities, and available countermeasures. This policy, documented in the system security plan, should be regularly updated to adapt to evolving threats and changing network application requirements. It should also provide clear guidance on rule-set modifications.\n\nThe fundamental principle is to employ a \"deny by default\" approach, blocking all inbound and outbound traffic unless explicitly permitted by the policy, reducing the risk of attacks and minimizing network traffic, considering the dynamic nature of hosts, networks, and protocols. This approach is generally more secure than permitting all traffic not explicitly forbidden.",
            "firewall_summary": "A firewall assessment is an appraisal of a firewall’s architecture fitness to support both its current intended functions as well as any changes in intended functions in the future.\n\nIt also identifies firewall security control strengths as well as weaknesses, to improve the existing firewall security posture.  Furthermore, the firewall review process is designed to enhance the overall security posture of a firewall by reviewing the firewall security policies, firewall rulebases, logs and monitoring, firewall self-protection capabilities, and administrative access to the firewall.",
            "filtering_summary": "A firewall policy outlines how firewalls should manage network traffic for specific IP addresses, protocols, applications, and content types in alignment with an organization's information security policies. This policy creation should follow a prior risk analysis, categorizing required traffic and specifying how it should be secured based on threat assessments, vulnerabilities, and available countermeasures. This policy, documented in the system security plan, should be regularly updated to adapt to evolving threats and changing network application requirements. It should also provide clear guidance on rule-set modifications.\n\nThe fundamental principle is to employ a \"deny by default\" approach, blocking all inbound and outbound traffic unless explicitly permitted by the policy, reducing the risk of attacks and minimizing network traffic, considering the dynamic nature of hosts, networks, and protocols. This approach is generally more secure than permitting all traffic not explicitly forbidden.",
            "vulnerability_summary": "In the software vulnerabilities section of our firewall assessment, we conducted a thorough examination of the firewall's underlying software. Our primary objective was to identify potential weaknesses within the software that could compromise the firewall's security.  We began by utilizing vulnerability scanning tools to probe the firewall's software for known vulnerabilities. This step aimed to uncover any unaddressed issues that might pose a risk to the system's security.  In addition to examining the firewall's core software, we also scrutinized any third-party software components integrated into the firewall. Ensuring that these components are up-to-date and free from vulnerabilities was crucial in safeguarding the system's integrity.\n\nOnce the known vulnerabiltiies were identified we compared that with how the device was configured to identify what was applicable to your environment and categorized them as either 'Critical', 'High', 'Medium', 'Low' or 'Informational'"
        }

    def initialize_workbook(self):
        wb = xlsxwriter.Workbook(self.filename, {
            'strings_to_formulas': False,
            'calc_mode': 'auto',
        })
        wb.set_size(4000, 1800)
        return wb

    def initialize_worksheet(self, name):
        ws = self.wb.add_worksheet(name)
        ws.hide_gridlines(2)
        return ws

    def save(self):
        self.wb.close()

    def delete(self):
        os.remove(self.filename)
        
    def open(self):
        os.system(f"open {self.wb.filename}")
                    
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
            'bg_color': self.dark_text_color,
            'indent': 1
        })
        self.secondary_header_format = self.wb.add_format({
            'border': 0,
            'align': 'left',
            'valign': 'vcenter',
            'font_name': 'IBM Plex Sans',
            'font_size': '14',
            'font_color': 'white',
            'bg_color': self.secondary_color,
            'indent': 1,
            'bottom': 2,
            'top': 2,
        })
        self.standard_format = self.wb.add_format({
            'border': 0,
            'align': 'left',
            'valign': 'vcenter',
            'font_name': 'IBM Plex Sans',
            'font_size': '14',
            'num_format': '@',
            'bottom': 1,
            'right': 1,
            'text_wrap': 'wrap',
            'indent': 1
        })
        self.muted_note_format = self.wb.add_format({
            'border': 0,
            'align': 'left',
            'valign': 'vcenter',
            'font_name': 'IBM Plex Sans',
            'font_size': '14',
            'font_color': 'gray',
            'italic': True,
            'num_format': '@',
            'bottom': 1,
            'right': 1,
            'text_wrap': 'wrap',
            'indent': 1
        })
        self.standard_rule_format = self.wb.add_format({
            'border': 0,
            'align': 'left',
            'valign': 'vcenter',
            'font_name': 'IBM Plex Sans',
            'font_size': '12',
            'num_format': '@',
            'bottom': 1,
            'right': 1,
            'text_wrap': 'wrap',
            'indent': 1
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
        self.severity_count_format = self.wb.add_format({
            'border': 0,
            'align': 'center',
            'valign': 'vcenter',
            'font_name': 'IBM Plex Sans',
            'font_size': '16',
            'bold': True,
            'num_format': '0',
            'bottom': 1,
            'right': 1,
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
        
    @staticmethod
    def _wrapped_text_row_height(text, width_chars, line_height=20, min_height=20, max_ratio=3):
        '''
        Estimates a text-wrap row height (points) tall enough to show
        `text` without clipping inside a column/merge `width_chars` wide
        (same units as worksheet.set_column's `width`), instead of the
        fixed per-sheet row heights that clip long cells (long CVE
        remediation blocks, long caveat notes, etc.) and leave excessive
        blank space under short ones.

        width_chars is divided by ~1.3 to approximate how many actual
        characters fit per line at this workbook's font size (14pt IBM
        Plex Sans is noticeably wider than the 11pt default font that
        Excel's column-width units are calibrated against), then combined
        with line_height (points per wrapped line, matching the 20
        points/line convention already used by _list_cell_row_height)
        to get a required height.

        Capped at min_height * max_ratio so one pathologically long cell
        doesn't blow the row out far past its neighbors - per request,
        an excessively long cell is just sized similarly to the
        surrounding rows rather than guaranteed to show every line
        without any scrolling/clipping.
        '''
        if not text:
            return min_height
        chars_per_line = max(1, int(width_chars / 1.3))
        lines = 0
        for line in str(text).split('\n'):
            lines += max(1, -(-len(line) // chars_per_line))  # ceil division
        height = lines * line_height
        return max(min_height, min(height, min_height * max_ratio))

    def finding_counts(self, finding_data: dict, findings: dict) -> tuple():
        critical_findings = [k for k, _ in findings.items() if finding_data[k]["severity"].lower() == "critical"]
        high_findings = [k for k, _ in findings.items() if finding_data[k]["severity"].lower() == "high"]
        medium_findings = [k for k, _ in findings.items() if finding_data[k]["severity"].lower() == "medium"]
        low_findings = [k for k, _ in findings.items() if finding_data[k]["severity"].lower() == "low"]
        best_practice = [k for k, _ in findings.items() if finding_data[k]["severity"].lower() == "best practice"]
        
        return critical_findings, high_findings, medium_findings, low_findings, best_practice
        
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

    def apply_severity_conditional_format(self, ws, cell_range: str):
        '''
        Applies conditional formatting to a cell range so the fill color updates
        automatically whenever a severity letter (C/H/M/L/B/N) is entered or changed.
        Call this once per sheet after all rows are written.
        '''
        rules = [
            ('C', self.crit_sev_color),
            ('H', self.high_sev_color),
            ('M', self.medium_sev_color),
            ('L', self.low_sev_color),
            ('B', self.bp_sev_color),
            ('N', 'gray'),
        ]
        for letter, color in rules:
            ws.conditional_format(cell_range, {
                'type':     'cell',
                'criteria': '==',
                'value':    f'"{letter}"',
                'format':   self.wb.add_format({
                    'bg_color':   color,
                    'font_color': 'white',
                    'bold':       True,
                    'align':      'center',
                    'valign':     'vcenter',
                }),
            })
                
    def write_summary_finding_data(self, ws: xlsxwriter.Workbook.worksheet_class, finding_data, findings, current_row=8):
        sorted_findings = self.sort_summary_items_by_severity(finding_data, findings)
        for finding in sorted_findings:
            finding_id = finding[0]
            sev = finding_data[finding_id]["severity"]
            ws.write(current_row, 0, finding_data[finding_id]["title"], self.standard_format)
            self.write_rule_criticality(ws, current_row, sev[0], 1)
            ws.merge_range(current_row, 2, current_row, 4, finding_data[finding_id]["summary"], self.standard_format)
            ws.write(current_row, 5, finding_data[finding_id]["recommendation"], self.standard_format)
            ws.set_row(current_row, 400)
            current_row += 1
        return current_row
            
    def create_vulnerability_ws(self, vulnerability_findings=None, installed_version=None, recommended_version=None, eol_info=None):
        '''
        Creates the Software Vulnerability Summary worksheet.

        vulnerability_findings: optional list of dicts, each with keys:
            severity  - 'critical' | 'high' | 'medium' | 'low' | 'best practice'
            title     - str
            published - str  (e.g. "24 December, 2023")
            summary   - str

        installed_version / recommended_version: strings shown in the
        "Installed Software" / "Recommended Software" header cells.

        eol_info: optional dict with keys 'release_date', 'eol_date',
        'extended_support' (as returned by PanOsVulnerabilityLookup.eol_info).

        IMPORTANT: vulnerability_findings=None (the default - i.e. simply
        not passing it) means "no real lookup was attempted/available",
        and renders the old placeholder sample row so the assessor can see
        the format and fill in real findings manually. Pass an explicit
        empty list ([]) instead when a real lookup DID run and genuinely
        found zero advisories for the installed version - that renders as
        a real (empty) findings table, not the fake placeholder. Callers
        with real version data should use
        api.lib.palo.PanOsVulnerabilityLookup.get_software_profile() to
        build all four arguments instead of relying on the placeholder.
        '''
        # Default placeholder - only when the caller has no lookup result at
        # all (None), NOT when a real lookup ran and found nothing ([]).
        if vulnerability_findings is None:
            vulnerability_findings = [
                {
                    'severity': 'medium',
                    'title': 'This is a sample vulnerability heading',
                    'published': '24 December, 2023',
                    'summary': 'Include text about the finding, where you found the finding, ways to remediate / workaround and include any reference links you come across.',
                }
            ]

        # Tally counts from the actual finding list
        sev_counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'best practice': 0}
        for finding in vulnerability_findings:
            key = finding.get('severity', '').lower()
            if key in sev_counts:
                sev_counts[key] += 1

        ws = self.initialize_worksheet('Software')
        ws.set_tab_color("#0070C0")

        ## Write Header
        ws.merge_range(0, 0, 0, 5, 'Software Vulnerability Summary', self.title_format)
        ws.set_row(0, 80)

        ## Adjust Column Widths
        ws.set_column('A:A', width=75)
        ws.set_column('B:B', width=4)
        ws.set_column('C:C', width=80)
        ws.set_column('D:E', width=20)
        ws.set_column('F:F', width=150)

        ## Write Summary Headers
        ws.merge_range(1, 0, 1, 2, "Executive Summary", self.header_format)
        ws.write(1, 3, "Severity", self.header_format)
        ws.write(1, 4, "Count", self.header_format)
        ws.write(1, 5, "Summary", self.header_format)
        ws.merge_range(2, 0, 6, 2, self.summary_data["vulnerability_summary"], self.severity_summary_format)

        ## Write Finding Counts — COUNTIF formulas so adding rows in Excel auto-updates the totals
        ws.set_row(2, 90)
        ws.set_row(3, 90)
        ws.set_row(4, 90)
        ws.set_row(5, 90)
        ws.set_row(6, 90)
        ws.write(2, 3, 'Critical', self.severity_summary_format)
        ws.write_formula(2, 4, '=COUNTIF($B$12:$B$10000,"C")', self.severity_count_format, sev_counts['critical'])
        ws.write(2, 5, self.summary_data["critical_summary"], self.severity_summary_format)
        ws.write(3, 3, 'High', self.severity_summary_format)
        ws.write_formula(3, 4, '=COUNTIF($B$12:$B$10000,"H")', self.severity_count_format, sev_counts['high'])
        ws.write(3, 5, self.summary_data["high_summary"], self.severity_summary_format)
        ws.write(4, 3, 'Medium', self.severity_summary_format)
        ws.write_formula(4, 4, '=COUNTIF($B$12:$B$10000,"M")', self.severity_count_format, sev_counts['medium'])
        ws.write(4, 5, self.summary_data["medium_summary"], self.severity_summary_format)
        ws.write(5, 3, 'Low', self.severity_summary_format)
        ws.write_formula(5, 4, '=COUNTIF($B$12:$B$10000,"L")', self.severity_count_format, sev_counts['low'])
        ws.write(5, 5, self.summary_data["low_summary"], self.severity_summary_format)
        ws.write(6, 3, 'Best Practice', self.severity_summary_format)
        ws.write_formula(6, 4, '=COUNTIF($B$12:$B$10000,"B")', self.severity_count_format, sev_counts['best practice'])
        ws.write(6, 5, self.summary_data["bp_summary"], self.severity_summary_format)
        ws.write(6, 5, self.summary_data["bp_summary"], self.severity_summary_format)

        ## Write Software Headers
        ws.write(7, 0, "Installed Software", self.header_format)
        ws.merge_range(7, 1, 7, 2, "Recommended Software", self.header_format)
        ws.merge_range(7, 3, 7, 5, "End-Of-Life (EOL), End-Of-Support (EOS)", self.header_format)
        eol = eol_info or {}
        eol_text = ''
        if eol.get('eol_date'):
            eol_text = f"EOL: {eol['eol_date']}"
            if eol.get('extended_support'):
                eol_text += f" | Extended Support End: {eol['extended_support']}"
        ws.write(8, 0, installed_version or "Not Available", self.standard_format)
        ws.merge_range(8, 1, 8, 2, recommended_version or "Not Available", self.standard_format)
        ws.merge_range(8, 3, 8, 5, eol_text or "Not Available", self.standard_format)
        ws.set_row(8, 100)

        ## Write Vulnerability Headers
        ws.merge_range(9, 0, 9, 5, "Detailed Vulnerability Findings", self.header_format)

        ## Write Vulnerability Secondary Headers
        ws.write(10, 0, "Vulnerability", self.secondary_header_format)
        ws.write(10, 1, "Sev", self.secondary_header_format)
        ws.write(10, 2, "Published", self.secondary_header_format)
        ws.merge_range(10, 3, 10, 5, "Finding Summary / Recommendation", self.secondary_header_format)

        ## Write each finding row
        sev_format_map = {
            'critical':      self.severity_critical_format,
            'high':          self.severity_high_format,
            'medium':        self.severity_medium_format,
            'low':           self.severity_low_format,
            'best practice': self.severity_bp_format,
        }
        for i, finding in enumerate(vulnerability_findings):
            row = 11 + i
            sev_key = finding.get('severity', 'medium').lower()
            sev_label = sev_key[0].upper()
            fmt = sev_format_map.get(sev_key, self.severity_medium_format)
            title_text = finding.get('title', '')
            summary_text = finding.get('summary', '')
            ws.write(row, 0, title_text, self.standard_format)
            ws.write(row, 1, sev_label, fmt)
            ws.write(row, 2, finding.get('published', ''), self.standard_format)
            ws.merge_range(row, 3, row, 5, summary_text, self.standard_format)
            row_height = max(
                self._wrapped_text_row_height(title_text, width_chars=75, min_height=125),
                self._wrapped_text_row_height(summary_text, width_chars=190, min_height=125),
            )
            ws.set_row(row, row_height)

        ## Pre-populate 30 blank entry rows so full-row pastes land in pre-formatted cells
        next_row = 11 + len(vulnerability_findings)
        for r in range(next_row, next_row + 30):
            ws.write(r, 0, '', self.standard_format)
            ws.write(r, 1, '', self.standard_format)
            ws.write(r, 2, '', self.standard_format)
            ws.merge_range(r, 3, r, 5, '', self.standard_format)
            ws.set_row(r, 125)

        ## Data validation dropdown on col B for severity selection
        ws.data_validation(11, 1, 10000, 1, {
            'validate': 'list',
            'source':   ['C', 'H', 'M', 'L', 'B'],
            'ignore_blank': True,
        })

        ## Conditional formatting on col B so cell color updates when letter is edited
        self.apply_severity_conditional_format(ws, 'B12:B10000')

    def create_combined_vulnerability_ws(self, flat_summary):
        '''
        Fleet-wide "Software" tab matching the layout of the boss's
        FW_ASSESSMENT_Workbook_Sample.xlsx Software sheet: ONE flat,
        de-duplicated CVE list across every distinct PAN-OS version in the
        combined workbook (each CVE row notes which installed version(s)
        it applies to, like the sample's
        "CVE-2024-0012 ...\\n\\n10.2.7-h3"), with a single Installed /
        Recommended / EOL summary block at the top instead of one block
        per version.

        flat_summary: dict shaped like
        PanOsVulnerabilityLookup.build_fleet_flat_vulnerability_summary()'s
        return value: {installed_versions, recommendation_text, eol_text,
        findings: [{cve_id, title, severity, published, summary,
        affected_versions}]}.
        '''
        ws = self.initialize_worksheet('Software')
        ws.set_tab_color("#0070C0")

        ws.merge_range(0, 0, 0, 5, 'Software Vulnerability Summary', self.title_format)
        ws.set_row(0, 80)

        ws.set_column('A:A', width=75)
        ws.set_column('B:B', width=4)
        ws.set_column('C:C', width=80)
        ws.set_column('D:E', width=20)
        ws.set_column('F:F', width=150)

        findings = flat_summary.get('findings') or []
        sev_counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'best practice': 0}
        for finding in findings:
            key = finding.get('severity', '').lower()
            if key in sev_counts:
                sev_counts[key] += 1

        ws.merge_range(1, 0, 1, 2, "Executive Summary", self.header_format)
        ws.write(1, 3, "Severity", self.header_format)
        ws.write(1, 4, "Count", self.header_format)
        ws.write(1, 5, "Summary", self.header_format)
        ws.merge_range(2, 0, 6, 2, self.summary_data["vulnerability_summary"], self.severity_summary_format)

        ws.set_row(2, 90)
        ws.set_row(3, 90)
        ws.set_row(4, 90)
        ws.set_row(5, 90)
        ws.set_row(6, 90)
        ws.write(2, 3, 'Critical', self.severity_summary_format)
        ws.write(2, 4, sev_counts['critical'], self.severity_count_format)
        ws.write(2, 5, self.summary_data["critical_summary"], self.severity_summary_format)
        ws.write(3, 3, 'High', self.severity_summary_format)
        ws.write(3, 4, sev_counts['high'], self.severity_count_format)
        ws.write(3, 5, self.summary_data["high_summary"], self.severity_summary_format)
        ws.write(4, 3, 'Medium', self.severity_summary_format)
        ws.write(4, 4, sev_counts['medium'], self.severity_count_format)
        ws.write(4, 5, self.summary_data["medium_summary"], self.severity_summary_format)
        ws.write(5, 3, 'Low', self.severity_summary_format)
        ws.write(5, 4, sev_counts['low'], self.severity_count_format)
        ws.write(5, 5, self.summary_data["low_summary"], self.severity_summary_format)
        ws.write(6, 3, 'Best Practice', self.severity_summary_format)
        ws.write(6, 4, sev_counts['best practice'], self.severity_count_format)
        ws.write(6, 5, self.summary_data["bp_summary"], self.severity_summary_format)

        ## Single Installed/Recommended/EOL block covering every distinct
        ## version in the fleet (not one block per version)
        ws.write(7, 0, "Installed Software", self.header_format)
        ws.merge_range(7, 1, 7, 2, "Recommended Software", self.header_format)
        ws.merge_range(7, 3, 7, 5, "End-Of-Life (EOL), End-Of-Support (EOS)", self.header_format)
        installed_text = ', '.join(flat_summary.get('installed_versions') or []) or "Not Available"
        recommendation_text = flat_summary.get('recommendation_text') or "Not Available"
        eol_text = flat_summary.get('eol_text') or "Not Available"
        ws.write(8, 0, installed_text, self.standard_format)
        ws.merge_range(8, 1, 8, 2, recommendation_text, self.standard_format)
        ws.merge_range(8, 3, 8, 5, eol_text, self.standard_format)
        # Dynamic height: the recommendation/EOL text grows with the number of
        # distinct PAN-OS trains in the fleet, so a fixed 150pt row previously
        # either clipped multi-train text or left excess blank space for a
        # single-train fleet.
        row8_height = max(
            self._wrapped_text_row_height(installed_text, width_chars=75, min_height=150),
            self._wrapped_text_row_height(recommendation_text, width_chars=84, min_height=150),
            self._wrapped_text_row_height(eol_text, width_chars=190, min_height=150),
        )
        ws.set_row(8, row8_height)

        ## Write Vulnerability Headers
        ws.merge_range(9, 0, 9, 5, "Detailed Vulnerability Findings", self.header_format)
        ws.write(10, 0, "Known Issue", self.secondary_header_format)
        ws.write(10, 1, "Sev", self.secondary_header_format)
        ws.write(10, 2, "Published", self.secondary_header_format)
        ws.merge_range(10, 3, 10, 5, "Finding Summary / Recommendation", self.secondary_header_format)

        sev_format_map = {
            'critical':      self.severity_critical_format,
            'high':          self.severity_high_format,
            'medium':        self.severity_medium_format,
            'low':           self.severity_low_format,
            'best practice': self.severity_bp_format,
        }

        for i, finding in enumerate(findings):
            row = 11 + i
            sev_key = finding.get('severity', 'medium').lower()
            sev_label = sev_key[0].upper()
            fmt = sev_format_map.get(sev_key, self.severity_medium_format)
            affected = ', '.join(finding.get('affected_versions') or [])
            title_cell = finding.get('title', '')
            if affected:
                title_cell += f"\n\n{affected}"
            summary_text = finding.get('summary', '')
            ws.write(row, 0, title_cell, self.standard_format)
            ws.write(row, 1, sev_label, fmt)
            ws.write(row, 2, finding.get('published', ''), self.standard_format)
            ws.merge_range(row, 3, row, 5, summary_text, self.standard_format)
            row_height = max(
                self._wrapped_text_row_height(title_cell, width_chars=75, min_height=125),
                self._wrapped_text_row_height(summary_text, width_chars=190, min_height=125),
            )
            ws.set_row(row, row_height)

        ## Pre-populate 30 blank entry rows so full-row pastes land in pre-formatted cells
        next_row = 11 + len(findings)
        for r in range(next_row, next_row + 30):
            ws.write(r, 0, '', self.standard_format)
            ws.write(r, 1, '', self.standard_format)
            ws.write(r, 2, '', self.standard_format)
            ws.merge_range(r, 3, r, 5, '', self.standard_format)
            ws.set_row(r, 125)

        ws.data_validation(11, 1, 10000, 1, {
            'validate': 'list',
            'source':   ['C', 'H', 'M', 'L', 'B'],
            'ignore_blank': True,
        })

        self.apply_severity_conditional_format(ws, 'B12:B10000')

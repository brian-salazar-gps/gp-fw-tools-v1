import xlsxwriter
import os

# Shared overview paragraphs for the sample-style Configuration/Filtering
# combined finding-block tabs (create_combined_configuration_findings_ws /
# create_combined_rule_findings_ws). Vendor-agnostic language (no
# product-specific wording), so every vendor's workbook (Palo Alto,
# Fortinet, ASA) can use the same vetted overview text instead of each
# vendor module re-writing its own. Palo Alto additionally defines its own
# DECRYPTION_OVERVIEW_TEXT (no decryption-policy concept for Fortinet/ASA).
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
            
    def create_vulnerability_ws(self, vulnerability_findings=None, installed_version=None, recommended_version=None, eol_info=None, ws_name='Software'):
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

    # ------------------------------------------------------------------
    # Generic (single- or multi-unit) finding-block tabs: Top N Findings,
    # Data Caveats, In-Scope Inventory, Duplicate Objects, and the
    # sample-style combined Configuration/Filtering finding-block sheets.
    #
    # Originally written for Palo Alto (PaloAssessmentWorkbookV2) where
    # each "unit" is a real Panorama device-group. Promoted here largely
    # verbatim because none of this logic actually depends on anything
    # Palo-specific - a "unit" is just (label, firewalls, findings), and
    # a single-firewall vendor (Fortinet/ASA, no batch/device-group
    # concept) can call the exact same methods with a one-unit list
    # (unit label = that firewall's own hostname), the same way Palo's
    # own standalone (non-Panorama) single-file path already does (see
    # palo.py's _patch_standalone_rule_attribution). Palo Alto's own
    # PaloAssessmentWorkbookV2 subclass keeps its own copies of these
    # methods (identical logic) rather than being changed to call these
    # instead, so none of its already-shipped/tested behavior is at risk
    # of changing as a side effect of this generalization.
    # ------------------------------------------------------------------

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
        Filtering combined sheets so an entire severity tier's finding
        blocks can be collapsed/expanded at once via Excel's native
        row-grouping +/- controls) without changing its height when
        level is 0 - set_row's options dict isn't additive across calls
        (each call replaces the row's stored height/level/etc as a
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

    def convert_finding_ids_to_titles(self, finding_data, findings):
        finding_titles = [finding_data[finding]['title'] for finding in findings]
        return ',\n'.join(finding_titles)

    def _write_finding_block_header(self, ws, finding_id, finding_data, last_col, level=0):
        '''
        Shared SUMMARY/RECOMMENDATION block-header writer for the
        sample-style Configuration/Filtering worksheets: a severity-
        colored title row, then a SUMMARY row + paragraph, then a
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
        sample-style Configuration/Filtering worksheets. Returns the next
        free row.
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

    @staticmethod
    def build_aggregated_cfg_findings(units):
        '''
        Aggregator for CONFIGURATION findings (not rule-based, so there's
        no per-rule device_group/applicable_firewalls to read directly).

        units: list of (unit_label, firewalls, findings_dict) tuples -
        for a single-firewall vendor (no device-group/batch concept),
        pass exactly one tuple: (hostname, [hostname], findings_dict).
        Only findings_dict's key set (the finding IDs) is used here.

        Returns {finding_id: [{"device_group": unit_label, "firewalls":
        [...]}, ...]} suitable for create_combined_summary_worksheet /
        create_combined_configuration_findings_ws, with one entry per
        unit that triggered that finding.

        De-duplicates by (finding_id, unit_label) in case the same label
        appears in more than one units tuple.
        '''
        by_finding_dg: dict = {}
        order: dict = {}  # finding_id -> [unit_label, ...] in first-seen order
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
    def build_aggregated_rule_findings_by_name(rules):
        '''
        Aggregator for the sample-style Filtering finding-block
        worksheet: one row PER RULE NAME per finding, with a single
        AFFECTED DEVICE(S) list - groups by (finding_id, rule name),
        merging unit labels + firewalls from every rule sharing that
        exact name that triggered that finding (the same named rule can
        recur across many units, e.g. a Panorama device-group's rule
        redeployed by name, or - for a single-firewall vendor - just one
        rule dict per name on that one firewall).

        rules: list of rule dicts, each with 'name', 'findings' (list of
        finding IDs), and optionally 'device_group' / 'applicable_firewalls'
        (defaulting to '(none)' / [] if absent - callers for a vendor
        with no device-group concept should patch both to that
        firewall's own hostname before calling this, the same way Palo's
        standalone single-file path does).

        Returns {finding_id: [{"name": rule_name, "device_groups": [...],
        "firewalls": [...]}, ...]}, rows ordered by first appearance.
        '''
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
        Normalizes build_aggregated_cfg_findings'/build_aggregated_rule_findings_by_name's
        attribution-entry shapes into a single (metric_count,
        device_groups, firewalls) tuple so a finding from either
        aggregator can be ranked/displayed the same way. See
        PaloAssessmentWorkbookV2's original docstring for the full
        rationale (unchanged here).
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
        "Top N Findings" ranking. Ranks every finding that fired anywhere
        in the assessment by severity first (Critical > High > Medium >
        Low > Best Practice), then by breadth of impact (see
        _summarize_finding_attribution) as a tiebreaker within a severity
        tier.

        sections: list of (source_label, finding_data, aggregated)
        tuples, one per sheet, e.g.:
            [('Configuration', wb.configuration_finding_data, cfg_aggregated),
             ('Filtering', wb.filtering_finding_data, filtering_aggregated)]

        extra_candidates: optional list of pre-built finding dicts
        (shaped exactly like this method's own output rows) to fold into
        the ranking alongside `sections` - for finding sources that don't
        fit the finding_data/aggregated shape (e.g. CVE/EOL findings).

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
        Configuration/Filtering sheets' per-finding blocks), ranked #1
        (most severe/impactful) to #N, with an extra IMPACT block showing
        which sheet it came from and how many rows/units/firewalls it
        affects.

        ranked_findings: build_top_findings' return value (already
        ranked and sliced to the desired top N) - this method just
        renders it.
        '''
        ws = self.initialize_worksheet(ws_name)
        ws.set_tab_color('#C00000')
        last_col = 4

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
            "(number of affected rules/units) as a tiebreaker within each severity "
            "tier. Every finding should still be independently validated by an analyst before "
            "being presented as final - see each source sheet's own STATUS column.\n\n"
            "Note on AFFECTED ROWS: this count matches how the finding is tallied on its own "
            "source sheet, which differs by source - Configuration counts one row per "
            "unit; Filtering counts one row per distinct rule NAME. The FIREWALLS list below "
            "always shows every individual firewall affected, regardless of how AFFECTED ROWS "
            "is counted.",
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

    def create_combined_configuration_findings_ws(self, cfg_finding_data, cfg_units, overview_text, ws_name='Configuration'):
        '''
        Sample-style "Configuration" worksheet: title/overview/severity-
        count block, then a "Jump To Finding" index grouped by severity,
        then one block per finding (severity-colored title + SUMMARY +
        RECOMMENDATION), then an AFFECTED DEVICE / STATUS / COMMENTS /
        DEVICE GROUP(S) table - one row per unit that triggered that
        finding. Every finding block's rows are tagged with an Excel
        row-outline level so an entire severity tier's findings can be
        collapsed/expanded as a single unit via Excel's native
        row-grouping +/- controls. STATUS is left 'Not Reviewed' and
        COMMENTS blank for manual analyst write-up.

        cfg_units: list of (unit_label, firewalls, findings_dict) tuples
        - see build_aggregated_cfg_findings, which this calls directly.

        ws_name: defaults to 'Configuration' (every existing caller's
        behavior, unchanged) - the mixed-vendor combined batch workbook
        passes a vendor-prefixed name instead (e.g. 'Palo - Configuration'),
        since Configuration stays per-vendor rather than shared there.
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
        Sample-style "Filtering" worksheet: title/overview/severity-count
        block, then a "Jump To Finding" index grouped by severity, then
        one block per finding, then a NAME / STATUS / AFFECTED DEVICE(S) /
        COMMENTS / DEVICE GROUP(S) table - one row per distinct rule NAME
        that triggered that finding, fanned out across every unit that
        rule name was seen on (see build_aggregated_rule_findings_by_name).
        Every finding block's rows are tagged with an Excel row-outline
        level so an entire severity tier's findings can be collapsed/
        expanded as a single unit. STATUS stays 'Not Reviewed' and
        COMMENTS stays blank for manual analyst write-up.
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

                is_last_in_tier = (i == len(tier_rows) - 1)
                if not is_last_in_tier:
                    self._set_row_outline(ws, current_row, None, 1)
                    self._set_row_outline(ws, current_row + 1, None, 1)
                current_row += 2
                self._combined_block_row = current_row

        self.apply_severity_conditional_format(ws, 'A6:A10000')

    def create_in_scope_inventory_ws(self, units, total_rules=None):
        '''
        "In-Scope Inventory" worksheet: one row per in-scope device.

        units: list of dicts, each with keys:
            device_name, model, pan_os, serial, mgmt_address, device_group,
            template, gp_agent, config_date, ha
        Any missing field is written as empty/"N/A" as given by the
        caller - this method just renders whatever it's given. (The
        'pan_os' key is named for its Palo Alto origin but is rendered
        under a vendor-neutral "OS Version" column header, since this
        method is shared by every vendor's workbook.)

        Optional per-unit key 'vendor': if ANY unit in the list carries
        this key (e.g. 'Palo Alto' / 'Fortinet' / 'Cisco ASA'), a leading
        "Vendor" column is rendered (units without it show blank) - used
        by the mixed-vendor combined batch workbook, where this ONE tab
        covers every vendor in the batch. Single-vendor callers that never
        set this key get the exact same layout as before (no Vendor
        column), so this is purely additive.

        Optional per-unit keys 'model_note' / 'pan_os_note' / 'serial_note'
        / 'mgmt_address_note' / 'config_date_note' / 'ha_note': if
        present, attached as an xlsxwriter cell comment on that row's
        corresponding cell AND registered in self._caveats (via
        _write_comment_and_log) - for flagging caveats about a specific
        value (e.g. a blank field that's genuinely absent from the
        source export, as opposed to a generation bug) both in-context
        (hovering the cell) and in the dedicated "Data Caveats" tab.

        total_rules: optional pre-formatted string written next to the
        'Total Rules:' label (column B).
        '''
        ws = self.initialize_worksheet('In-Scope Inventory')
        ws.set_tab_color("#002060")

        show_vendor = any(u.get('vendor') for u in units)
        offset = 1 if show_vendor else 0
        last_col = 9 + offset

        ws.merge_range(0, 0, 0, last_col, 'Inventory of Assessed Devices', self.title_format)
        ws.set_row(0, 80)

        headers = ['Device Name', 'Model', 'OS Version', 'Serial Number', 'MGMT Address',
                   'Device Group', 'Template', 'GP Agent', 'Config', 'HA']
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
                                             row_label=u.get('device_name', ''), field_label='OS Version',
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
        self._caveats (lazily initialized here if a subclass's __init__
        didn't already set it up), so it shows up both in-context
        (hovering the cell) and in the dedicated "Data Caveats" tab (see
        create_data_caveats_ws).

        vendor: optional - tags this caveat with a vendor label (e.g.
        'Palo Alto') so the combined batch workbook's one shared "Data
        Caveats" tab can show which vendor each row came from (see that
        method's VENDOR column).
        '''
        if not hasattr(self, '_caveats'):
            self._caveats = []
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
        Reusable "Data Caveats" worksheet. One row per caveat registered
        via _write_comment_and_log (e.g. a blank MGMT Address or a Model
        of "N/A" caused by a genuine source-export gap rather than a
        report bug), gathered from every sheet in the workbook into one
        visible, scrollable list.

        Call this LAST, after every other create_*_ws method that might
        register a caveat, so self._caveats is complete. If no caveats
        were registered, still writes the sheet with just a "no data
        caveats were flagged" row rather than skipping it.

        If any registered caveat carries a 'vendor' tag (see
        _write_comment_and_log), a leading VENDOR column is rendered -
        used by the combined batch workbook, where this ONE tab covers
        every vendor's caveats (all sourced from the one shared In-Scope
        Inventory tab). Single-vendor callers that never tag a vendor
        get the exact same layout as before.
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
        Renders a list of names (firewalls, units, object names, etc.) as
        one name per line instead of a single comma-separated run-on
        string. When prefix_count is True (the default), prepends a
        "(N)" count on its own first line.
        '''
        names = list(names)
        lines = [f"({len(names)})"] if prefix_count else []
        lines.extend(names)
        return '\n'.join(lines)

    @staticmethod
    def _list_cell_row_height(count, prefix_count=True, line_height=20, min_height=60, max_height=800):
        '''
        Row height (in points) tall enough to show every line
        _format_name_list produces for `count` names without clipping.
        Clamped to a sane max so one outlier list doesn't blow out the
        sheet.
        '''
        lines = count + (1 if prefix_count else 0)
        return max(min_height, min(max_height, line_height * max(lines, 1)))

    @staticmethod
    def find_duplicate_object_values(objects: dict) -> dict:
        '''
        Given {object_name: {'value': str, ...}} (or {object_name: str}),
        returns {duplicated_value: [object_name, ...]} for every value
        shared by 2+ differently-named objects.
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
        "Duplicate Address Objects"/"Duplicate Service Objects"
        worksheet: one section PER unit (firewall or device-group), each
        with its own 'DUPLICATED VALUE' / 'OBJECTS CONTAINING DUPLICATED
        VALUE' table - duplicate detection is scoped to that unit's own
        object set, not fleet-wide.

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

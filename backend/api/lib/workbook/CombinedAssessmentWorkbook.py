import os

from api.lib.workbook.AssessmentWorkbook import AssessmentWorkbook


class CombinedAssessmentWorkbook(AssessmentWorkbook):
    '''
    ONE xlsxwriter workbook (.xlsx) shared across every vendor present in a
    mixed-vendor combined batch (Palo Alto / Fortinet / Cisco ASA).

    This class itself only owns the THREE tabs that are shared/combined
    across every vendor in the batch (per boss's confirmed design):
    "Top 10 Findings", "In-Scope Inventory", and "Data Caveats" - all
    inherited unmodified from AssessmentWorkbook.

    Everything else (Configuration/Filtering/Decryption/Filtering Policy/
    Duplicate Objects) stays per-vendor, written with vendor-prefixed sheet
    names (e.g. "Palo - Filtering", "Fortinet - Filtering Policy") using
    each vendor's OWN existing workbook class (PaloAssessmentWorkbookV2 /
    FortinetAssessmentWorkbook / AsaAssessmentWorkbook) completely
    unmodified - see vendor_view(). This reuses every already-verified
    vendor-specific rule-row-writer/column-schema/finding-data-lookup
    exactly as the single-vendor batch endpoints do, rather than
    re-implementing any of that logic a third time.
    '''

    def __init__(self, filename):
        self.filename = os.path.abspath(os.path.join(os.path.dirname(__file__), 'output', filename)) + '.xlsx'
        self.wb = self.initialize_workbook()
        self.initialize_formatting()
        # Shared Data Caveats registry - every vendor_view() instance below
        # is handed THIS SAME list object (not a copy), so a caveat logged
        # while writing any vendor's tabs still shows up in this one
        # combined "Data Caveats" tab.
        self._caveats = []

    def vendor_view(self, workbook_cls):
        '''
        Returns a `workbook_cls` (PaloAssessmentWorkbookV2 /
        FortinetAssessmentWorkbook / AsaAssessmentWorkbook) instance that
        writes into THIS SAME underlying xlsxwriter Workbook/.xlsx file,
        instead of creating its own - so every one of that vendor's
        existing per-vendor tab-writing methods (e.g.
        create_combined_configuration_findings_ws,
        add_filtering_complete_ruleset_as_reviewed) can be called exactly
        as the single-vendor batch endpoints already call them, just with
        a vendor-prefixed ws_name argument so sheet names don't collide
        across vendors in this one workbook.

        Bypasses workbook_cls.__init__ (which would create its OWN
        xlsxwriter Workbook/file) via __new__, then wires up exactly the
        state __init__ would have set: filename, wb, formatting, finding
        data (if the class loads any - Palo/Fortinet do, ASA doesn't), and
        the shared _caveats list.

        IMPORTANT: never call .save() on the returned view - only the
        outer CombinedAssessmentWorkbook owns closing the shared workbook
        (see save()). Calling a view's own create_vulnerability_ws() is
        also not supported (Software tab is out of scope for the combined
        workbook in this version - see RELEASE_NOTES.md).
        '''
        view = workbook_cls.__new__(workbook_cls)
        view.filename = self.filename
        view.wb = self.wb
        view.initialize_formatting()
        if hasattr(view, 'get_finding_data'):
            view.get_finding_data()
        view._caveats = self._caveats
        return view

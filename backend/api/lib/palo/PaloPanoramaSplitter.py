"""
Splits a Panorama configuration export into per-firewall-group assessment
units, so batch assessment output can attribute findings to a specific
device-group/firewall-group instead of flattening every device-group's
rules together into one undifferentiated list.

Background (confirmed against a real Panorama export):
  - Security/decryption POLICY rules are scoped by <device-group>. Each
    device-group's XML lists the member firewall serials under
    device-group/entry/devices/entry.
  - CONFIGURATION-level settings (telnet/http disabled, password policy,
    NTP, DNS, logging, etc.) are scoped by <template>, and each firewall's
    effective config-level settings come from merging every template in
    its <template-stack>, in the stack's listed order.
  - <shared> pre/post-rulebase rules apply to every device-group and must
    be unioned into each device-group's rule list.
  - Device-groups and template-stacks are usually — but not always —
    named identically (e.g. device-group "us-fl-lakeland" <-> stack
    "us-fl-lakeland_stack"). We match by device-group name being a prefix
    of the stack name (stripping a trailing "_stack"/"-stack") rather than
    assuming an exact match, then fall back to matching on shared member
    serials if the name heuristic finds nothing.

This module only reads/reshapes XML. It does not run any audit checks —
see palo.py's batch endpoint for how these outputs are fed into the
existing PaloAuditSecurityPolicy / PaloAuditDecryptionPolicy / PaloAuditConfiguration
classes.
"""

import xml.etree.ElementTree as ET
from typing import Dict, List, Optional


def get_device_groups(root: ET.Element) -> List[str]:
    return [dg.attrib['name'] for dg in root.findall('devices/entry/device-group/entry')]


def get_device_group_member_serials(root: ET.Element, device_group: str) -> List[str]:
    dg = root.find(f"devices/entry/device-group/entry[@name='{device_group}']")
    if dg is None:
        return []
    return [d.attrib['name'] for d in dg.findall('devices/entry')]


def find_direct_device_group_for_serial(root: ET.Element, serial: str) -> Optional[str]:
    """
    Returns the name of the device-group that lists `serial` as a DIRECT
    member (devices/entry/device-group/entry/devices/entry), or None if no
    device-group claims it directly.

    Used for Configuration/template-finding attribution: unlike security/
    decryption rules (which inherit down the device-group hierarchy via
    <shared> and ancestor loc= rules - see get_device_group_subtree_serials),
    a firewall's effective CONFIGURATION comes from its own template-stack,
    which in every Primo Brands sample observed is matched 1:1 to the
    firewall's own direct (not ancestor) device-group - so direct
    membership, not full subtree, is the right scope for "which other
    firewalls share this firewall's config template" attribution.
    """
    for dg in get_device_groups(root):
        if serial in get_device_group_member_serials(root, dg):
            return dg
    return None


def get_device_group_parents(root: ET.Element) -> Dict[str, Optional[str]]:
    """
    Returns {device_group_name: parent_device_group_name_or_None}.

    The parent-dg relationship is ONLY present under the read-only mirror of
    the device-group tree (devices/entry/device-group/entry has no
    <parent-dg>; readonly/devices/entry/device-group/entry does, for every
    non-root device-group) - confirmed against a real Panorama export where
    the direct path's <parent-dg> was consistently absent/None for every
    entry. Device-groups with no <parent-dg> (root-level groups like
    "pwna-firewalls") map to None.
    """
    parents = {}
    for dg in root.findall('readonly/devices/entry/device-group/entry'):
        name = dg.attrib['name']
        parent_el = dg.find('parent-dg')
        parents[name] = parent_el.text if parent_el is not None else None
    # Device-groups that only exist on the direct (non-readonly) path, with
    # no readonly counterpart, are treated as having no parent rather than
    # being silently dropped from the hierarchy.
    for dg in root.findall('devices/entry/device-group/entry'):
        name = dg.attrib['name']
        parents.setdefault(name, None)
    return parents


def get_device_group_subtree_serials(root: ET.Element, device_group: str) -> List[str]:
    """
    Returns every member firewall serial for device_group AND all of its
    descendant device-groups in the hierarchy (per get_device_group_parents).

    This matters because a rule authored in an ancestor device-group (e.g.
    "pwna-plants") is inherited by every descendant device-group's member
    firewalls (e.g. "us-ar-hotsprings"'s two firewalls), not just
    "pwna-plants"'s own direct members (which may be empty - organizational
    device-groups commonly have zero direct members, all firewalls living
    in leaf device-groups further down the tree).
    """
    parents = get_device_group_parents(root)
    children: Dict[str, List[str]] = {}
    for name, parent in parents.items():
        if parent:
            children.setdefault(parent, []).append(name)

    all_dg_names = {dg.attrib['name'] for dg in root.findall('devices/entry/device-group/entry')} | set(parents)

    def _collect(name: str, seen: set) -> set:
        if name in seen:
            return set()
        seen.add(name)
        serials = set(get_device_group_member_serials(root, name)) if name in all_dg_names else set()
        for child in children.get(name, []):
            serials |= _collect(child, seen)
        return serials

    return sorted(_collect(device_group, set()))


def annotate_rules_with_applicable_firewalls(rules: List[dict], root: ET.Element,
                                                serial_to_hostname: Dict[str, str]) -> None:
    """
    Mutates each rule dict's 'applicable_firewalls' field in place, using
    its 'device_group' field (set from the loc= attribute by
    PaloConfiguration.parse_policy_rule) to look up every firewall hostname
    under that device-group's subtree. Rules with no device_group (e.g.
    standalone configs, or rules whose loc didn't resolve to a known
    device-group) are left with an empty list.

    Caches subtree serial lookups per device-group since the same
    device-group typically appears on many rules.
    """
    subtree_cache: Dict[str, List[str]] = {}
    for rule in rules:
        dg = rule.get('device_group')
        if not dg:
            continue
        if dg not in subtree_cache:
            subtree_cache[dg] = get_device_group_subtree_serials(root, dg)
        serials = subtree_cache[dg]
        rule['applicable_firewalls'] = [serial_to_hostname.get(s, s) for s in serials]


def get_template_stacks(root: ET.Element) -> Dict[str, Dict]:
    """Returns {stack_name: {"templates": [...], "member_serials": [...]}}"""
    stacks = {}
    for stack in root.findall('devices/entry/template-stack/entry'):
        name = stack.attrib['name']
        templates = [t.text for t in stack.findall('templates/member') if t.text]
        members = [d.attrib['name'] for d in stack.findall('devices/entry')]
        stacks[name] = {"templates": templates, "member_serials": members}
    return stacks


def match_stack_for_device_group(device_group: str, stacks: Dict[str, Dict],
                                    dg_member_serials: List[str]) -> Optional[str]:
    """
    Finds the template-stack that corresponds to a device-group.

    Primary heuristic: name match (stack name is the device-group name with
    an optional _stack/-stack suffix). Falls back to serial-overlap if no
    name match is found, since some environments name these independently.
    """
    dg_lower = device_group.lower()
    for stack_name in stacks:
        base = stack_name.lower()
        for suffix in ('_stack', '-stack'):
            if base.endswith(suffix):
                base = base[: -len(suffix)]
                break
        if base == dg_lower:
            return stack_name

    if dg_member_serials:
        dg_serial_set = set(dg_member_serials)
        best_match, best_overlap = None, 0
        for stack_name, info in stacks.items():
            overlap = len(dg_serial_set & set(info["member_serials"]))
            if overlap > best_overlap:
                best_match, best_overlap = stack_name, overlap
        return best_match

    return None


def build_serial_to_hostname_map(per_firewall_filenames: List[str]) -> Dict[str, str]:
    """
    Per-firewall export filenames observed in the wild look like
    'us-fl-lakeland-fw01_021201030004.xml' — hostname, underscore, serial.
    Builds {serial: hostname} from a list of such filenames so device-groups
    and template-stacks (which only carry serials) can be labeled with the
    human-readable name instead of a raw serial number.

    Filenames that don't match the "<name>_<serial>.<ext>" shape are
    skipped silently — this is a best-effort labeling aid, not a required
    input. If nothing matches, callers fall back to raw serials/device-group
    names, which is always safe.
    """
    mapping = {}
    for fname in per_firewall_filenames:
        stem = fname.rsplit('.', 1)[0]
        if '_' not in stem:
            continue
        name_part, _, serial_part = stem.rpartition('_')
        if name_part and serial_part:
            mapping[serial_part] = name_part
    return mapping


def get_device_group_rules(root: ET.Element, device_group: str, rule_kind: str,
                              parse_policy_rule, applicable_firewalls: Optional[List[str]] = None) -> List[dict]:
    """
    rule_kind is 'security' or 'decryption'. Returns device-group pre+post
    rules UNIONED with <shared> pre+post rules of the same kind, since
    shared rules apply to every device-group. parse_policy_rule is
    PaloConfiguration.parse_policy_rule, passed in to avoid duplicating its
    per-rule field extraction logic here.

    Rules pulled this way come straight from a device-group/shared
    pre/post-rulebase element rather than a merged firewall config, so they
    carry no loc="..." attribute for parse_policy_rule to pick up. This
    fills in the 'device_group'/'applicable_firewalls' fields directly:
      - device-group-authored rules -> device_group=<device_group>
      - <shared>-authored rules     -> device_group='shared' (applies to
        every device-group, not just this one, but is still labeled with
        this call's applicable_firewalls since that's the audience of the
        workbook this function's result is being written into)
    applicable_firewalls is the caller-resolved list of hostnames in this
    device-group's subtree (its own members plus every descendant
    device-group's members) - left empty if not provided.
    """
    def _collect(scope_path: str) -> List[ET.Element]:
        return root.findall(f"{scope_path}/{rule_kind}/rules/entry")

    dg_pre  = _collect(f"devices/entry/device-group/entry[@name='{device_group}']/pre-rulebase")
    dg_post = _collect(f"devices/entry/device-group/entry[@name='{device_group}']/post-rulebase")
    shared_pre  = _collect("shared/pre-rulebase")
    shared_post = _collect("shared/post-rulebase")

    ordered = (
        [('shared', e) for e in shared_pre] +
        [(device_group, e) for e in dg_pre] +
        [(device_group, e) for e in dg_post] +
        [('shared', e) for e in shared_post]
    )
    parsed = []
    for i, (label, rule) in enumerate(ordered):
        parsed_rule = parse_policy_rule(rule, i)
        parsed_rule['device_group'] = label
        parsed_rule['applicable_firewalls'] = list(applicable_firewalls or [])
        parsed.append(parsed_rule)
    return parsed


class LayeredConfigView:
    """
    A drop-in replacement for a single ET.Element that PaloAuditConfiguration
    (and PaloConfiguration's own .find/.findall-based properties) can query
    exactly as before — but backed by MULTIPLE templates in a stack instead
    of one config tree.

    This deliberately does NOT attempt to physically merge the templates'
    XML into one tree (three earlier attempts at that each produced a
    different class of bug — broken traversal, then false-positive
    "conflicts" from unrelated sibling elements sharing a tag name, then
    noise from unrelated repeated <entry> elements sharing a leaf tag name).

    Instead, every .find()/.findall() call is run independently against
    each template's own untouched <config> element, in stack-priority
    order, and:
      - .find(path)    -> first template with a non-None result wins
                          (matches PAN-OS's "higher-priority template wins
                          for a given setting" behavior for singular
                          settings)
      - .findall(path) -> results from ALL templates are concatenated
                          (correct for list-like settings such as zones,
                          profiles, address objects, which genuinely
                          accumulate across a stack rather than override)

    This is safe specifically because every real query in
    PaloAuditConfiguration.py uses a './/...' (search-anywhere) path — see
    that file's grep output — so no absolute-path/section-attachment logic
    is needed at all; each template's own tree already has the right shape.
    """

    def __init__(self, template_configs: List[ET.Element]):
        # Priority order = list order (index 0 is highest priority, matching
        # the order templates are listed in a template-stack).
        self._templates = template_configs

    def find(self, path):
        for tmpl in self._templates:
            result = tmpl.find(path)
            if result is not None:
                return result
        return None

    def findall(self, path):
        results = []
        for tmpl in self._templates:
            results.extend(tmpl.findall(path))
        return results

    @property
    def attrib(self):
        # PaloConfiguration.version reads self.configuration.attrib['detail-
        # version'] (falling back to ['version'] on KeyError) — not a
        # meaningful single value for a layered view of multiple templates,
        # but both keys must exist so that property doesn't raise when
        # run_all_cfg_checks() enumerates every attribute via getattr(self,
        # name) for name in dir(self), which invokes property getters too.
        return {'detail-version': 'panorama-template-stack', 'version': 'panorama-template-stack'}


# The specific field paths PaloAuditConfiguration's checks query with
# .find() (i.e. queries expecting a SINGLE value, not a list). Extracted
# directly from that file (see grep in module history/tests) — this is a
# deliberately narrow, known-fields-only list, NOT a generic tree diff, so
# it cannot produce false positives from unrelated sibling elements that
# happen to share a tag name (which is what broke earlier attempts).
KNOWN_SINGLE_VALUE_FIELDS = [
    ".//deviceconfig/system/service/disable-telnet",
    ".//deviceconfig/system/service/disable-http",
    ".//deviceconfig/setting/management/idle-timeout",
    ".//deviceconfig/setting/management/admin-lockout/failed-attempts",
    ".//deviceconfig/setting/management/admin-lockout/lockout-time",
    ".//deviceconfig/setting/management/api/key/lifetime",
    ".//deviceconfig/setting/management/auto-acquire-commit-lock",
    ".//deviceconfig/setting/config/rematch",
    ".//deviceconfig/setting/logging/log-suppression",
    ".//deviceconfig/setting/tcp/urgent-data",
    ".//deviceconfig/setting/tcp/drop-zero-flag",
    ".//deviceconfig/setting/tcp/bypass-exceed-oo-queue",
    ".//deviceconfig/setting/tcp/check-timestamp-option",
    ".//deviceconfig/setting/tcp/strip-mptcp-option",
    ".//deviceconfig/system/login-banner",
    ".//deviceconfig/system/ntp-servers/primary-ntp-server/ntp-server-address",
    ".//deviceconfig/system/ntp-servers/secondary-ntp-server/ntp-server-address",
    ".//dns-setting/servers/primary",
    ".//dns-setting/servers/secondary",
    ".//setting/management/rule-require-description",
    ".//system/update-schedule/threats/recurring/every-30-mins/action",
    ".//system/update-schedule/anti-virus/recurring/hourly/action",
    ".//wildfire/report-benign-file",
    ".//wildfire/report-grayware-file",
]


def find_known_field_conflicts(template_configs: List[ET.Element], template_names: List[str]) -> List[str]:
    """
    For each field in KNOWN_SINGLE_VALUE_FIELDS, checks whether more than
    one template in the stack sets that EXACT field to DIFFERENT non-empty
    values. Returns a list of human-readable conflict descriptions (empty
    list if none found).

    This is intentionally narrow — only the fixed fields above are checked,
    each by its own exact absolute-from-config path — so it cannot flag
    unrelated elements (e.g. two different interfaces' <tag> values, or two
    different zones both having a <network> child) as a false conflict,
    which is what broke the two earlier general-purpose merge attempts.
    """
    conflicts = []
    for field_path in KNOWN_SINGLE_VALUE_FIELDS:
        contributions = []
        for tname, tmpl in zip(template_names, template_configs):
            el = tmpl.find(field_path)
            if el is not None and el.text is not None and el.text != '':
                contributions.append((tname, el.text))
        distinct_values = {v for _, v in contributions}
        if len(distinct_values) > 1:
            detail = ", ".join(f"{t}={v!r}" for t, v in contributions)
            conflicts.append(f"{field_path}: {detail}")
    return conflicts


def get_stack_template_configs(root: ET.Element, template_names: List[str]) -> List[ET.Element]:
    """
    Returns the <config> Element for each named template that actually
    exists in this Panorama file, in the same order as template_names
    (stack priority order). Templates referenced by a stack but missing
    from the file (shouldn't normally happen, but defensively handled) are
    skipped rather than raising.
    """
    configs = []
    for tname in template_names:
        cfg = root.find(f"devices/entry/template/entry[@name='{tname}']/config")
        if cfg is not None:
            configs.append(cfg)
    return configs

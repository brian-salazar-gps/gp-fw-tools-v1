import re, json

# Matches HTML artifacts that appear in browser-exported or sanitized configs
_HTML_ARTIFACTS = re.compile(r'<br\s*/?>|&lt;|&gt;|&amp;|&nbsp;', re.IGNORECASE)

def _clean_line(line: str) -> str:
    """Strip HTML artifacts and whitespace from a config line."""
    return _HTML_ARTIFACTS.sub('', line).strip()


class NestedDict(dict):
    def add_nested_key(self, dic: dict, keys: list):
        '''Iterative version — no recursion limit issues with deeply nested configs.'''
        current = dic
        for key in keys:
            if key not in current:
                current[key] = {}
            current = current[key]
        return True

    def add_nested_value(self, keys: str, value: str):
        current = self
        for key in keys:
            current = current[key]
        config_item, value = FortinetConfig.parse_set_command_into_value(value)
        if len(value) == 1:
            current[config_item] = value[0]
        else:
            current.setdefault(config_item, value)


_CONFIG_VERSION_RE = re.compile(r'^#config-version=([^-]+)-', re.IGNORECASE)
_CONFIG_VERSION_FULL_RE = re.compile(r'^#config-version=([^:]+):', re.IGNORECASE)
# e.g. "#config-version=FGT90G-7.4.11-FW-build2878-260126:..." -> model
# token (group 1, reused by `model` above) + FortiOS version (group 2).
_CONFIG_VERSION_MODEL_VERSION_RE = re.compile(r'^#config-version=([^-]+)-([^-]+)-', re.IGNORECASE)


class FortinetConfig:
    def __init__(self, configuration: str):
        # Keep the raw lines around (not just the parsed `config`/`edit`/`set`
        # tree) so we can read the `#config-version=` comment header, which
        # the block parser below ignores entirely since it isn't a
        # config/edit/set line.
        self._raw_lines = list(configuration)
        self.configuration = self.parse_full_configuration(configuration)

    @property
    def model(self):
        '''
        FortiGate config backups never include the device serial number
        (only `get system status` on a live device does), but the very
        first line of every backup is a `#config-version=` comment that
        encodes the model, e.g.:
            #config-version=FG100D-5.04-FW-build1064-160608:opmode=1:vdom=0
        Returns the model token (e.g. "FG100D"), or None if the header is
        missing or doesn't match the expected format.
        '''
        for line in self._raw_lines:
            match = _CONFIG_VERSION_RE.match(_clean_line(line))
            if match:
                return match.group(1)
        return None

    @property
    def os_version(self):
        '''
        Companion to `model` - the same `#config-version=` header comment
        also encodes the running FortiOS version in its second dash-
        separated field, e.g.:
            #config-version=FGT90G-7.4.11-FW-build2878-260126:opmode=0...
        Returns the version token (e.g. "7.4.11"), or None if the header
        is missing or doesn't match the expected format.
        '''
        for line in self._raw_lines:
            match = _CONFIG_VERSION_MODEL_VERSION_RE.match(_clean_line(line))
            if match:
                return match.group(2)
        return None

    @property
    def ha_enabled(self):
        '''
        No single boolean field marks HA status in a FortiGate config
        export - `config system ha` is always present (confirmed against
        a real customer config), but a standalone unit's block has no
        `set mode` key at all, while a unit that's part of an HA pair has
        `set mode a-a`/`set mode a-p` (and `set override enable/disable`,
        which only toggles config-sync priority within an already-formed
        pair - NOT whether HA is configured at all). Returns True if
        `set mode` is present, False if the `system ha` block exists
        without one, or None if the block itself is entirely absent
        (shouldn't normally happen, but guards against an unexpected
        config shape rather than guessing).
        '''
        for path in [
            self.configuration.get('system ha'),
            self.configuration.get('global', {}).get('system ha'),
        ]:
            if path is not None:
                return 'mode' in path
        return None

    @property
    def hostname(self):
        # Single-vdom: system global at top level
        # Multi-vdom:  system global under 'global'
        return (
            self.configuration.get('system global', {}).get('hostname', '') or
            self.configuration.get('global', {}).get('system global', {}).get('hostname', '')
        )

    @property
    def management_ip(self):
        for path in [
            self.configuration.get('system interface', {}),
            self.configuration.get('global', {}).get('system interface', {}),
        ]:
            for key in ('mgmt1', 'mgmt'):
                ip = path.get(key, {}).get('ip')
                if ip:
                    return ip.split(' ')[0]
        return 'None'

    @property
    def address_objects(self):
        return self.configuration.get('firewall address', {})

    @property
    def firewall_rules(self):
        return self.configuration.get('firewall policy', {})

    @property
    def interfaces(self):
        ifaces = self.configuration.get('system interface', {})
        if not ifaces:
            ifaces = self.configuration.get('global', {}).get('system interface', {})
        return [k for k, _ in ifaces.items()]

    @property
    def json(self):
        return json.dumps(self.configuration)

    @staticmethod
    def parse_set_command_into_value(set_command: str):
        m = re.search(r'(set )([\w-]*\s)([\S ]*)', set_command)
        return (m.group(2).strip(), m.group(3).strip())

    def parse_full_configuration(self, cfg: str):
        '''
        Parses both single-vdom and multi-vdom FortiGate configs.

        Multi-vdom configs use `config vdom` as a block separator between each
        vdom's configuration. We detect this and merge all vdoms' data into a
        single flat dictionary so the rest of the assessment logic works unchanged.
        '''
        cleaned_lines = [_clean_line(l) for l in cfg]

        # Detect multi-vdom: `config vdom` appears more than once
        vdom_section_count = sum(1 for l in cleaned_lines if l == 'config vdom')
        if vdom_section_count > 1:
            return self._parse_multivdom(cleaned_lines)
        return self._parse_flat(cleaned_lines)

    def _parse_flat(self, lines):
        '''Parse a single-vdom or global config section.'''
        parsed = NestedDict()
        indented_keys = []
        for line in lines:
            if not line:
                continue
            if line == 'end' or line == 'next':
                if indented_keys:
                    indented_keys.pop()
                continue
            if line.startswith('config '):
                indented_keys.append(line[7:])
                try:
                    parsed.add_nested_key(parsed, indented_keys)
                except (KeyError, TypeError):
                    indented_keys.pop()
            elif line.startswith('edit '):
                indented_keys.append(line.replace('"', '')[5:])
                try:
                    parsed.add_nested_key(parsed, indented_keys)
                except (KeyError, TypeError):
                    indented_keys.pop()
            elif line.startswith('set ') and indented_keys:
                try:
                    parsed.add_nested_value(indented_keys, line.replace('"', ''))
                except (KeyError, TypeError, AttributeError):
                    pass
        return parsed

    def _parse_multivdom(self, lines):
        '''
        Parse a multi-vdom config by splitting on `config vdom` boundaries,
        then merging all vdom sections into a single flat result dict so the
        existing assessment checks work without modification.

        Each vdom segment looks like:
            edit <vdom_name>
            config firewall policy
            ...
            end
            next

        We strip the `edit` / `next` wrapper so the contents merge flat.
        '''
        merged = NestedDict()

        # Split the line list into segments at each `config vdom` marker
        segments = []
        current = []
        for line in lines:
            if line == 'config vdom':
                if current:
                    segments.append(current)
                current = []
            else:
                current.append(line)
        if current:
            segments.append(current)

        for segment in segments:
            # Strip leading `edit <vdom_name>` so the content is flat
            stripped = []
            i = 0
            while i < len(segment):
                line = segment[i]
                if line.startswith('edit ') and i == 0:
                    # Skip the edit <vdom_name> opener — its matching 'next' will be
                    # treated as a normal end-of-block and is harmless
                    i += 1
                    continue
                stripped.append(line)
                i += 1
            parsed = self._parse_flat(stripped)
            self._deep_merge(merged, parsed)

        return merged

    @staticmethod
    def _deep_merge(base: dict, overlay: dict):
        '''Merge overlay into base in-place. Dicts are merged recursively.'''
        for key, val in overlay.items():
            if key in base and isinstance(base[key], dict) and isinstance(val, dict):
                FortinetConfig._deep_merge(base[key], val)
            else:
                base[key] = val

    def add_finding(self, finding_id: str, trigger: str):
        self.findings.setdefault(finding_id, trigger)

    def retrieve_service_group_values(self, group_name):
        return self.configuration.get("firewall service group", {}).get(group_name, {}).get("member", "")

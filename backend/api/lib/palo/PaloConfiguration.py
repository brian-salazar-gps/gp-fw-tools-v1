import xml.etree.ElementTree as ET
from typing import Optional, List, Dict
from api.lib.NetworkingFunctions import NetworkingFunctions


class PaloConfiguration(NetworkingFunctions):
    def __init__(self, xmlfile, vsys='vsys1', wan_zones=[], security_rules_override=None, decryption_rules_override=None):
        self.configuration = self._get_cfg(xmlfile)
        self.vsys = vsys
        # security_rules_override / decryption_rules_override let a caller
        # supply a pre-built rule list instead of the vsys-scoped/flat-fallback
        # lookup below. Used by the Panorama device-group splitter, which
        # builds a device-group's own (pre + post + shared) rule list before
        # constructing this class — the default lookup here has no way to
        # know which device-group's rules to isolate on its own.
        self.security_rules = security_rules_override if security_rules_override is not None else self.get_security_rules()
        self.decryption_rules = decryption_rules_override if decryption_rules_override is not None else self.get_decryption_rules()
        self.wan_zones = wan_zones

    # ------------------------------------------------------------------
    # Config type detection
    # ------------------------------------------------------------------

    @property
    def is_panorama(self) -> bool:
        '''Returns True if this configuration was exported from Panorama.'''
        # Panorama configs have <template> or <device-group> as direct children
        # of <devices><entry name="localhost.localdomain">.
        return bool(
            self.configuration.find('devices/entry/template/entry') is not None or
            self.configuration.find('devices/entry/device-group/entry') is not None
        )

    # ------------------------------------------------------------------
    # Basic device properties
    # ------------------------------------------------------------------

    @property
    def version(self):
        try:
            return self.configuration.attrib['detail-version']
        except KeyError:
            return self.configuration.attrib['version']

    @property
    def hostname(self):
        try:
            return self.configuration.find(".//deviceconfig/system/hostname").text
        except AttributeError:
            print("Hostname was None")
            return None

    @property
    def management_address(self):
        try:
            return self.configuration.find(".//deviceconfig/system/ip-address").text
        except AttributeError:
            print("Management address was none.")
            return None

    @property
    def management_subnet(self):
        try:
            return self.configuration.find(".//deviceconfig/system/netmask").text
        except AttributeError:
            print("Management subnet was none.")
            return None

    @property
    def management_gateway(self):
        try:
            return self.configuration.find(".//deviceconfig/system/default-gateway").text
        except AttributeError:
            print("Management gateway was none.")
            return None

    @property
    def primary_dns(self):
        try:
            return self.configuration.find(".//deviceconfig/system/dns-setting/servers/primary").text
        except AttributeError:
            print("Primary DNS was none.")
            return None

    @property
    def secondary_dns(self):
        try:
            return self.configuration.find(".//deviceconfig/system/dns-setting/servers/secondary").text
        except AttributeError:
            return None

    @property
    def ha_enabled(self) -> Optional[bool]:
        '''
        Returns True/False if a <deviceconfig/high-availability/enabled>
        element is present, or None if that element is entirely absent
        (e.g. a Panorama template-stack LayeredConfigView with no HA
        settings in any layer) - callers should render None as "Unknown"
        rather than treating it the same as a confirmed "No".
        '''
        node = self.configuration.find('.//deviceconfig/high-availability/enabled')
        if node is None or node.text is None:
            return None
        return node.text.strip().lower() == 'yes'

    # ------------------------------------------------------------------
    # Network interfaces
    # ------------------------------------------------------------------

    @property
    def ethernet_interfaces(self):
        return [interface.attrib["name"] for interface in self.configuration.findall('.//network/interface/ethernet/entry')]

    @property
    def tunnel_interfaces(self):
        return [tunnel.attrib["name"] for tunnel in self.configuration.findall(".//network/interface/tunnel/units/entry")]

    @property
    def aggregate_interfaces(self):
        return [ae.attrib["name"] for ae in self.configuration.findall(".//network/interface/aggregate-ethernet/entry")]

    # ------------------------------------------------------------------
    # Virtual systems
    # ------------------------------------------------------------------

    @property
    def zones(self):
        return [zone.attrib['name'] for zone in self.configuration.findall(f".//vsys/entry[@name='{self.vsys}']/zone/entry")]

    @property
    def virtual_systems(self) -> List[str]:
        '''Returns all vsys names found in the config.'''
        return [vsys.attrib['name'] for vsys in self.configuration.findall(".//devices/entry/vsys/entry")]

    @property
    def virtual_system(self):
        return self.vsys

    @virtual_system.setter
    def virtual_system(self, vsys):
        self.vsys = vsys if vsys in self.virtual_systems else 'vsys1'

    # ------------------------------------------------------------------
    # Panorama: templates
    # ------------------------------------------------------------------

    @property
    def panorama_templates(self) -> List[str]:
        '''Returns all template names defined in this Panorama config.'''
        return [t.attrib['name'] for t in self.configuration.findall('devices/entry/template/entry')]

    def get_template_config(self, template_name: str) -> Optional[ET.Element]:
        '''
        Returns the root <config> element for a named Panorama template,
        or None if the template does not exist.
        '''
        return self.configuration.find(f"devices/entry/template/entry[@name='{template_name}']/config")

    def get_template_system_settings(self, template_name: str) -> Optional[ET.Element]:
        '''
        Returns the <system> element from the deviceconfig block of a template.
        This contains NTP, DNS, login-banner, update-schedule, SNMP settings, etc.
        '''
        return self.configuration.find(
            f"devices/entry/template/entry[@name='{template_name}']/config/devices/entry/deviceconfig/system"
        )

    def get_template_tcp_settings(self, template_name: str) -> Optional[ET.Element]:
        '''Returns the <tcp> settings element from a template's deviceconfig.'''
        return self.configuration.find(
            f"devices/entry/template/entry[@name='{template_name}']/config/devices/entry/deviceconfig/setting/tcp"
        )

    def get_template_management_settings(self, template_name: str) -> Optional[ET.Element]:
        '''Returns the <management> settings element from a template's deviceconfig.'''
        return self.configuration.find(
            f"devices/entry/template/entry[@name='{template_name}']/config/devices/entry/deviceconfig/setting/management"
        )

    def get_template_wildfire_settings(self, template_name: str) -> Optional[ET.Element]:
        '''Returns the <wildfire> settings element from a template's deviceconfig.'''
        return self.configuration.find(
            f"devices/entry/template/entry[@name='{template_name}']/config/devices/entry/deviceconfig/setting/wildfire"
        )

    def get_template_zones(self, template_name: str) -> List[str]:
        '''Returns all zone names defined in any vsys within a template.'''
        return [
            z.attrib['name']
            for z in self.configuration.findall(
                f"devices/entry/template/entry[@name='{template_name}']/config/devices/entry/vsys/entry/zone/entry"
            )
        ]

    def get_template_network(self, template_name: str) -> Optional[ET.Element]:
        '''Returns the <network> element from a template.'''
        return self.configuration.find(
            f"devices/entry/template/entry[@name='{template_name}']/config/devices/entry/network"
        )

    def get_all_templates_summary(self) -> List[dict]:
        '''
        Returns a list of summary dicts for every template, including name and
        which template-stacks reference it.
        '''
        summaries = []
        for tmpl in self.configuration.findall('devices/entry/template/entry'):
            name = tmpl.attrib['name']
            stacks = [
                stack.attrib['name']
                for stack in self.configuration.findall('devices/entry/template-stack/entry')
                if stack.find(f"templates/member[.='{name}']") is not None
            ]
            summaries.append({'name': name, 'stacks': stacks})
        return summaries

    # ------------------------------------------------------------------
    # Panorama: device groups
    # ------------------------------------------------------------------

    @property
    def panorama_device_groups(self) -> List[str]:
        '''Returns all device-group names defined in this Panorama config.'''
        return [dg.attrib['name'] for dg in self.configuration.findall('devices/entry/device-group/entry')]

    def get_device_group_security_rules(self, device_group: str) -> List[dict]:
        '''
        Returns all pre-rulebase security rules for the given device-group.
        Post-rulebase rules are also collected and appended after pre rules.
        '''
        pre_rules = [
            self.parse_policy_rule(rule, i)
            for i, rule in enumerate(
                self.configuration.findall(
                    f"devices/entry/device-group/entry[@name='{device_group}']/pre-rulebase/security/rules/entry"
                )
            )
        ]
        post_rules = [
            self.parse_policy_rule(rule, len(pre_rules) + i)
            for i, rule in enumerate(
                self.configuration.findall(
                    f"devices/entry/device-group/entry[@name='{device_group}']/post-rulebase/security/rules/entry"
                )
            )
        ]
        return pre_rules + post_rules

    def get_device_group_decryption_rules(self, device_group: str) -> List[dict]:
        '''Returns pre + post rulebase decryption rules for the given device-group.'''
        pre_rules = [
            self.parse_policy_rule(rule, i)
            for i, rule in enumerate(
                self.configuration.findall(
                    f"devices/entry/device-group/entry[@name='{device_group}']/pre-rulebase/decryption/rules/entry"
                )
            )
        ]
        post_rules = [
            self.parse_policy_rule(rule, len(pre_rules) + i)
            for i, rule in enumerate(
                self.configuration.findall(
                    f"devices/entry/device-group/entry[@name='{device_group}']/post-rulebase/decryption/rules/entry"
                )
            )
        ]
        return pre_rules + post_rules

    def get_device_group_address_objects(self, device_group: str) -> dict:
        '''Returns address objects scoped to a device-group.'''
        address_objects = {}
        for address in self.configuration.findall(
            f"devices/entry/device-group/entry[@name='{device_group}']/address/entry"
        ):
            name = address.attrib['name']
            result = self._parse_address_element(address)
            if result:
                object_type, value = result
                address_objects[name] = {
                    'object_type': object_type,
                    'value': value,
                    'description': address.find('description').text if address.find('description') is not None else '',
                    'tags': [tag.text for tag in address.findall('tag/member')],
                }
        return address_objects

    def get_device_group_service_objects(self, device_group: str) -> dict:
        '''
        Returns service objects scoped to a device-group, keyed by name:
        {name: {'protocol': 'tcp'|'udp', 'port': str, 'value': 'tcp:443'}}.

        value is a normalized "<protocol>:<port>" string (matching the
        boss's FW_ASSESSMENT_Workbook_Sample.xlsx's Duplicate Service
        Objects sheet's DUPLICATED VALUE format, e.g. 'udp:5060'),
        suitable for duplicate-detection the same way
        get_device_group_address_objects' 'value' field is used.
        '''
        service_objects = {}
        for service in self.configuration.findall(
            f"devices/entry/device-group/entry[@name='{device_group}']/service/entry"
        ):
            result = self._parse_service_element(service)
            if result:
                service_objects[service.attrib['name']] = result
        return service_objects

    def get_service_objects(self, vsys='vsys1') -> dict:
        '''
        vsys-scoped equivalent of get_device_group_service_objects, for
        standalone firewalls. Falls back to a flat search if the vsys path
        is empty (device-state exports have no <vsys> wrapper - same
        fallback pattern as get_address_objects).
        '''
        service_entries = self.configuration.findall(f".//vsys/entry[@name='{vsys}']/service/entry")
        if not service_entries:
            service_entries = self.configuration.findall(".//service/entry")

        service_objects = {}
        for service in service_entries:
            result = self._parse_service_element(service)
            if result:
                service_objects[service.attrib['name']] = result
        return service_objects

    def _parse_service_element(self, service: ET.Element):
        '''Extracts {'protocol', 'port', 'value'} from a <service><entry> XML element. Returns None if unresolvable.'''
        protocol_node = service.find('protocol')
        if protocol_node is None:
            return None
        for proto in ('tcp', 'udp'):
            proto_node = protocol_node.find(proto)
            if proto_node is None:
                continue
            port_node = proto_node.find('port')
            if port_node is None or not port_node.text:
                continue
            return {'protocol': proto, 'port': port_node.text, 'value': f"{proto}:{port_node.text}"}
        return None

    def get_device_group_address_groups(self, device_group: str) -> dict:
        '''Returns static address groups scoped to a device-group.'''
        groups = {}
        for group in self.configuration.findall(
            f"devices/entry/device-group/entry[@name='{device_group}']/address-group/entry"
        ):
            if group.find('static') is None:
                continue
            groups[group.attrib['name']] = [m.text for m in group.findall('static/member')]
        return groups

    def get_all_device_groups_summary(self) -> List[dict]:
        '''
        Returns a list of summary dicts for every device-group, including
        rule counts and object counts.
        '''
        summaries = []
        for dg in self.configuration.findall('devices/entry/device-group/entry'):
            name = dg.attrib['name']
            pre_sec = len(dg.findall('pre-rulebase/security/rules/entry'))
            post_sec = len(dg.findall('post-rulebase/security/rules/entry'))
            pre_dec = len(dg.findall('pre-rulebase/decryption/rules/entry'))
            post_dec = len(dg.findall('post-rulebase/decryption/rules/entry'))
            addr_objects = len(dg.findall('address/entry'))
            addr_groups = len(dg.findall('address-group/entry'))
            summaries.append({
                'name': name,
                'security_rules': pre_sec + post_sec,
                'decryption_rules': pre_dec + post_dec,
                'address_objects': addr_objects,
                'address_groups': addr_groups,
            })
        return summaries

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _xml_to_string(et_element: ET.Element) -> str:
        if et_element is not None:
            return ET.tostring(et_element, encoding='unicode', method='xml')
        return "Config not found"

    def _get_cfg(self, xmldata):
        if isinstance(xmldata, str):
            return ET.fromstring(xmldata)
        if isinstance(xmldata, ET.Element):
            return xmldata
        # Duck-typed proxy objects (e.g. PaloPanoramaSplitter.LayeredConfigView)
        # expose the same .find()/.findall() interface as ET.Element without
        # being one — used when a caller needs .configuration to be backed
        # by multiple merged template trees rather than a single parsed XML
        # document. Accepted here rather than via isinstance, since the
        # proxy intentionally isn't an ET.Element subclass.
        if hasattr(xmldata, 'find') and hasattr(xmldata, 'findall'):
            return xmldata
        raise Exception(f"Configuration was not an instance of str or ET.Element\nType: {type(xmldata)}")

    def _parse_address_element(self, address: ET.Element):
        '''Extracts (object_type, value) from an address XML element. Returns None if unresolvable.'''
        object_type = value = None
        if address.find('fqdn') is not None:
            object_type, value = 'fqdn', address.find('fqdn').text
        if address.find('ip-netmask') is not None:
            object_type, value = 'ip-netmask', address.find('ip-netmask').text
        if address.find('ip-range') is not None:
            object_type, value = 'ip-range', address.find('ip-range').text
        if address.find('ip-wildcard') is not None:
            object_type, value = 'ip-wildcard', address.find('ip-wildcard').text
        if object_type is None:
            return None
        return (object_type, value)

    # ------------------------------------------------------------------
    # User accounts
    # ------------------------------------------------------------------

    def get_local_user_accounts(self):
        return [user for user in self.configuration.findall('mgt-config/users/entry')]

    # ------------------------------------------------------------------
    # Zones
    # ------------------------------------------------------------------

    def get_zones(self) -> List[str]:
        '''
        Returns a list of zone names for the specified vsys.

        vsys (str) The name of the virtual system containing the zones.  The default is vsys1
        '''
        return [zone.attrib['name'] for zone in self.configuration.findall(f".//vsys/entry[@name='{self.vsys}']/zone/entry")]

    # ------------------------------------------------------------------
    # Address objects (vsys-scoped)
    # ------------------------------------------------------------------

    def get_address_objects(self, vsys='vsys1') -> dict:
        '''
        Returns a dictionary using the address object name as the key.

        vsys (str) The name of the virtual system containing the objects.  The default is vsys1

        returns {
            'address_obj_name': {
                name: str,
                description: str,
                tags: List[str],
                value: str
            }
        }

        Falls back to a flat (non-vsys-scoped) search if the vsys path is
        empty - device-state exports' sp-config.xml has no <vsys> wrapper
        around its <address> entries (same fallback pattern as
        get_security_rules/get_decryption_rules).
        '''
        address_entries = self.configuration.findall(f".//vsys/entry[@name='{vsys}']/address/entry")
        if not address_entries:
            address_entries = self.configuration.findall(".//address/entry")

        address_objects = {}
        for address in address_entries:
            result = self._parse_address_element(address)
            if not result:
                continue
            object_type, value = result
            address_objects[address.attrib['name']] = {
                'object_type': object_type,
                'value': value,
                'description': address.find('description').text if address.find('description') is not None else '',
                'tags': [tag.text for tag in address.findall('tag/member')],
            }

        return address_objects

    def get_address_object_value(self, name: str):
        address = self.configuration.find(
            f".//vsys/entry[@name='{self.vsys}']/address/entry[@name='{name}']")
        if address is None:
            return None
        return self._parse_address_element(address)

    def get_static_address_group_objects(self, vsys='vsys1') -> dict:
        address_group_objects = {}
        for address_group in self.configuration.findall(f".//vsys/entry[@name='{vsys}']/address-group/entry"):
            if address_group.find('static') is None:
                continue
            name = address_group.attrib['name']
            members = [member.text for member in address_group.findall('static/member')]
            address_group_objects[name] = members
        return address_group_objects

    def get_all_address_group_items(self, group_name: str):
        addresses = self.configuration.findall(
            f".//vsys/entry[@name='{self.vsys}']/address-group/entry[@name='{group_name}']/static/member")
        return addresses

    def flatten_rule_source_and_destination_addresses(self, addresses: List[str]):
        '''
        Takes a list of configured address string(s) which will either be an ip address,
        address object, address-group object, or fqdn.

        Returns a combined list of all of the object values (ip-address or fqdn)
        '''
        cumulative_addresses = []
        for address in addresses:
            if address in self.get_static_address_group_objects():
                cumulative_addresses.extend([self.get_address_object_value(
                    addr.text)[1] for addr in self.get_all_address_group_items(address)])
                continue
            if address in self.get_address_objects():
                cumulative_addresses.append(
                    self.get_address_object_value(address)[1])
                continue
            cumulative_addresses.append(address)
        return cumulative_addresses

    # ------------------------------------------------------------------
    # VPN crypto profiles
    # ------------------------------------------------------------------

    def get_ipsec_crypto_profiles(self):
        return [profile.attrib['name'] for profile in self.configuration.findall(".//network/ike/crypto-profiles/ipsec-crypto-profiles/entry")]

    def get_ike_crypto_profiles(self):
        return [profile.attrib['name'] for profile in self.configuration.findall(".//network/ike/crypto-profiles/ike-crypto-profiles/entry")]

    # ------------------------------------------------------------------
    # Policy rules
    # ------------------------------------------------------------------

    def get_decryption_rules(self):
        '''
        Returns vsys-scoped decryption rules. Falls back to flat path for
        configs that do not use vsys scoping.
        '''
        vsys_rules = self.configuration.findall(
            f".//vsys/entry[@name='{self.vsys}']/rulebase/decryption/rules/entry"
        )
        if vsys_rules:
            return [self.parse_policy_rule(rule, i) for i, rule in enumerate(vsys_rules)]
        # Fallback for configs where decryption rules live at the flat path
        flat_rules = self.configuration.findall(".//decryption/rules/entry")
        return [self.parse_policy_rule(rule, i) for i, rule in enumerate(flat_rules)]

    def get_security_rules(self):
        '''
        Returns vsys-scoped security rules. Falls back to flat path for
        configs that do not use vsys scoping.
        '''
        vsys_rules = self.configuration.findall(
            f".//vsys/entry[@name='{self.vsys}']/rulebase/security/rules/entry"
        )
        if vsys_rules:
            return [self.parse_policy_rule(rule, i) for i, rule in enumerate(vsys_rules)]
        flat_rules = self.configuration.findall(".//security/rules/entry")
        if flat_rules:
            return [self.parse_policy_rule(rule, i) for i, rule in enumerate(flat_rules)]
        return []

    def parse_policy_rule(self, xml_rule_entity: ET.Element, index):
        '''
        Parses a rule from the xml entity and return it as a dictionary.
        '''
        return {
            'uuid': xml_rule_entity.attrib.get('uuid', ''),
            'id': index,
            'name': xml_rule_entity.attrib['name'],
            'services': [service.text for service in xml_rule_entity.findall('service/member')],
            'application': [app.text for app in xml_rule_entity.findall('application/member')],
            'categories': [category.text for category in xml_rule_entity.findall('category/member')],
            'type': xml_rule_entity.find('type/*').tag if xml_rule_entity.find('type/*') is not None else '',
            'src_zones': [zone.text for zone in xml_rule_entity.findall('from/member')],
            'dst_zones': [zone.text for zone in xml_rule_entity.findall('to/member')],
            'src_addresses': [address.text for address in xml_rule_entity.findall('source/member')],
            'dst_addresses': [address.text for address in xml_rule_entity.findall('destination/member')],
            'src_users': [user.text for user in xml_rule_entity.findall('source-user/member')],
            'src_hip': [hip.text for hip in xml_rule_entity.findall('source-hip-user/member')],
            'dst_hip': [hip.text for hip in xml_rule_entity.findall('destination-hip-user/member')],
            'action': xml_rule_entity.find('action').text if xml_rule_entity.find('action') is not None else '',
            'log_setting': xml_rule_entity.find('log-setting').text if xml_rule_entity.find('log-setting') is not None else '',
            'disabled': xml_rule_entity.find('disabled').text if xml_rule_entity.find('disabled') is not None else 'no',
            'profile': xml_rule_entity.find('profile').text if xml_rule_entity.find('profile') is not None else '',
            'description': xml_rule_entity.find('description').text if xml_rule_entity.find('description') is not None else '',
            'tags': [tag.text for tag in xml_rule_entity.findall('tag/member')],
            'profile_setting': self.parse_profile_settings(xml_rule_entity.find('profile-setting')),
            # Populated from the rule element's loc="<device-group>" attribute,
            # present on every rule in a firewall's MERGED/effective config
            # (e.g. a device-state export's sp-config.xml) to record which
            # device-group originally authored it. Empty for configs that
            # don't carry this attribute (standalone firewall configs, or
            # rules read directly from a device-group's own pre/post-rulebase
            # in a raw Panorama export, where the scope is implied by the XML
            # path instead - callers with that context, e.g.
            # PaloPanoramaSplitter.get_device_group_rules, set this explicitly).
            'device_group': xml_rule_entity.attrib.get('loc', ''),
            # Hostnames of firewalls this rule's device_group applies to.
            # Left empty here - populated by a caller that has the Panorama
            # device-group hierarchy + serial-to-hostname mapping on hand
            # (see PaloPanoramaSplitter.annotate_rules_with_applicable_firewalls).
            'applicable_firewalls': [],
            'findings': []
        }

    def parse_profile_settings(self, xml_profile_setting_entity: ET.Element) -> list:
        if xml_profile_setting_entity is None:
            return []
        return [
            member.text for member in xml_profile_setting_entity.findall('*/member')]

    def get_security_profiles_by_security_profile_group_name(self, group_name: str) -> dict:
        group_cfg = self.configuration.find(
            f'.//profile-group/entry[@name="{group_name}"]')
        if group_cfg is None:
            return {}
        av = group_cfg.find(
            'virus/member').text if group_cfg.find('virus/member') is not None else ''
        spy = group_cfg.find(
            'spyware/member').text if group_cfg.find('spyware/member') is not None else ''
        vuln = group_cfg.find(
            'vulnerability/member').text if group_cfg.find('vulnerability/member') is not None else ''
        url = group_cfg.find(
            'url-filtering/member').text if group_cfg.find('url-filtering/member') is not None else ''
        file = group_cfg.find(
            'file-blocking/member').text if group_cfg.find('file-blocking/member') is not None else ''
        wf = group_cfg.find('wildfire-analysis/member').text if group_cfg.find(
            'wildfire-analysis/member') is not None else ''
        return {
            "antivirus": av,
            "spyware": spy,
            "vulnerability": vuln,
            "url-filtering": url,
            "file-blocking": file,
            "wildfire-analysis": wf
        }

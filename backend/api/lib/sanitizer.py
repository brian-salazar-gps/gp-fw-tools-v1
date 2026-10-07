#!/usr/bin/env python3
"""
Unified Firewall Config Sanitizer
GuidePoint Security — Internal Tool

Supports: Palo Alto (XML), Fortinet/FortiGate (TXT), Cisco ASA (TXT)

Auto-detects vendor from file content.
"""

import re
import copy
import ipaddress
import json
import sys
from pathlib import Path


# ─────────────────────────────────────────────────────────────────────────────
# Shared mappers
# ─────────────────────────────────────────────────────────────────────────────

class IPMapper:
    def __init__(self):
        self._map = {}
        self._public_counter = 1
        self._private_counters = {}

    def get(self, ip_str):
        ip_str = ip_str.strip()
        if not ip_str:
            return ip_str
        if ip_str in self._map:
            return self._map[ip_str]
        # Preserve subnet masks, wildcards, and all-zeros
        if ip_str.startswith('255.') or ip_str in ('0.0.0.0', '255.255.255.255'):
            return ip_str
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return ip_str
        fake = self._assign(addr)
        self._map[ip_str] = fake
        return fake

    def _assign(self, addr):
        if addr.is_loopback or addr.is_link_local or addr.is_multicast:
            return str(addr)
        if addr.is_private:
            prefix = self._private_prefix(addr)
            n = self._private_counters.get(prefix, 1)
            self._private_counters[prefix] = n + 1
            return f"{prefix}.{(n // 256) % 256}.{n % 256 or 1}"
        n = self._public_counter
        self._public_counter += 1
        return f"192.0.2.{(n % 254) + 1}"

    @staticmethod
    def _private_prefix(addr):
        s = str(addr)
        if s.startswith("10."):      return "10.99"
        if s.startswith("172."):     return "172.16"
        if s.startswith("192.168."): return "192.168"
        return "10.99"

    def report(self):
        return dict(self._map)


class HostnameMapper:
    def __init__(self):
        self._map = {}
        self._counter = 1

    def get(self, name):
        name = name.strip().strip('"')
        if not name or name in ("localhost", "localhost.localdomain"):
            return name
        if name in self._map:
            return self._map[name]
        fake = f"FW-LAB-{self._counter:02d}"
        self._counter += 1
        self._map[name] = fake
        return fake

    def report(self):
        return dict(self._map)


class SerialMapper:
    def __init__(self):
        self._map = {}
        self._counter = 1

    def get(self, serial):
        serial = serial.strip()
        if not serial:
            return serial
        if serial in self._map:
            return self._map[serial]
        fake = f"{self._counter:012d}"
        self._counter += 1
        self._map[serial] = fake
        return fake

    def report(self):
        return dict(self._map)


# ─────────────────────────────────────────────────────────────────────────────
# Shared helpers
# ─────────────────────────────────────────────────────────────────────────────

IP_RE    = re.compile(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b')
EMAIL_RE = re.compile(r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}')

def replace_all_ips(text, ip_mapper):
    return IP_RE.sub(lambda m: ip_mapper.get(m.group(0)), text)

def scrub_emails(text):
    return EMAIL_RE.sub("redacted@example.com", text)


# ─────────────────────────────────────────────────────────────────────────────
# Vendor detection
# ─────────────────────────────────────────────────────────────────────────────

def detect_vendor(text):
    """Returns 'palo', 'fortinet', or 'asa'."""
    # Search a larger window — show-tech-support files have lots of header noise
    head = text[:8000]

    # Palo Alto — always XML
    if head.lstrip().startswith('<') or '<config' in head or '<devices>' in head:
        return 'palo'

    # Fortinet — unique keywords
    if 'config system global' in head or 'config firewall policy' in head or \
       'config vdom' in head or '#config-version=' in head:
        return 'fortinet'

    # Cisco ASA / FirePower — look anywhere in the head for definitive markers
    asa_markers = [
        'ASA Version', 'PIX Version',
        'Cisco Adaptive Security Appliance',
        'Cisco Firepower',
        'access-list', 'nameif',
    ]
    if any(m in head for m in asa_markers):
        return 'asa'

    # Broader text search for very large show-tech files
    sample = text[:20000]
    if any(m in sample for m in asa_markers):
        return 'asa'
    if 'config system global' in sample or 'config vdom' in sample:
        return 'fortinet'

    return 'unknown'


# ─────────────────────────────────────────────────────────────────────────────
# Palo Alto sanitizer
# ─────────────────────────────────────────────────────────────────────────────

try:
    import xml.etree.ElementTree as ET
    _XML_AVAILABLE = True
except ImportError:
    _XML_AVAILABLE = False

IP_XPATHS = [
    ".//deviceconfig/system/ip-address",
    ".//deviceconfig/system/default-gateway",
    ".//deviceconfig/system/dns-setting/servers/primary",
    ".//deviceconfig/system/dns-setting/servers/secondary",
    ".//deviceconfig/system/ntp-servers/primary/ntp-server-address",
    ".//deviceconfig/system/ntp-servers/secondary/ntp-server-address",
    ".//syslog/entry/server",
    ".//log-settings//syslog//server",
    ".//snmp-trap/version/v2c/server/entry/manager",
    ".//snmp-trap/version/v3/server/entry/manager",
    ".//email/entry/server",
    ".//high-availability/interface/ha1/ip-address",
    ".//high-availability/interface/ha1/backup-ip-address",
    ".//high-availability/interface/ha2/ip-address",
    ".//high-availability/group/peer-ip",
    ".//ike/gateway/entry/peer-ip-address",
    ".//ike/gateway/entry/local-ip-address",
    ".//server-profile/ldap/entry/server/entry/address",
    ".//server-profile/radius/entry/server/entry/server",
    ".//server-profile/tacplus/entry/server/entry/server",
    ".//panorama/local-panorama/panorama-server",
    ".//panorama/local-panorama/panorama-server-2",
]

HOSTNAME_XPATHS = [
    ".//deviceconfig/system/hostname",
    ".//deviceconfig/system/domain",
]

REDACT_XPATHS = [
    ".//mgt-config/users/entry/phash",
    ".//mgt-config/users/entry/password",
    ".//ike/gateway/entry/pre-shared-key",
    ".//ike/gateway/entry/psk",
    ".//snmp-setting/access-setting/version/v2c/snmp-community-string",
    ".//snmp-trap/version/v2c/server/entry/community",
    ".//server-profile/radius/entry/server/entry/secret",
    ".//server-profile/tacplus/entry/server/entry/secret",
    ".//server-profile/ldap/entry/bind-password",
    ".//key",
    ".//api-key",
    ".//private-key",
]

ADDRESS_VALUE_TAGS = {"ip-netmask", "ip-range", "ip-wildcard"}
FREE_TEXT_TAGS     = {"description", "comments", "comment"}
SERIAL_RE_PALO     = re.compile(r'\b\d{12}\b')


def sanitize_ip_value_palo(value, ip_mapper):
    value = value.strip()
    range_m = re.match(r'^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})-(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$', value)
    if range_m:
        return f"{ip_mapper.get(range_m.group(1))}-{ip_mapper.get(range_m.group(2))}"
    cidr_m = re.match(r'^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(\/\S+)$', value)
    if cidr_m:
        return f"{ip_mapper.get(cidr_m.group(1))}{cidr_m.group(2)}"
    if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', value):
        return ip_mapper.get(value)
    return value


class PaloSanitizer:
    def __init__(self):
        self.ip_mapper       = IPMapper()
        self.hostname_mapper = HostnameMapper()
        self.serial_mapper   = SerialMapper()
        self.changes         = []

    def sanitize(self, xml_string):
        root = ET.fromstring(xml_string)
        tree = copy.deepcopy(root)
        self._walk_and_sanitize(tree)
        ET.indent(tree, space="  ")
        return ET.tostring(tree, encoding="unicode", xml_declaration=False)

    def _walk_and_sanitize(self, root):
        for xpath in IP_XPATHS:
            for el in root.findall(xpath):
                if el.text and IP_RE.search(el.text):
                    orig = el.text.strip()
                    el.text = sanitize_ip_value_palo(orig, self.ip_mapper)
                    self._log("ip", orig, el.text)

        for xpath in HOSTNAME_XPATHS:
            for el in root.findall(xpath):
                if el.text and el.text.strip():
                    orig = el.text.strip()
                    el.text = self.hostname_mapper.get(orig)
                    self._log("hostname", orig, el.text)

        for xpath in REDACT_XPATHS:
            for el in root.findall(xpath):
                if el.text and el.text.strip():
                    el.text = "REDACTED"
                    self._log("credential", "[sensitive]", "REDACTED")

        self._walk_elements(root)

    def _walk_elements(self, element):
        tag = element.tag
        if tag in ADDRESS_VALUE_TAGS and element.text:
            orig = element.text.strip()
            san  = sanitize_ip_value_palo(orig, self.ip_mapper)
            if san != orig:
                element.text = san
                self._log("address_object", orig, san)
        elif tag in FREE_TEXT_TAGS and element.text:
            orig = element.text
            text = replace_all_ips(orig, self.ip_mapper)
            text = scrub_emails(text)
            if text != orig:
                element.text = text
                self._log("free_text", "[description]", "[sanitized]")
        if tag == "entry":
            name_val = element.attrib.get("name", "")
            if SERIAL_RE_PALO.match(name_val):
                fake = self.serial_mapper.get(name_val)
                element.attrib["name"] = fake
                self._log("serial", name_val, fake)
        if tag == "username" and element.text:
            element.text = "REDACTED"
            self._log("username", "[sensitive]", "REDACTED")
        for child in element:
            self._walk_elements(child)

    def _log(self, t, orig, rep):
        self.changes.append({"type": t, "original": orig, "replacement": rep})

    def summary(self):
        counts = {}
        for c in self.changes:
            counts[c["type"]] = counts.get(c["type"], 0) + 1
        return {
            "vendor": "palo",
            "total_changes": len(self.changes),
            "by_type": counts,
            "ip_mappings": self.ip_mapper.report(),
            "hostname_mappings": self.hostname_mapper.report(),
            "serial_mappings": self.serial_mapper.report(),
        }


# ─────────────────────────────────────────────────────────────────────────────
# Fortinet sanitizer
# ─────────────────────────────────────────────────────────────────────────────

FORTI_REDACT = [
    re.compile(r'^(\s*set\s+(?:password|passwd|secret|psksecret|preshared-key|key)\s+)(.*)', re.I),
    re.compile(r'^(\s*set\s+(?:radius-secret|ldap-password|tacacs-secret|server-secret)\s+)(.*)', re.I),
    re.compile(r'^(\s*set\s+(?:community|community-str)\s+)(.*)', re.I),
    re.compile(r'^(\s*set\s+private-key\s+)(.*)', re.I),
    re.compile(r'^(\s*set\s+(?:api-key|token|auth-token)\s+)(.*)', re.I),
]
FORTI_IP_LINES = [
    re.compile(r'^(\s*set\s+ip\s+)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(\s+)(.*)', re.I),
    re.compile(r'^(\s*set\s+(?:gateway|default-gateway|nexthop)\s+)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(.*)', re.I),
    re.compile(r'^(\s*set\s+server\s+)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(.*)', re.I),
    re.compile(r'^(\s*set\s+(?:dns-server\d*|dns-primary|dns-secondary|primary-dns|secondary-dns)\s+)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(.*)', re.I),
    re.compile(r'^(\s*set\s+(?:ntpserver\d*|ntp-server\d*)\s+)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(.*)', re.I),
    re.compile(r'^(\s*set\s+subnet\s+)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(\s+)(.*)', re.I),
    re.compile(r'^(\s*set\s+(?:start-ip|end-ip|src-addr|dst-addr)\s+)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(.*)', re.I),
]
FORTI_HOSTNAME = [
    re.compile(r'^(\s*set\s+hostname\s+)(.*)', re.I),
    re.compile(r'^(\s*set\s+alias\s+)(.*)', re.I),
]
FORTI_USERNAME = [
    re.compile(r'^(\s*set\s+(?:username|admin-username|ldap-username|bind-dn)\s+)(.*)', re.I),
]
ENC_RE = re.compile(r'\bENC\s+\S+')
FORTI_SERIAL_RE = re.compile(r'\bFGT\w{8,}\b|\bFG\w{8,}\b', re.I)


class FortinetSanitizer:
    def __init__(self):
        self.ip_mapper       = IPMapper()
        self.hostname_mapper = HostnameMapper()
        self.changes         = []

    def sanitize(self, text):
        return "\n".join(self._process_line(l) for l in text.splitlines())

    def _process_line(self, line):
        s = line.strip()
        if not s or s.startswith('#'):
            return line

        for p in FORTI_REDACT:
            m = p.match(line)
            if m:
                self._log("credential", s[:60], "REDACTED")
                return m.group(1).rstrip() + " REDACTED"

        if ENC_RE.search(line):
            san = ENC_RE.sub("ENC REDACTED", line)
            if san != line:
                self._log("credential", s[:60], "ENC REDACTED")
                return san

        for p in FORTI_HOSTNAME:
            m = p.match(line)
            if m:
                orig = m.group(2).strip().strip('"')
                fake = self.hostname_mapper.get(orig)
                self._log("hostname", orig, fake)
                return m.group(1) + f'"{fake}"'

        for p in FORTI_USERNAME:
            m = p.match(line)
            if m:
                self._log("username", m.group(2).strip(), "REDACTED")
                return m.group(1).rstrip() + " REDACTED"

        for p in FORTI_IP_LINES:
            m = p.match(line)
            if m:
                groups = m.groups()
                if len(groups) == 4:
                    # set ip <ip> <space> <mask_or_rest>
                    prefix, ip1, space, rest = groups
                    fake_ip = self.ip_mapper.get(ip1)
                    # remap rest only if it's a host IP (not a subnet mask)
                    if IP_RE.match(rest.strip()) and not rest.strip().startswith('255.'):
                        fake_rest = self.ip_mapper.get(rest.strip())
                    else:
                        fake_rest = rest
                    result = prefix + fake_ip + space + fake_rest
                else:
                    result = replace_all_ips(line, self.ip_mapper)
                if result != line:
                    self._log("ip", s[:60], result.strip()[:60])
                return result

        if FORTI_SERIAL_RE.search(line):
            san = FORTI_SERIAL_RE.sub("SN000000000001", line)
            if san != line:
                self._log("serial", s[:60], san.strip()[:60])
                return san

        if IP_RE.search(line):
            san = replace_all_ips(line, self.ip_mapper)
            san = scrub_emails(san)
            if san != line:
                self._log("ip", s[:60], san.strip()[:60])
                return san

        if EMAIL_RE.search(line):
            san = scrub_emails(line)
            self._log("email", s[:60], san.strip()[:60])
            return san

        return line

    def _log(self, t, orig, rep):
        self.changes.append({"type": t, "original": orig, "replacement": rep})

    def summary(self):
        counts = {}
        for c in self.changes:
            counts[c["type"]] = counts.get(c["type"], 0) + 1
        return {
            "vendor": "fortinet",
            "total_changes": len(self.changes),
            "by_type": counts,
            "ip_mappings": self.ip_mapper.report(),
            "hostname_mappings": self.hostname_mapper.report(),
            "serial_mappings": {},
        }


# ─────────────────────────────────────────────────────────────────────────────
# Cisco ASA sanitizer
# ─────────────────────────────────────────────────────────────────────────────

ASA_REDACT = [
    re.compile(r'^(enable\s+(?:password|secret)(?:\s+\d+)?)\s+(.*)', re.I),
    re.compile(r'^(username\s+\S+\s+(?:password|secret)(?:\s+\d+)?)\s+(.*)', re.I),
    re.compile(r'^(\s*(?:pre-shared-key|ikev\d-user-authentication\s+pre-share)\s+)(.*)', re.I),
    re.compile(r'^(snmp-server\s+community\s+)(\S+)(.*)', re.I),
    re.compile(r'^(snmp-server\s+host\s+\S+\s+\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?:\s+(?:version\s+\S+))?\s+)(\S+)(.*)', re.I),
    re.compile(r'^(\s+key\s+)(\S+)(.*)', re.I),
    re.compile(r'^(\s*(?:tacacs-server|radius-server)\s+key\s+)(.*)', re.I),
    re.compile(r'^(\s*(?:key-string|password\s+encrypted)\s+)(.*)', re.I),
]
ASA_HOSTNAME = [
    re.compile(r'^(hostname\s+)(.*)', re.I),
]
ASA_DOMAIN = [
    re.compile(r'^(domain-name\s+)(.*)', re.I),
]
ASA_USERNAME_ONLY = [
    re.compile(r'^(username\s+)(\S+)(\s*)$', re.I),
]
ASA_IP_LINES = [
    re.compile(r'^(\s*ip\s+address\s+)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(\s+\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(.*)', re.I),
    re.compile(r'^(route\s+\S+\s+)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\s+\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\s+)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(.*)', re.I),
    re.compile(r'^(\s*(?:name-server|dns-server)\s+)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(.*)', re.I),
    re.compile(r'^(ntp\s+server\s+)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(.*)', re.I),
    re.compile(r'^(logging\s+host\s+\S+\s+)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(.*)', re.I),
    re.compile(r'^(\s*aaa-server\s+\S+\s+\(\S+\)\s+host\s+)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(.*)', re.I),
]
# Single-line banner: banner motd <text>  — redact the text portion only
ASA_BANNER_SINGLE_RE = re.compile(r'^(banner\s+\S+\s+)(.*)', re.I)
# Block banner: banner login ^C  — starts a multi-line block ending with ^C on its own line
ASA_BANNER_BLOCK_RE  = re.compile(r'^banner\s+\S+\s+\^C\s*$', re.I)
ASA_SERIAL_RE = re.compile(r'\b[A-Z]{3}\d{4}[A-Z0-9]{4,}\b')


class ASASanitizer:
    def __init__(self):
        self.ip_mapper       = IPMapper()
        self.hostname_mapper = HostnameMapper()
        self.changes         = []
        self._in_banner      = False
        self._in_crypto      = False

    def sanitize(self, text):
        '''
        Scan-ahead approach for banners — avoids stateful block mode getting stuck.
        Handles all known ASA banner formats:
          1. Single-line:  banner motd <text>
          2. Block-style:  banner login ^C
                             <content lines>
                           ^C
          3. Already sanitized: banner login ^C [BANNER REDACTED] ^C
        '''
        lines = text.splitlines()
        out = []
        i = 0
        while i < len(lines):
            line = lines[i]
            s = line.strip()

            # Block banner: opener ends with ^C and nothing else on that line
            if ASA_BANNER_BLOCK_RE.match(line):
                out.append("banner login ^C [BANNER REDACTED] ^C")
                i += 1
                # Consume all content lines until the closing ^C
                while i < len(lines):
                    cl = lines[i].strip()
                    i += 1
                    if cl == '^C' or cl.startswith('^C '):
                        break
                continue

            # Single-line banner OR already-sanitized block banner on one line
            m = ASA_BANNER_SINGLE_RE.match(line)
            if m:
                self._log("credential", s[:60], "[BANNER REDACTED]")
                out.append(m.group(1) + "[BANNER REDACTED]")
                i += 1
                continue

            out.append(self._process_line(line))
            i += 1

        return "\n".join(out)

    def _process_line(self, line):
        s = line.strip()

        # Banner handling is done by scan-ahead in sanitize() above.
        # These guards are kept as a safety net only.
        if self._in_banner:
            if s == '^C' or s.startswith('^C '):
                self._in_banner = False
                return "! [BANNER END]"
            return "! [BANNER REDACTED]"

        # Banner lines are intercepted in sanitize() before reaching here,
        # but guard against direct calls to _process_line.
        if ASA_BANNER_BLOCK_RE.match(line) or ASA_BANNER_SINGLE_RE.match(line):
            return line  # already handled upstream

        if self._in_crypto:
            if re.match(r'^\s*(?:-----END|quit)', line, re.I):
                self._in_crypto = False
                return line
            return " REDACTED"

        if re.match(r'^\s*(?:-----BEGIN|certificate\s+\S+)', line, re.I):
            self._in_crypto = True
            return line

        if not s or s.startswith('!'):
            return line

        for p in ASA_REDACT:
            m = p.match(line)
            if m:
                self._log("credential", s[:60], "REDACTED")
                prefix = replace_all_ips(m.group(1), self.ip_mapper)
                return prefix.rstrip() + " REDACTED"

        for p in ASA_DOMAIN:
            m = p.match(line)
            if m:
                self._log("credential", s[:60], "REDACTED")
                return m.group(1) + "REDACTED"

        for p in ASA_HOSTNAME:
            m = p.match(line)
            if m:
                orig = m.group(2).strip()
                fake = self.hostname_mapper.get(orig)
                self._log("hostname", orig, fake)
                return m.group(1) + fake

        for p in ASA_USERNAME_ONLY:
            m = p.match(line)
            if m:
                self._log("username", m.group(2), "REDACTED")
                return m.group(1) + "REDACTED" + m.group(3)

        for p in ASA_IP_LINES:
            m = p.match(line)
            if m:
                result = replace_all_ips(line, self.ip_mapper)
                if result != line:
                    self._log("ip", s[:60], result.strip()[:60])
                return result

        if ASA_SERIAL_RE.search(line):
            san = ASA_SERIAL_RE.sub("SN000000000001", line)
            if san != line:
                self._log("serial", s[:60], san.strip()[:60])
                return san

        if IP_RE.search(line):
            san = replace_all_ips(line, self.ip_mapper)
            san = scrub_emails(san)
            if san != line:
                self._log("ip", s[:60], san.strip()[:60])
                return san

        if EMAIL_RE.search(line):
            san = scrub_emails(line)
            self._log("email", s[:60], san.strip()[:60])
            return san

        return line

    def _log(self, t, orig, rep):
        self.changes.append({"type": t, "original": orig, "replacement": rep})

    def summary(self):
        counts = {}
        for c in self.changes:
            counts[c["type"]] = counts.get(c["type"], 0) + 1
        return {
            "vendor": "asa",
            "total_changes": len(self.changes),
            "by_type": counts,
            "ip_mappings": self.ip_mapper.report(),
            "hostname_mappings": self.hostname_mapper.report(),
            "serial_mappings": {},
        }


# ─────────────────────────────────────────────────────────────────────────────
# Unified entry point
# ─────────────────────────────────────────────────────────────────────────────

def sanitize(text, vendor=None):
    """
    Sanitize a firewall config. Auto-detects vendor if not specified.
    Returns (sanitized_text, summary_dict).
    vendor: 'palo' | 'fortinet' | 'asa' | None (auto-detect)
    """
    if vendor is None:
        vendor = detect_vendor(text)

    # Strip HTML artifacts (<br />, &lt;, etc.) that appear in browser-exported
    # or terminal-captured text configs. Skip for Palo Alto XML — those entities
    # are valid XML and must not be touched before the XML parser sees them.
    if vendor != 'palo':
        html_artifacts = re.compile(r'<br\s*/?>', re.IGNORECASE)
        text = html_artifacts.sub('', text)
        text = text.replace('&lt;', '<').replace('&gt;', '>').replace('&amp;', '&').replace('&nbsp;', ' ')

    if vendor == 'palo':
        s = PaloSanitizer()
        result = s.sanitize(text)
    elif vendor == 'fortinet':
        s = FortinetSanitizer()
        result = s.sanitize(text)
    elif vendor == 'asa':
        s = ASASanitizer()
        result = s.sanitize(text)
    else:
        raise ValueError(f"Unknown or undetectable vendor: {vendor!r}")

    return result, s.summary()


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Sanitize a firewall config for safe sharing.")
    parser.add_argument("input",  help="Path to config file")
    parser.add_argument("-o", "--output", help="Output path (default: <input>_sanitized.<ext>)")
    parser.add_argument("--vendor", choices=["palo","fortinet","asa"], help="Force vendor (default: auto-detect)")
    args = parser.parse_args()

    p = Path(args.input)
    text = p.read_text(encoding="utf-8", errors="replace")
    result, summary = sanitize(text, args.vendor)

    ext = p.suffix or ".txt"
    out = Path(args.output) if args.output else p.with_name(p.stem + "_sanitized" + ext)
    out.write_text(result, encoding="utf-8")

    print(f"Vendor:    {summary['vendor']}")
    print(f"Sanitized: {out}")
    print(f"Changes:   {summary['total_changes']}")
    for t, n in sorted(summary["by_type"].items()):
        print(f"  {t:<20} {n}")

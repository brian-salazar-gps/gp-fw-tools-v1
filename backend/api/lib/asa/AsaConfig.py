from ciscoconfparse import CiscoConfParse
import os

class AsaConfig():
    def __init__(self, configuration: str, filename: str = 'temp'):
        self.filename = filename
        self.filepath = os.path.abspath(os.path.join(os.path.dirname( __file__ ), 'output', filename))+'.txt'
        self.store_temporary_config_file(configuration)
        self.configuration = self.parse_temporary_configuration()
        self.findings = {}
    
    @property
    def interfaces(self):
        return self.configuration.find_objects(r"^interface\s")
        
    @property
    def acls(self):
        return self.configuration.find_objects(r"^access-list\s")
        
    @property
    def banner(self):
        return ''.join([x.text[13:]+'\n' for x in self.configuration.find_objects("banner login")])
    
    @property
    def hostname(self):
        return self.configuration.re_match_iter_typed(r"^hostname\s(\S+)")
    
    @property
    def version(self):
        return self.configuration.re_match_iter_typed(r"^ASA Version\s(\S+)")
    
    @property
    def serial_number(self):
        return self.configuration.re_match_iter_typed(r"^\:\sSerial Number\:\s(\S+)")

    @property
    def model(self):
        # Real ASA config headers include a comment line like:
        #   : Hardware:   ASA5520, 2048 MB RAM, CPU Pentium 4 Celeron 2000 MHz
        # The model is the token up to the first comma.
        hardware = self.configuration.re_match_iter_typed(r"^\:\sHardware\:\s+([^,]+)")
        return hardware.strip() if hardware else hardware
    
    @property
    def domain_name(self):
        return self.configuration.re_match_iter_typed(r"^domain\-name\s(\S+)")
    
    @property
    def objects(self):
        return self.configuration.find_objects(r"^object\s")
    
    @property
    def object_groups(self):
        return self.configuration.find_objects(r"^object-group\s")
    
    @property
    def asdm_enabled(self):
        return self.configuration.find_objects(r"^http\sserver\senable") != []
    
    @property
    def asdm_trusted_networks(self):
        return [(network.text.split()[1], network.text.split()[2])for network in self.configuration.find_objects(r"^http\s(\d+)")]
    
    @property
    def snmp_servers(self):
        return self.configuration.find_objects(r"^snmp-server\shost\s\S+\s")
    
    @property
    def ssh_trusted_hosted(self):
        return [(network.text.split()[1], network.text.split()[2])for network in self.configuration.find_objects(r"^ssh\s(\d+)")]
    
    @property
    def ntp_servers(self):
        return [server.text.split()[2] for server in self.configuration.find_objects(r"^ntp\sserver\s(\S+)")]
    
    @property
    def console_timeout(self):
        timeout = self.configuration.find_objects(r"^console\stimeout\s(\d+)")
        if not timeout:
            return 0
        return int(timeout[0].text.split()[2])
    
    def store_temporary_config_file(self, configuration: str):
        ## Store The Config As .txt
        with open(self.filepath, 'w+') as f:
            f.write(configuration)

    def parse_temporary_configuration(self):
        return CiscoConfParse(
            self.filepath, 
            encoding='latin-1',
            ignore_blank_lines=True,
            factory=True    
        )
            
    def delete_temporary_config_file(self):
        if os.path.exists(self.filepath):
            os.remove(self.filepath)
            
    def sort_by_severity(self, findings: dict, finding_data: dict) ->list:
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
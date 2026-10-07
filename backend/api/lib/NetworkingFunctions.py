import ipaddress

class NetworkingFunctions():
    @staticmethod
    def subnets_contained(subnet1: str, subnet2: str) -> bool:
        """
        Takes in two subnets in slash notation and checks if the first subnet
        is contained in the second subnet.
        """
        net1 = ipaddress.IPv4Network(subnet1, strict=False)
        net2 = ipaddress.IPv4Network(subnet2, strict=False)
        if net1.network_address >= net2.network_address and net1.broadcast_address <= net2.broadcast_address:
            return True
        return False
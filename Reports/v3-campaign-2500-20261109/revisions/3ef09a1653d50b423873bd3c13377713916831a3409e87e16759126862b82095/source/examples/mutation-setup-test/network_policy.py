"""Compile opt-in IPv4 inter-VLAN policy for a single-router lab."""
from ipaddress import IPv4Interface


def compile_policy(network, links, policy):
    if 'inter_vlan_default_action' not in policy:
        if 'vlan_policies' in policy:
            raise ValueError('VLAN policies require inter_vlan_default_action')
        return None, []

    def target(action):
        if action not in ('allow', 'deny'):
            raise ValueError(f'Invalid policy action: {action}')
        return 'ACCEPT' if action == 'allow' else 'DROP'

    def matches(rule):
        protocol = rule.get('protocol', 'any')
        if protocol not in ('any', 'tcp', 'udp', 'icmp'):
            raise ValueError(f'Unsupported protocol: {protocol}')
        if 'port' in rule and 'ports' in rule:
            raise ValueError('Use port or ports, not both')
        ports = rule.get('ports', [rule['port']] if 'port' in rule else None)
        base = [] if protocol == 'any' else ['-p', protocol]
        if ports is None:
            return [base]
        if protocol not in ('tcp', 'udp') or not isinstance(ports, list) or not ports:
            raise ValueError('Ports require TCP/UDP and a nonempty list')
        if any(type(port) is not int or not 1 <= port <= 65535 for port in ports):
            raise ValueError('Ports must be integers from 1 to 65535')
        return [base + ['--dport', str(port)] for port in ports]

    default = target(policy['inter_vlan_default_action'])
    routers = [n['name'] for n in network['nodes'] if n['type'] == 'router']
    if len(routers) != 1:
        raise ValueError('VLAN policy enforcement currently requires exactly one router')
    router = routers[0]
    interfaces = {}
    for link in links['links']:
        for end in ('node1', 'node2'):
            if link[end] != router:
                continue
            for entry in link.get(f'{end}_vlan_interfaces', []):
                vlan = entry['vlan']
                if type(vlan) is not int or not 1 <= vlan <= 4094 or vlan in interfaces:
                    raise ValueError('Router VLAN IDs must be unique integers from 1 to 4094')
                interfaces[vlan] = f"{link[f'{end}_interface']}.{vlan}"
    if len(interfaces) < 2:
        raise ValueError('Inter-VLAN policy requires at least two router VLAN interfaces')

    hosts = {n['name']: str(IPv4Interface(n['ip']).ip)
             for n in network['nodes'] if n['type'] == 'host'}
    rules = [
        ['-m', 'conntrack', '--ctstate', 'INVALID', '-j', 'DROP'],
        ['-m', 'conntrack', '--ctstate', 'ESTABLISHED,RELATED', '-j', 'ACCEPT'],
    ]
    for rule in policy.get('policies', []):
        if rule['source'] not in hosts or rule['destination'] not in hosts:
            raise ValueError('Host policies must reference named IPv4 hosts')
        for match in matches(rule):
            rules.append(['-s', hosts[rule['source']], '-d', hosts[rule['destination']]]
                         + match + ['-j', target(rule['action'])])
    for rule in policy.get('vlan_policies', []):
        source, destination = rule['source_vlan'], rule['destination_vlan']
        if source not in interfaces or destination not in interfaces or source == destination:
            raise ValueError('VLAN policies must reference two distinct configured VLANs')
        for match in matches(rule):
            rules.append(['-i', interfaces[source], '-o', interfaces[destination]]
                         + match + ['-j', target(rule['action'])])
    rules.append(['-j', default])

    # Only traffic between distinct configured VLANs enters the policy chain.
    commands = [['iptables', '-w', '-N', 'NETFISH_VLAN']]
    commands.extend(['iptables', '-w', '-A', 'NETFISH_VLAN', *rule] for rule in rules)
    for source in interfaces.values():
        for destination in interfaces.values():
            if source != destination:
                commands.append(['iptables', '-w', '-I', 'FORWARD', '1',
                                 '-i', source, '-o', destination, '-j', 'NETFISH_VLAN'])
    return router, commands

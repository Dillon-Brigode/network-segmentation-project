import copy
import json
from pathlib import Path
import unittest

from network_policy import compile_policy

ROOT = Path(__file__).resolve().parents[2]


class PolicyTests(unittest.TestCase):
    def setUp(self):
        folder = ROOT / 'config' / 'large network'
        self.network = json.loads((folder / 'network.json').read_text())
        self.links = json.loads((folder / 'links.json').read_text())
        self.policy = json.loads((folder / 'policies.json').read_text())

    def compile(self, policy=None):
        return compile_policy(self.network, self.links, self.policy if policy is None else policy)

    def test_precedence_and_stateful_replies(self):
        policy = copy.deepcopy(self.policy)
        # A host deny must beat the broader VLAN allow.
        policy['policies'].insert(0, dict(source='client1', destination='web1',
                                         protocol='tcp', port=80, action='deny'))
        router, commands = self.compile(policy)
        self.assertEqual(router, 'router1')
        rules = [c[4:] for c in commands if c[2:4] == ['-A', 'NETFISH_VLAN']]
        def verdict(source, destination, incoming, outgoing, protocol, port=None, state='NEW'):
            packet = {'-s':source, '-d':destination, '-i':incoming, '-o':outgoing,
                      '-p':protocol, '--dport':str(port)}
            for rule in rules:
                fields = dict(zip(rule[::2], rule[1::2]))
                if '--ctstate' in fields and state not in fields['--ctstate'].split(','):
                    continue
                if all(packet[key] == value for key, value in fields.items() if key in packet):
                    return fields['-j']
        self.assertEqual(verdict('192.168.10.10','192.168.20.10','router1-eth0.10','router1-eth1.20','tcp',80), 'DROP')
        self.assertEqual(verdict('192.168.10.11','192.168.20.10','router1-eth0.10','router1-eth1.20','tcp',80), 'ACCEPT')
        self.assertEqual(verdict('192.168.40.12','192.168.20.12','router1-eth3.40','router1-eth1.20','tcp',8000), 'DROP')
        self.assertEqual(verdict('192.168.30.10','192.168.20.10','router1-eth2.30','router1-eth1.20','icmp'), 'ACCEPT')
        self.assertEqual(verdict('192.168.10.10','192.168.20.10','router1-eth0.10','router1-eth1.20','icmp'), 'DROP')
        self.assertEqual(verdict('192.168.20.10','192.168.10.11','router1-eth1.20','router1-eth0.10','tcp',50000,'ESTABLISHED'), 'ACCEPT')
        self.assertEqual(verdict('192.168.20.10','192.168.10.11','router1-eth1.20','router1-eth0.10','tcp',50000), 'DROP')
        self.assertEqual(verdict('192.168.10.11','192.168.20.10','router1-eth0.10','router1-eth1.20','tcp',80,'INVALID'), 'DROP')
        hooks = [c for c in commands if c[2] == '-I']
        self.assertEqual(len(hooks), 12)
        self.assertTrue(all(c[6] != c[8] for c in hooks))

    def test_invalid_rules_rejected(self):
        for update in ({'destination_vlan':999}, {'ports':[0]}, {'protocol':'icmp','ports':[80]}, {'action':'oops'}):
            with self.subTest(update=update):
                policy = copy.deepcopy(self.policy)
                policy['vlan_policies'][0].update(update)
                with self.assertRaises(ValueError):
                    self.compile(policy)

    def test_opt_in_and_default_allow(self):
        self.assertEqual(self.compile({'policies':self.policy['policies']}), (None, []))
        policy = copy.deepcopy(self.policy)
        policy['inter_vlan_default_action'] = 'allow'
        _, commands = self.compile(policy)
        rules = [c for c in commands if c[2:4] == ['-A','NETFISH_VLAN']]
        self.assertEqual(rules[-1][-2:], ['-j','ACCEPT'])
        with self.assertRaises(ValueError):
            self.compile({'vlan_policies':[]})


if __name__ == '__main__':
    unittest.main()

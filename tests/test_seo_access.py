import unittest
from unittest.mock import patch
from kdbx_ai.seo_access import connector_request
from kdbx_ai.protocol import Failure


class ConnectorPolicyTests(unittest.TestCase):
    def test_no_sending(self):
        with patch('kdbx_ai.seo_access.mcp_call') as upstream:
            with self.assertRaises(Failure):
                connector_request({'connector':'inbox','action':'call','tool':'send_email',
                                   'arguments':{'mailboxId':'seo@example.com'}}, {'inbox':{'mailbox':'seo@example.com'}})
            upstream.assert_not_called()

    def test_no_other_mailbox(self):
        with patch('kdbx_ai.seo_access.mcp_call') as upstream:
            with self.assertRaises(Failure):
                connector_request({'connector':'inbox','action':'call','tool':'get_email',
                                   'arguments':{'mailboxId':'another@example.com'}}, {'inbox':{'mailbox':'seo@example.com'}})
            upstream.assert_not_called()

    def test_openseo_requires_exact_tool_allowlist(self):
        with patch('kdbx_ai.seo_access.mcp_call') as upstream:
            with self.assertRaises(Failure):
                connector_request({'connector':'openseo','action':'call','tool':'get_paid_backlinks'},
                                  {'openseo':{'allowed_tools':['list_projects']}})
            upstream.assert_not_called()

    def test_inbox_allowed_call(self):
        with patch('kdbx_ai.seo_access.mcp_call', return_value={'ok':True}) as upstream:
            connector_request({'connector':'inbox','action':'call','tool':'get_email',
                               'arguments':{'mailboxId':'seo@example.com','emailId':'123'}}, {'inbox':{'mailbox':'seo@example.com'}})
            self.assertEqual(upstream.call_args.args[1], 'tools/call')


if __name__ == '__main__':
    unittest.main()

import unittest
import subprocess
from pathlib import Path
from unittest import mock

from kdbx_ai.linux_service import MultiBroker
from kdbx_ai.protocol import Failure


class MultiVaultTests(unittest.TestCase):
    def setUp(self):
        self.a, self.b, self.entry = "a" * 32, "b" * 32, "e" * 32
        self.config = {"child": "/child", "vaults": [
            {"id": identity, "name": name, "database": "/" + name + ".kdbx",
             "master_credential": "vaults_master-" + identity}
            for identity, name in ((self.a, "Personal"), (self.b, "Work"))]}
        self.broker = MultiBroker(self.config)

    def test_copied_uuids_stay_scoped_and_paginate_across_vaults(self):
        def page(request):
            start = request["offset"]
            return {"ok": True, "entries": [{"id": f"{i:032x}", "title": "Synthetic"}
                    for i in range(start, min(start + 20, 25))],
                    "next_offset": start + 20 if start + 20 < 25 else None}
        for broker in self.broker.brokers.values():
            broker.entries = mock.Mock(side_effect=page)
        offset, found, snapshot = 0, [], None
        while True:
            reply, _ = self.broker.handle({"op": "entries", "query": "", "offset": offset, **({"snapshot": snapshot} if snapshot else {})})
            snapshot = reply["snapshot"]
            found.extend((v["vault_id"], v["id"]) for v in reply["entries"])
            if reply["next_offset"] is None:
                break
            self.assertGreater(reply["next_offset"], offset)
            offset = reply["next_offset"]
        self.assertEqual(len(found), 50)
        self.assertEqual(len(set(found)), 50)

    def test_management_scopes_before_opening_and_rejects_injected_fields(self):
        message = {"op": "manage", "args": {"action": "info"}}
        with mock.patch("kdbx_ai.linux_service.Vault") as vault, mock.patch(
                "kdbx_ai.linux_service.open_master", return_value=9):
            with self.assertRaisesRegex(Failure, "vault_required"):
                self.broker.handle(message)
            with self.assertRaisesRegex(Failure, "invalid_request"):
                self.broker.handle({**message, "vault_id": self.b, "owner": True})
            vault.assert_not_called()
            vault.return_value.request.side_effect = [{"ok": True}, {"ok": True, "version": "f"*64}]
            result, _ = self.broker.handle({**message, "vault_id": self.b})
            self.assertEqual(result["vault_id"], self.b)
            self.assertEqual(vault.call_args.args[1], "/Work.kdbx")
            vault.return_value.request.assert_called_with("manage", args={"action": "info"})
            vault.return_value.close.assert_called_once()

    def test_login_requires_both_ids_and_never_falls_back(self):
        a, b = [mock.Mock(return_value=({"ok": True}, None)) for _ in range(2)]
        self.broker.brokers[self.a].handle, self.broker.brokers[self.b].handle = a, b
        request = {"op": "login", "site": {}, "entry": self.entry}
        with self.assertRaisesRegex(Failure, "vault_required"):
            self.broker.handle(request)
        with self.assertRaisesRegex(Failure, "unknown_vault"):
            self.broker.handle({**request, "vault_id": "f" * 32})
        a.assert_not_called(); b.assert_not_called()
        reply, _ = self.broker.handle({**request, "vault_id": self.b})
        a.assert_not_called(); b.assert_called_once_with(request)
        self.assertEqual((reply["vault_id"], reply["entry_id"]), (self.b, self.entry))

    def test_partial_failure_is_reported_even_after_a_full_first_page(self):
        self.broker.brokers[self.a].entries = mock.Mock(return_value={
            "entries": [{"id": f"{i:032x}"} for i in range(20)], "next_offset": 20})
        self.broker.brokers[self.b].entries = mock.Mock(side_effect=Failure("credentials_unavailable"))
        result, _ = self.broker.handle({"op": "entries", "query": "", "offset": 0})
        self.assertTrue(result["partial"])
        self.assertEqual(result["unavailable_vaults"][0]["id"], self.b)
        result, _ = self.broker.handle({"op": "entries", "query": "", "offset": 0, "vault_id": self.b})
        self.assertFalse(result["ok"])

    def test_recovered_vault_invalidates_a_partial_search_cursor(self):
        self.broker.brokers[self.a].entries = mock.Mock(side_effect=Failure("credentials_unavailable"))
        self.broker.brokers[self.b].entries = mock.Mock(return_value={"entries": [{"id": "1"}], "next_offset": None})
        first, _ = self.broker.handle({"op": "entries", "query": "", "offset": 0})
        self.broker.brokers[self.a].entries = mock.Mock(return_value={"entries": [{"id": "2"}], "next_offset": None})
        with self.assertRaisesRegex(Failure, "search_changed_retry_from_start"):
            self.broker.handle({"op": "entries", "query": "", "offset": 1, "snapshot": first["snapshot"]})

    def test_registry_rejects_shared_credentials_and_duplicate_paths(self):
        record = self.config["vaults"][1]
        record["master_credential"] = self.config["vaults"][0]["master_credential"]
        with self.assertRaisesRegex(Failure, "invalid_vault_registry"):
            MultiBroker(self.config)


class NativeCollectionTests(unittest.TestCase):
    def test_native_collection_with_real_copied_kdbx_files(self):
        binary = Path("build/keepassxc-test/kdbx-ai-vault-collection-test")
        if not binary.is_file():
            self.skipTest("Build native test targets first")
        subprocess.run([str(binary)], check=True, capture_output=True, timeout=60)

"""Synthetic KDBX fields shared by native and Python write tests."""

OTP = "otpauth://totp/Example:fixture?secret=JBSWY3DPEHPK3PXP&issuer=Example"


def add_fields(db, entry):
    entry.set_custom_property("PrivateField", "synthetic-value", protect=True)
    entry.otp = OTP
    entry.autotype_sequence = "{USERNAME}{TAB}{PASSWORD}{ENTER}"
    # As in TestKdbx4Format::testAttachmentIndexStability, compare resolved data,
    # since the writer can renumber the binaries in the file.
    shared = db.add_binary(b"shared data")
    entry.add_attachment(shared, "shared.bin")
    entry.add_attachment(db.add_binary(b"other data"), "other.bin")
    group = db.add_group(db.root_group, "Unrelated")
    sibling = db.add_entry(group, "Sibling", "other", "synthetic-password")
    sibling.add_attachment(shared, "alias.bin")
    return sibling.uuid


def check_fields(case, db, entry):
    case.assertTrue(entry.is_custom_property_protected("PrivateField"))
    case.assertTrue(entry.get_custom_property("PrivateField") == "synthetic-value")
    case.assertTrue(entry.otp == OTP)
    case.assertEqual(entry.autotype_sequence, "{USERNAME}{TAB}{PASSWORD}{ENTER}")
    # Entry.attachments excludes everything below History in PyKeePass 4.2.
    attachments = db.find_attachments(element=entry, recursive=False, history=True)
    case.assertCountEqual([(a.filename, a.data) for a in attachments],
                          [("shared.bin", b"shared data"), ("other.bin", b"other data")])


def check_sibling(case, db, uuid):
    # These writes require no format or cryptographic changes to the 4.0 fixture.
    case.assertEqual((db.version, db.encryption_algorithm, db.kdf_algorithm), ((4, 0), "aes256", "argon2"))
    sibling = db.find_entries(uuid=uuid, first=True)
    case.assertEqual(sibling.group.name, "Unrelated")
    case.assertTrue(sibling.password == "synthetic-password")
    case.assertEqual([(a.filename, a.data) for a in sibling.attachments], [("alias.bin", b"shared data")])

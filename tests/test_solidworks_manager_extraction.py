import hashlib
import json
from pathlib import Path
import runpy
import stat
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from scripts import solidworks_manager_extraction as extraction

synthetic_pe = runpy.run_path("tests/test_installer_media_preflight.py")["synthetic_pe"]

def fixture(root, entries=None):
    media = root / "SolidworksSetup.exe"
    setup = root / "synthetic-setup.exe"
    synthetic_pe(media)
    synthetic_pe(setup)
    with media.open("ab") as f:
        f.write(bytes(65536-media.stat().st_size))
    with zipfile.ZipFile(media, "a", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries if entries is not None else [
            ("setup.exe", setup.read_bytes()), ("sldim/helper.dll", b"synthetic")]:
            # On Windows ZipInfo normalizes backslashes in constructor.
            # Preserve the actual deliberately malformed archive bytes.
            if isinstance(name, str):
                info = zipfile.ZipInfo("placeholder")
                info.filename = name
                info.orig_filename = name
                info.compress_type = zipfile.ZIP_DEFLATED
            else:
                info = name
            archive.writestr(info, data)
    return media, hashlib.sha256(media.read_bytes()).hexdigest()

class ExtractionTests(unittest.TestCase):
    def test_sfx_extraction_preserves_bytes_and_redacts_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            media, expected = fixture(root)
            dest = root/"extracted"
            result = extraction.extract(media, expected, dest)
            self.assertEqual(result["extraction"], "ZIP_CRC_VERIFIED")
            self.assertEqual(result["entrypoint"], "ROOT_SETUP")
            self.assertEqual(result["execution"], "NOT_ATTEMPTED")
            self.assertEqual((dest/"setup.exe").read_bytes(), (root/"synthetic-setup.exe").read_bytes())
            self.assertEqual((dest/"sldim/helper.dll").read_bytes(), b"synthetic")
            self.assertNotIn("helper.dll", json.dumps(result))
            self.assertEqual(hashlib.sha256(media.read_bytes()).hexdigest(), expected)

    def test_unsafe_paths_rejected_before_writing(self):
        for name, category in (
            ("../outside","ENTRY_TRAVERSAL"), ("/absolute","ENTRY_ABSOLUTE"),
            ("C:/path","ENTRY_CHARACTER"), ("C:\\path","ENTRY_CHARACTER"),
            ("\\rooted","ENTRY_ABSOLUTE"), ("\\\\server\\share","ENTRY_ABSOLUTE"),
            ("foo/../escape","ENTRY_TRAVERSAL"), ("foo\\..\\escape","ENTRY_TRAVERSAL"),
            ("foo//child","ENTRY_TRAVERSAL"), ("AUX.txt","ENTRY_DEVICE_NAME"),
            ("x/COM1","ENTRY_DEVICE_NAME"), ("CON .txt","ENTRY_DEVICE_NAME"),
            ("CONIN$","ENTRY_DEVICE_NAME"), ("foo:stream","ENTRY_CHARACTER"),
            ("x./child","ENTRY_TRAILING_ALIAS"), ("space /child","ENTRY_TRAILING_ALIAS"),
            ("SHORT~1/file","ENTRY_CHARACTER")):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                media, expected = fixture(root, [(name,b"x")])
                with self.assertRaisesRegex(extraction.ExtractionError, "^"+category+"$"):
                    extraction.extract(media, expected, root/"out")
                self.assertFalse((root/"out").exists())

    def test_windows_relative_separators_preserve_files_and_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            setup = root/"sample.exe"
            synthetic_pe(setup)
            media, expected = fixture(root, [
                ("setup.exe", setup.read_bytes()),
                ("sldim\\", b""),
                ("sldim\\nested\\helper[1].dll", b"fixture"),
                ("sldim/mixed\\resource.dat", b"resource")])
            dest = root/"out"
            report = extraction.extract(media, expected, dest)
            self.assertEqual(report["entrypoint"], "ROOT_SETUP")
            self.assertEqual((dest/"sldim/nested/helper[1].dll").read_bytes(), b"fixture")
            self.assertEqual((dest/"sldim/mixed/resource.dat").read_bytes(), b"resource")
            self.assertEqual((dest/"setup.exe").read_bytes(), setup.read_bytes())

    def test_case_collisions_and_file_parent_conflict(self):
        for entries in ([("foo/a",b"x"),("Foo/b",b"y")],
                        [("foo",b"x"),("foo/bar",b"y")],
                        [("foo",b"x"),("FOO",b"y")],
                        [("foo/bar",b"x"),("foo\\bar",b"y")]):
            with self.subTest(entries=entries), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                media, expected = fixture(root, entries)
                with self.assertRaisesRegex(extraction.ExtractionError, "^PATH_COLLISION$"):
                    extraction.extract(media, expected, root/"out")
                self.assertFalse((root/"out").exists())

    def test_link_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            entry = zipfile.ZipInfo("link")
            entry.create_system = 3
            entry.external_attr = (stat.S_IFLNK | 0o777) << 16
            media, expected = fixture(root, [(entry,b"outside")])
            with self.assertRaisesRegex(extraction.ExtractionError, "^ENTRY_FILE_TYPE$"):
                extraction.extract(media, expected, root/"out")
            self.assertFalse((root/"out").exists())

    def test_ambiguous_missing_and_invalid_setup(self):
        for entries, category in (
            ([("a/setup.exe",b"x"),("b/setup.exe",b"x")],"SETUP_AMBIGUOUS"),
            ([("other.exe",b"x")],"SETUP_NOT_FOUND"),
            ([("setup.exe",b"x")],"SETUP_PE_INVALID")):
            with self.subTest(category=category), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                media, expected = fixture(root, entries)
                with self.assertRaisesRegex(extraction.ExtractionError, "^"+category+"$"):
                    extraction.extract(media, expected, root/"out")
                self.assertFalse((root/"out").exists())

    def test_digest_and_existing_output_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            media, expected = fixture(root)
            dest = root/"out"
            dest.mkdir()
            (dest/"keep").write_bytes(b"original")
            with self.assertRaisesRegex(extraction.ExtractionError, "^MEDIA_VERIFY$"):
                extraction.extract(media, "0"*64, dest)
            with self.assertRaisesRegex(extraction.ExtractionError, "^DESTINATION_UNAVAILABLE$"):
                extraction.extract(media, expected, dest)
            self.assertEqual((dest/"keep").read_bytes(), b"original")

    def test_archive_limits_before_extraction(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            media, expected = fixture(root)
            for field, limit, error in (("MAX_ENTRIES",1,"ENTRY_LIMIT"),
                                        ("MAX_CENTRAL_DIRECTORY",1,"ENTRY_LIMIT"),
                                        ("MAX_TOTAL",1,"SIZE_LIMIT"),
                                        ("MAX_FILE",1,"SIZE_LIMIT")):
                with self.subTest(field=field), patch.object(extraction,field,limit):
                    with self.assertRaisesRegex(extraction.ExtractionError,"^"+error+"$"):
                        extraction.extract(media, expected, root/"out")
                    self.assertFalse((root/"out").exists())

    def test_non_zip_signed_container_not_guessed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            media = root/"SolidworksSetup.exe"
            synthetic_pe(media)
            with media.open("ab") as f:
                f.write(bytes(65536-media.stat().st_size))
            expected = hashlib.sha256(media.read_bytes()).hexdigest()
            with self.assertRaisesRegex(extraction.ExtractionError, "^ZIP_UNSUPPORTED$"):
                extraction.extract(media, expected, root/"out")

    def test_root_setup_digest_and_nested_denial(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            media, expected = fixture(root)
            dest = root/"out"
            report = extraction.extract(media, expected, dest)
            setup, digest = extraction.verified_root_setup(dest, report)
            self.assertEqual(digest, hashlib.sha256(setup.read_bytes()).hexdigest())
            self.assertEqual(extraction.verified_root_setup(dest, report, digest)[0], setup)
            with self.assertRaisesRegex(extraction.ExtractionError, "^INNER_DIGEST_MISMATCH$"):
                extraction.verified_root_setup(dest, report, "0"*64)
            with self.assertRaisesRegex(extraction.ExtractionError, "^ROOT_SETUP_REQUIRED$"):
                extraction.verified_root_setup(dest, dict(report, entrypoint="NESTED_SETUP"))
            setup.write_bytes(b"changed")
            with self.assertRaisesRegex(extraction.ExtractionError, "^INNER_DIGEST_MISMATCH$"):
                extraction.verified_root_setup(dest, report, digest)

    def test_documented_engine_requires_exact_path_and_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample = root/"sample.exe"
            synthetic_pe(sample)
            payload = sample.read_bytes()
            media, expected = fixture(root, [
                ("setup.exe", payload), ("sldim/sldim.exe", payload),
                ("other/setup.exe", payload)])
            dest = root/"out"
            report = extraction.extract(media, expected, dest)
            engine, digest = extraction.verified_manager_engine(dest, report)
            self.assertEqual(engine, dest/"sldim/sldim.exe")
            self.assertEqual(digest, hashlib.sha256(payload).hexdigest())
            self.assertEqual(extraction.verified_manager_engine(dest, report, digest)[0], engine)
            with self.assertRaisesRegex(extraction.ExtractionError, "^MANAGER_ENGINE_DIGEST_MISMATCH$"):
                extraction.verified_manager_engine(dest, report, "0"*64)
            engine.unlink()
            with self.assertRaisesRegex(extraction.ExtractionError, "^MANAGER_ENGINE_REQUIRED$"):
                extraction.verified_manager_engine(dest, report)

if __name__ == "__main__":
    unittest.main()

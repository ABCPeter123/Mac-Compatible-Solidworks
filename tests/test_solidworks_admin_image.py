import ctypes
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts import solidworks_admin_image as admin

CODE = "{12345678-1234-ABCD-9876-123456789ABC}"


def make_image(base):
    image = base / "image"
    (image / "64bit" / "SOLIDWORKS").mkdir(parents=True)
    exe = bytearray(132)
    exe[:2] = b"MZ"
    struct.pack_into("<I", exe, 0x3C, 128)
    exe[128:132] = b"PE\0\0"
    (image / "StartSWInstall.exe").write_bytes(exe)
    (image / "64bit" / "SOLIDWORKS" / "SOLIDWORKS.msi").write_bytes(bytes.fromhex("d0cf11e0a1b11ae1") + b"fixture")
    (image / "payload.cab").write_bytes(b"test payload")
    return image


def manifest_for(image, path):
    data = {**admin.fingerprint(image), "product_code": CODE}
    path.write_text(json.dumps(data), encoding="utf-8")
    return data


def make_prefix(base):
    prefix = base / "prefix"
    (prefix / "drive_c").mkdir(parents=True)
    (prefix / "system.reg").write_text("fixture")
    (prefix / admin.MARKER).touch()
    wine = base / "bin" / "wine"
    wine.parent.mkdir()
    for file in (wine, wine.with_name("wineserver")):
        file.write_text("fixture")
        file.chmod(0o755)
    return prefix, wine


class AdminImageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.image = make_image(self.base)
        self.manifest = self.base / "manifest.json"

    def test_fingerprint_tracks_all_files_and_names(self):
        first = admin.fingerprint(self.image)
        self.assertEqual(first["files"], 3)
        self.assertEqual(first, admin.fingerprint(self.image))
        self.assertNotIn("payload", json.dumps(first))
        (self.image / "payload.cab").write_bytes(b"changed")
        self.assertNotEqual(first["tree_sha256"], admin.fingerprint(self.image)["tree_sha256"])
        (self.image / "payload.cab").rename(self.image / "other.cab")
        self.assertNotEqual(first["tree_sha256"], admin.fingerprint(self.image)["tree_sha256"])

    def test_components_are_case_insensitive_and_unambiguous(self):
        self.assertEqual(admin.find_component(self.image, ("startswinstall.EXE",)).name, "StartSWInstall.exe")
        if os.name != "nt":
            (self.image / "startswinstall.exe").write_bytes(b"x")
            with self.assertRaises(admin.ImageError):
                admin.fingerprint(self.image)

    def test_reject_links_and_unsafe_names(self):
        if os.name != "nt":
            (self.image / "link").symlink_to(self.base, target_is_directory=True)
            with self.assertRaises(admin.ImageError):
                admin.fingerprint(self.image)
            (self.image / "link").unlink()
            (self.image / "CON.txt").write_text("x")
            with self.assertRaises(admin.ImageError):
                admin.fingerprint(self.image)

    def test_reject_bad_headers_and_manifest(self):
        (self.image / "StartSWInstall.exe").write_bytes(b"not an executable")
        with self.assertRaises(admin.ImageError):
            admin.fingerprint(self.image)
        self.manifest.write_text('{"schema":1}')
        with self.assertRaises(admin.ImageError):
            admin.load_manifest(self.manifest)

    def test_manifest_is_exclusive_and_outside_media(self):
        with self.assertRaises(admin.ImageError):
            admin.outside_image(self.image / "manifest.json", self.image)
        with patch.object(admin, "verify_launcher"), patch.object(admin, "read_product_code", return_value=CODE):
            admin.create_manifest(self.image, self.manifest)
            self.assertEqual(admin.load_manifest(self.manifest)["product_code"], CODE)
            with self.assertRaises(FileExistsError):
                admin.create_manifest(self.image, self.manifest)

    def test_launcher_change_during_verification_is_rejected(self):
        def change(path):
            data = path.read_bytes()
            path.write_bytes(data + b"changed")
        with patch.object(admin, "verify_launcher", side_effect=change), patch.object(admin, "read_product_code", return_value=CODE):
            with self.assertRaises(admin.ImageError):
                admin.create_manifest(self.image, self.manifest)
        self.assertFalse(self.manifest.exists())

    def test_prefix_and_image_must_be_separate_and_marked(self):
        prefix, _ = make_prefix(self.base)
        self.assertEqual(admin.validate_prefix(prefix, self.image), prefix.resolve())
        (prefix / admin.MARKER).unlink()
        with self.assertRaises(OSError):
            admin.validate_prefix(prefix, self.image)
        with self.assertRaises(admin.ImageError):
            admin.validate_prefix(self.image, self.image)

    def test_real_command_and_scoped_cleanup(self):
        manifest_for(self.image, self.manifest)
        prefix, wine = make_prefix(self.base)
        calls = []
        def execute(args, **kw):
            calls.append((args, kw))
            return subprocess.CompletedProcess(args, 0, stdout=b"DisplayName REG_SZ SOLIDWORKS")
        with patch.object(admin.subprocess, "run", side_effect=execute), patch.dict(os.environ, {"SWCOMPAT_INSTALLER_URL": "secret"}):
            result = admin.run_deployment(self.image, self.manifest, wine, prefix, 120)
        self.assertEqual(result["launch"], "EXIT_ZERO")
        self.assertEqual(result["core_registration"], "OBSERVED")
        self.assertEqual(result["cleanup"], "STOP_WAIT_RETURNED")
        self.assertEqual(result["installation"], "NOT_VERIFIED")
        self.assertEqual(calls[2][0][-2:], ["/install", "/now"])
        self.assertEqual(calls[0][0][-1], "-k")
        self.assertEqual(calls[-1][0][-1], "-w")
        for _, kw in calls:
            self.assertEqual(kw["env"]["WINEPREFIX"], str(prefix.resolve()))
            self.assertNotIn("SWCOMPAT_INSTALLER_URL", kw["env"])

    def test_modified_image_never_launches(self):
        manifest_for(self.image, self.manifest)
        prefix, wine = make_prefix(self.base)
        (self.image / "payload.cab").write_bytes(b"modified")
        with patch.object(admin.subprocess, "run") as run:
            with self.assertRaises(admin.ImageError):
                admin.run_deployment(self.image, self.manifest, wine, prefix, 120)
            run.assert_not_called()

    def test_timeout_still_requests_prefix_cleanup(self):
        manifest_for(self.image, self.manifest)
        prefix, wine = make_prefix(self.base)
        calls = []
        def execute(args, **kw):
            calls.append(args)
            if args[0] == str(wine.resolve()):
                raise subprocess.TimeoutExpired("fixture", 120)
            return subprocess.CompletedProcess(args, 0)
        with patch.object(admin.subprocess, "run", side_effect=execute):
            result = admin.run_deployment(self.image, self.manifest, wine, prefix, 120)
        self.assertEqual(result["launch"], "TIMEOUT")
        self.assertEqual(result["cleanup"], "STOP_WAIT_RETURNED")
        self.assertEqual([c[-1] for c in calls[-2:]], ["-k", "-w"])

    @unittest.skipUnless(sys.platform == "win32", "Windows Installer API required")
    def test_reads_product_identity_from_real_synthetic_msi(self):
        from ctypes import wintypes
        msi = ctypes.WinDLL("msi")
        handle = wintypes.UINT
        signatures = {
            "MsiOpenDatabaseW": ([wintypes.LPCWSTR, ctypes.c_void_p, ctypes.POINTER(handle)], handle),
            "MsiDatabaseOpenViewW": ([handle, wintypes.LPCWSTR, ctypes.POINTER(handle)], handle),
            "MsiViewExecute": ([handle, handle], handle),
            "MsiViewClose": ([handle], handle),
            "MsiDatabaseCommit": ([handle], handle),
            "MsiCloseHandle": ([handle], handle),
        }
        for name, (args, result) in signatures.items():
            fn = getattr(msi, name)
            fn.argtypes, fn.restype = args, result
        path, db = self.base / "synthetic.msi", handle()
        self.assertEqual(msi.MsiOpenDatabaseW(str(path), ctypes.c_void_p(3), ctypes.byref(db)), 0)
        q = chr(96)
        statements = [
            f"CREATE TABLE {q}Property{q} ({q}Property{q} CHAR(72) NOT NULL, "
            f"{q}Value{q} CHAR(0) LOCALIZABLE PRIMARY KEY {q}Property{q})",
            f"INSERT INTO {q}Property{q} ({q}Property{q}, {q}Value{q}) VALUES ('ProductCode', '{CODE}')",
            f"INSERT INTO {q}Property{q} ({q}Property{q}, {q}Value{q}) VALUES ('ProductName', 'SOLIDWORKS fixture')",
        ]
        try:
            for sql in statements:
                view = handle()
                self.assertEqual(msi.MsiDatabaseOpenViewW(db, sql, ctypes.byref(view)), 0)
                try:
                    self.assertEqual(msi.MsiViewExecute(view, 0), 0)
                    self.assertEqual(msi.MsiViewClose(view), 0)
                finally:
                    msi.MsiCloseHandle(view)
            self.assertEqual(msi.MsiDatabaseCommit(db), 0)
        finally:
            msi.MsiCloseHandle(db)
        self.assertEqual(admin.read_product_code(path), CODE)

    def test_windows_signature_is_required(self):
        with patch.object(admin.sys, "platform", "linux"):
            with self.assertRaises(admin.ImageError):
                admin.verify_launcher(self.image / "StartSWInstall.exe")
        with patch.object(admin.sys, "platform", "win32"), patch.object(admin.subprocess, "run",
                return_value=subprocess.CompletedProcess([], 1, stdout=b"")):
            with self.assertRaises(admin.ImageError):
                admin.verify_launcher(self.image / "StartSWInstall.exe")


if __name__ == "__main__":
    unittest.main()

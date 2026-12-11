import json
from pathlib import Path
import struct
import tempfile
import unittest

from scripts.solidworks_manager_import_readiness import direct_imports, readiness, InvalidPE

def pe(path, imports=(), machine=0x14c):
    data=bytearray(4096)
    data[:2]=b"MZ"
    struct.pack_into("<I",data,0x3c,0x80)
    data[0x80:0x84]=b"PE\0\0"
    opt_size=224 if machine==0x14c else 240
    struct.pack_into("<HH",data,0x84,machine,1)
    struct.pack_into("<H",data,0x94,opt_size)
    opt=0x98
    struct.pack_into("<H",data,opt,0x10b if machine==0x14c else 0x20b)
    dirs=opt+(96 if machine==0x14c else 112)
    struct.pack_into("<I",data,dirs-4,16)
    if imports:
        struct.pack_into("<II",data,dirs+8,0x1000,(len(imports)+1)*20)
    struct.pack_into("<IIII",data,opt+opt_size+8,0xc00,0x1000,0xc00,0x400)
    for i,name in enumerate(imports):
        off=0x600+i*128
        struct.pack_into("<I",data,0x400+i*20+12,0x1000+off-0x400)
        raw=name.encode("ascii")
        data[off:off+len(raw)]=raw
    path.write_bytes(data)

class ReadinessTests(unittest.TestCase):
    def test_x86_uses_syswow64_and_reports_fixed_categories_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            app=root/"manager"
            sys32=root/"drive_c/windows/system32"
            wow=root/"drive_c/windows/syswow64"
            for p in (app,sys32,wow):
                p.mkdir(parents=True)
            setup=app/"setup.exe"
            pe(setup,("KERNEL32.dll","vcruntime140.dll","PRIVATE-HELPER.dll",
                      "OTHER-PRIVATE.dll","api-ms-win-core-file-l1-1-0.dll"))
            pe(wow/"kernel32.dll")
            pe(sys32/"vcruntime140.dll",machine=0x8664)
            pe(app/"private-helper.dll")
            pe(app/"other-private.dll",machine=0x8664)
            report=readiness(setup,root)
            self.assertEqual(report["architecture"],"x86")
            self.assertEqual(report["locations"],{
                "app_matching_machine":1,"system_matching_machine":1,
                "api_set_deferred":1,"not_observed":1,"architecture_unverified":1})
            self.assertEqual(report["unresolved_families"]["C_CPP_RUNTIME"],1)
            self.assertEqual(report["unresolved_families"]["OTHER"],1)
            self.assertNotIn("private",json.dumps(report).lower())
            self.assertFalse(report["loader_verified"])

    def test_x64_uses_system32(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            sys32=root/"drive_c/windows/system32"
            sys32.mkdir(parents=True)
            setup=root/"setup.exe"
            pe(setup,("ole32.dll",),machine=0x8664)
            pe(sys32/"ole32.dll",machine=0x8664)
            self.assertEqual(readiness(setup,root)["locations"]["system_matching_machine"],1)

    def test_truncated_and_invalid_import_name_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            setup=Path(tmp)/"setup.exe"
            setup.write_bytes(b"MZ")
            with self.assertRaises(InvalidPE):
                direct_imports(setup)
            pe(setup,("../outside.dll",))
            with self.assertRaisesRegex(InvalidPE,"^PE_IMPORT_NAME$"):
                direct_imports(setup)

    def test_missing_terminator_not_reported_as_complete(self):
        with tempfile.TemporaryDirectory() as tmp:
            setup=Path(tmp)/"setup.exe"
            pe(setup,("ole32.dll",))
            data=bytearray(setup.read_bytes())
            struct.pack_into("<I",data,0x98+96+12,20)
            setup.write_bytes(data)
            with self.assertRaisesRegex(InvalidPE,"^PE_IMPORT_TERMINATOR$"):
                direct_imports(setup)

if __name__=="__main__":
    unittest.main()

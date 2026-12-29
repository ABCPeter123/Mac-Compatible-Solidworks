import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

from scripts.private_root_native_relay import observe_and_finish


class PrivateRelayTests(unittest.TestCase):
    def trial(self, *, packet=b"SWCOMPAT_CHAIN_NATIVE_PID=321",
              identity=b"SWCOMPAT_PRIVATE_IDENTITY=PASS",
              root_exit=b"SWCOMPAT_PRIVATE_ROOT_EXIT=TIMEOUT",
              trailing=b"", code=0, clean=True, oracle=None,
              capture=b"SWCOMPAT_OWNER_CAPTURE=INTERIOR_VARIATION\n",
              calls=1, census=None, require_census=False, late_capture=False, modules=None, require_modules=False):
        source = (
            "import sys\nout=sys.stdout.buffer\n"
            "out.write(b'SWCOMPAT_PRIVATE_ROOT=STARTED\\n'+" + repr(packet) + "+b'\\n');out.flush()\n"
            "if sys.stdin.buffer.read(1)!=b'A':sys.exit(3)\n"
            "out.write(" + repr((census+b"\n" if census is not None else b"")+(modules+b"\n" if modules is not None else b"")+identity+b"\n"+root_exit+b"\n"+trailing) + ");out.flush()\n"
            "sys.exit("+str(code)+")\n"
        )
        with subprocess.Popen([sys.executable, "-c", source], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as p:
            with patch("scripts.private_root_native_relay.subprocess.run",
                       return_value=subprocess.CompletedProcess([], 0, stdout=capture)) as run, \
                 patch("scripts.private_root_native_relay.finish_disposable_trial", return_value=clean) as finish:
                result = observe_and_finish(p, Path("observer"), Path("wine"), Path("prefix"), {},
                                            timeout=3, synthetic_oracle=oracle, require_census=require_census,
                                            late_capture=late_capture, require_modules=require_modules)
                finish.assert_called_once()
                self.assertEqual(run.call_count, calls)
                if calls:
                    self.assertEqual(run.call_args.kwargs["input"], b"321\n")
            return result

    def test_timeout_root_distinct_from_observation(self):
        self.assertEqual(self.trial(), {"root_started":True, "identity":"PASS",
            "observation":"INTERIOR_VARIATION", "root_exit":"TIMEOUT", "cleanup":"PREFIX_REAPED"})

    def test_zero_exit(self):
        self.assertEqual(self.trial(root_exit=b"SWCOMPAT_PRIVATE_ROOT_EXIT=ZERO")["root_exit"], "ZERO")

    def test_cleanup_failure_discards_evidence(self):
        result = self.trial(clean=False)
        self.assertEqual(result["identity"], "NOT_VERIFIED")
        self.assertEqual(result["observation"], "CLEANUP_FAILED")

    def test_wrong_identity_and_exit(self):
        for args in ({"identity":b"SWCOMPAT_PRIVATE_IDENTITY=FAIL"}, {"code":1},
                     {"root_exit":b"SWCOMPAT_PRIVATE_ROOT_EXIT=OTHER"}, {"trailing":b"extra\n"}):
            with self.subTest(args=args):
                self.assertEqual(self.trial(**args)["identity"], "NOT_VERIFIED")

    def test_malformed_and_oracle_mismatch_never_capture(self):
        for args in ({"packet":b"SWCOMPAT_CHAIN_NATIVE_PID=0"}, {"oracle":lambda: 322}):
            with self.subTest(args=args):
                self.assertEqual(self.trial(calls=0, **args)["identity"], "NOT_VERIFIED")

    def test_post_capture_oracle_mismatch_no_ack(self):
        values = iter((321, 322))
        self.assertEqual(self.trial(oracle=lambda:next(values))["observation"], "ORACLE_MISMATCH")

    def test_no_variation_not_promoted(self):
        result = self.trial(capture=b"SWCOMPAT_OWNER_CAPTURE=NO_INTERIOR_VARIATION\n")
        self.assertEqual(result["observation"], "NO_INTERIOR_VARIATION")

    def test_census_bound_to_identity_and_cleanup(self):
        packet = b"SWCOMPAT_PRIVATE_CENSUS=2,2,1,1"
        result = self.trial(census=packet, require_census=True)
        self.assertEqual(result["census"], {"examined":2, "mapped":2, "pushbuttons":1, "enabled":1})
        for args in ({"clean":False}, {"identity":b"SWCOMPAT_PRIVATE_IDENTITY=FAIL"},
                     {"trailing":b"extra"}, {"code":1}):
            self.assertNotIn("census", self.trial(census=packet, require_census=True, **args))

    def test_census_rejects_unrequested_missing_and_invalid_packets(self):
        for packet, requested in ((None, True), (b"SWCOMPAT_PRIVATE_CENSUS=2,2,1,1", False),
                                  (b"SWCOMPAT_PRIVATE_CENSUS=65,2,1,1", True),
                                  (b"SWCOMPAT_PRIVATE_CENSUS=2,3,1,1", True),
                                  (b"SWCOMPAT_PRIVATE_CENSUS=2,2,0,1", True),
                                  (b"SWCOMPAT_PRIVATE_CENSUS=02,2,1,1", True),
                                  (b"SWCOMPAT_PRIVATE_CENSUS=PRIVATE_NAME", True)):
            with self.subTest(packet=packet, requested=requested):
                result = self.trial(census=packet, require_census=requested)
                self.assertEqual(result["identity"], "NOT_VERIFIED")
                self.assertNotIn("census", result)

    def test_recheck_failure_before_optional_evidence_is_not_census_error(self):
        for require_census, require_modules in ((False, False), (True, False), (True, True)):
            with self.subTest(census=require_census, modules=require_modules):
                result = self.trial(identity=b"SWCOMPAT_PRIVATE_IDENTITY=FAIL", code=1,
                    require_census=require_census, require_modules=require_modules,
                    late_capture=True,
                    capture=b"SWCOMPAT_OWNER_LATE_CAPTURE=INTERIOR_VARIATION,INTERIOR_VARIATION,SAME_FRAME,UNAMBIGUOUS\n")
                self.assertEqual(result["observation"], "IDENTITY_RECHECK_FAILED")
                self.assertEqual(result["identity"], "NOT_VERIFIED")
                self.assertEqual(result["root_exit"], "UNKNOWN")
                for key in ("census", "owner_module_families", "initial_observation",
                            "late_observation", "sample_geometry"):
                    self.assertNotIn(key, result)
                malformed = self.trial(identity=b"SWCOMPAT_PRIVATE_IDENTITY=PASS",
                    require_census=require_census, require_modules=require_modules)
                if require_census:
                    self.assertEqual(malformed["identity"], "NOT_VERIFIED")
                    self.assertEqual(malformed["observation"], "UNEXPECTED_OUTPUT")

    def test_census_unavailable_distinct_from_no_buttons(self):
        self.assertIsNone(self.trial(census=b"SWCOMPAT_PRIVATE_CENSUS=UNAVAILABLE",
                                    require_census=True)["census"])
        self.assertEqual(self.trial(census=b"SWCOMPAT_PRIVATE_CENSUS=1,0,0,0",
                                    require_census=True)["census"]["pushbuttons"], 0)

    def test_manager_failure_diagnostics_are_bounded_and_not_success(self):
        prefix = b"SWCOMPAT_PRIVATE_ROOT=STARTED\n"
        suffix = b"SWCOMPAT_PRIVATE_IDENTITY=FAIL\nSWCOMPAT_PRIVATE_ROOT_EXIT=NONZERO\n"
        good = b"SWCOMPAT_PRIVATE_DISCOVERY=ROOT_EXITED,DLL_NOT_FOUND\n"
        for packet, tail, code, clean, enabled, accepted in (
            (good,suffix,1,True,True,True),
            (good,suffix,0,True,True,False),
            (good,suffix,1,False,True,False),
            (good,suffix,1,True,False,False),
            (good,suffix+b"EXTRA\n",1,True,True,False),
            (good,suffix.replace(b"NONZERO",b"ZERO"),1,True,True,False),
            (b"SWCOMPAT_PRIVATE_DISCOVERY=NO_WINDOW,DLL_NOT_FOUND\n",suffix,1,True,True,False),
            (b"SWCOMPAT_PRIVATE_DISCOVERY=PRIVATE,UNKNOWN\n",suffix,1,True,True,False),
        ):
            source = "import sys;sys.stdout.buffer.write("+repr(prefix+packet+tail)+");sys.stdout.flush();sys.exit("+str(code)+")"
            with self.subTest(packet=packet, code=code, clean=clean, enabled=enabled), \
                 subprocess.Popen([sys.executable,"-c",source],stdin=subprocess.PIPE,stdout=subprocess.PIPE) as p, \
                 patch("scripts.private_root_native_relay.finish_disposable_trial",return_value=clean), \
                 patch("scripts.private_root_native_relay.subprocess.run") as observer:
                result = observe_and_finish(p,Path("observer"),Path("wine"),Path("prefix"),{},
                    timeout=3, manager_diagnostics=enabled)
                observer.assert_not_called()
                self.assertEqual(result["identity"],"NOT_VERIFIED")
                self.assertEqual("discovery_reason" in result,accepted)
                if accepted:
                    self.assertEqual(result["early_exit"],"DLL_NOT_FOUND")
                    self.assertEqual(result["root_exit"],"NONZERO")

    def test_late_capture_requires_complete_packet_and_bound_identity(self):
        options = {"late_capture": True, "require_census": True,
                   "census": b"SWCOMPAT_PRIVATE_CENSUS=2,2,1,1",
                   "require_modules": True, "modules": b"SWCOMPAT_PRIVATE_MODULES=17"}
        good = b"SWCOMPAT_OWNER_LATE_CAPTURE=NO_INTERIOR_VARIATION,INTERIOR_VARIATION,FRAME_CHANGED,RECOVERED_UNIQUENESS\n"
        result = self.trial(capture=good, **options)
        self.assertEqual(result["initial_observation"], "NO_INTERIOR_VARIATION")
        self.assertEqual(result["sample_geometry"], "FRAME_CHANGED")
        self.assertEqual(result["late_uniqueness"], "RECOVERED_UNIQUENESS")
        self.assertEqual(result["observation"], "INTERIOR_VARIATION")
        self.assertTrue(result["owner_module_families"]["webview2_loader"])
        self.assertTrue(result["owner_module_families"]["direct3d"])
        self.assertFalse(result["owner_module_families"]["cef"])
        for overrides in ({"clean":False}, {"identity":b"SWCOMPAT_PRIVATE_IDENTITY=FAIL"},
                          {"modules":b"SWCOMPAT_PRIVATE_MODULES=32"},
                          {"modules":b"SWCOMPAT_PRIVATE_MODULES=01"},
                          {"modules":None}):
            result=self.trial(capture=good, **{**options,**overrides})
            self.assertEqual(result["identity"],"NOT_VERIFIED")
            self.assertNotIn("owner_module_families",result)
            self.assertNotIn("late_observation",result)
            self.assertNotIn("sample_geometry",result)
            self.assertNotIn("late_uniqueness",result)
        for bad in (b"SWCOMPAT_OWNER_CAPTURE=INTERIOR_VARIATION\n",
                    b"SWCOMPAT_OWNER_CAPTURE=OWNER_CHANGED\n",
                    b"SWCOMPAT_OWNER_LATE_CAPTURE=INTERIOR_VARIATION,OWNER_CHANGED,SAME_FRAME,UNAMBIGUOUS\n",
                    b"SWCOMPAT_OWNER_LATE_CAPTURE=INTERIOR_VARIATION,INTERIOR_VARIATION\n",
                    b"SWCOMPAT_OWNER_LATE_CAPTURE=INTERIOR_VARIATION,INTERIOR_VARIATION,UNKNOWN\n",
                    b"SWCOMPAT_OWNER_LATE_CAPTURE=INTERIOR_VARIATION,INTERIOR_VARIATION,SAME_FRAME\n",
                    b"SWCOMPAT_OWNER_LATE_CAPTURE=INTERIOR_VARIATION,INTERIOR_VARIATION,SAME_FRAME,UNKNOWN\n",
                    good+b"extra"):
            result=self.trial(capture=bad, **options)
            self.assertEqual(result["identity"],"NOT_VERIFIED")
            self.assertNotIn("late_observation",result)
        result=self.trial(capture=b"SWCOMPAT_OWNER_LATE_CAPTURE=INTERIOR_VARIATION,NO_INTERIOR_VARIATION,SAME_FRAME,UNAMBIGUOUS\n",**options)
        self.assertEqual(result["observation"],"NO_INTERIOR_VARIATION")
        self.assertEqual(result["sample_geometry"],"SAME_FRAME")
        self.assertEqual(result["late_uniqueness"],"UNAMBIGUOUS")
        for state in ("LATE_ORIGINAL_WINDOW_MISSING", "LATE_ORIGINAL_WINDOW_AMBIGUOUS"):
            result = self.trial(capture=("SWCOMPAT_OWNER_CAPTURE=" + state + "\n").encode(), **options)
            self.assertEqual(result["observation"], state)
            self.assertEqual(result["identity"], "NOT_VERIFIED")
            self.assertNotIn("late_uniqueness", result)
            self.assertNotIn("owner_module_families", result)
        for phase in ("INITIAL", "LATE"):
            for reason in ("OWNER_MISSING", "OWNER_AMBIGUOUS", "WINDOW_CHANGED", "FRAME_UNSTABLE"):
                state = phase + "_" + reason
                result = self.trial(capture=("SWCOMPAT_OWNER_CAPTURE=" + state + "\n").encode(), **options)
                self.assertEqual(result["observation"], state)
                self.assertEqual(result["identity"], "NOT_VERIFIED")
                self.assertNotIn("sample_geometry", result)
                self.assertNotIn("owner_module_families", result)

    def test_extended_structure_packet_remains_bounded(self):
        import os
        import time
        from scripts.private_root_native_relay import MAX_PRIVATE_PACKET_BYTES, read_line
        read_fd, write_fd = os.pipe()
        packet = b"x" * 211 + b"\n"
        try:
            os.write(write_fd, packet)
            os.close(write_fd)
            self.assertEqual(read_line(read_fd, time.monotonic() + 1), packet[:-1])
        finally:
            os.close(read_fd)
        self.assertEqual(MAX_PRIVATE_PACKET_BYTES, 224)

class BoundRelayTests(unittest.TestCase):
    def trial(self, *, binding=True, resolved=654, revalidated=True, finished=True,
              prepared=True, final_held=False, exit_kind=b"ZERO", delegated=False, lease=False,
              clean=True, modules=None, reason="UNCLASSIFIED", census_packet=b"SWCOMPAT_PRIVATE_CENSUS=2,2,1,1\n",
              packet=b"SWCOMPAT_SYNTHETIC_HELD_WINDOW=321,42",
              first=b"SWCOMPAT_SYNTHETIC_HELD_RECHECK=PASS",
              capture=b"SWCOMPAT_OWNER_LATE_CAPTURE=INTERIOR_VARIATION,INTERIOR_VARIATION,FRAME_CHANGED,BOUND_WINDOW\n",
              density_diagnostic=False, require_virtual_census=False, require_host_family=False):
        from unittest.mock import Mock
        adapter=Mock() if binding else None
        if adapter is not None:
            adapter.resolve.return_value=resolved
            adapter.revalidate.return_value=revalidated
            adapter.finish.return_value=finished
            adapter.prepare_finish.return_value=prepared
            adapter.failure_reason=reason
        prefix=b"SWCOMPAT_PRIVATE_ROOT=STARTED\n"+packet+b"\n"
        evidence=census_packet+(modules if modules is not None else b"")
        tail=b"SWCOMPAT_PRIVATE_IDENTITY=PASS\nSWCOMPAT_PRIVATE_ROOT_EXIT="+exit_kind+b"\n"
        code=("import sys,subprocess\nout=sys.stdout.buffer\nout.write("+repr(prefix)+");out.flush()\n"
              "if sys.stdin.buffer.read(1)!=b'A':sys.exit(3)\n"
              "out.write("+repr(first+b"\n")+");out.flush()\n"
              "if sys.stdin.buffer.read(1)!=b'B':sys.exit(4)\n"
              "out.write("+repr(evidence)+");out.flush()\n"+
              ("out.write(b'SWCOMPAT_SYNTHETIC_FINAL_HELD=READY\\n');out.flush()\n"
               "if sys.stdin.buffer.read(1)!=b'C':sys.exit(5)\n" if final_held else "")+
              ("subprocess.Popen([sys.executable,'-c',\"import sys;sys.stdin.buffer.read(1)\"],"
               "stdin=sys.stdin,stdout=sys.stdout,stderr=subprocess.DEVNULL)\n"
               "out.write(b'SWCOMPAT_PRIVATE_JOB_LEASE=HELD\\n');out.flush()\n" if lease else "")+
              "out.write("+repr(tail)+");out.flush()\n")
        with subprocess.Popen([sys.executable,"-c",code],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as p, \
             patch("scripts.private_root_native_relay.subprocess.run",return_value=subprocess.CompletedProcess([],0,stdout=capture)) as run, \
             patch("scripts.private_root_native_relay.finish_disposable_trial",return_value=clean):
            env={"SWCOMPAT_PRIVATE_DELEGATED_BOUND":"1"} if delegated else {}
            result=observe_and_finish(p,Path("observer"),Path("wine"),Path("prefix"),env,timeout=3,
                                      require_census=True,require_modules=modules is not None,late_capture=True,binding=adapter,
                                      density_diagnostic=density_diagnostic,require_virtual_census=require_virtual_census,
                                      require_host_family=require_host_family)
            if run.called:
                self.assertEqual(run.call_args.kwargs["input"],b"321,654\n")
            return result,run.call_count
    def test_bound_relay_accepts_full_transaction(self):
        result,calls=self.trial()
        self.assertEqual(calls,1)
        self.assertEqual(result["identity"],"PASS")
        self.assertEqual(result["native_window_binding"],"VERIFIED")
        self.assertEqual(result["census"]["enabled"],1)
    def test_density_is_bound_categorical_and_never_upgrades_visibility(self):
        base=b"SWCOMPAT_OWNER_LATE_CAPTURE=NO_INTERIOR_VARIATION,NO_INTERIOR_VARIATION,SAME_FRAME,BOUND_WINDOW\n"
        density=base+b"SWCOMPAT_OWNER_DENSITY=SPARSE,DISTRIBUTED\n"
        good=density+b"SWCOMPAT_OWNER_SPATIAL=LOCALIZED,MULTI_REGION\n"
        result,_=self.trial(capture=good,density_diagnostic=True)
        self.assertEqual(result["identity"],"PASS")
        self.assertEqual(result["observation"],"NO_INTERIOR_VARIATION")
        self.assertEqual(result["native_pixel_density"],["SPARSE","DISTRIBUTED"])
        self.assertEqual(result["native_spatial_variation"],["LOCALIZED","MULTI_REGION"])
        result,_=self.trial(capture=good,density_diagnostic=True,clean=False)
        self.assertNotIn("native_pixel_density",result)
        self.assertNotIn("native_spatial_variation",result)
        for bad in (base, density, good+b"extra\n",
                    good.replace(b"SPARSE",b"UNKNOWN"),
                    good.replace(b"LOCALIZED",b"UNKNOWN"),
                    good.replace(b"BOUND_WINDOW",b"UNAMBIGUOUS"),
                    good.replace(b"SWCOMPAT_OWNER_DENSITY",b"OTHER")):
            result,_=self.trial(capture=bad,density_diagnostic=True)
            self.assertEqual(result["identity"],"NOT_VERIFIED")
            self.assertNotIn("native_pixel_density",result)
        result,_=self.trial(capture=good,density_diagnostic=False)
        self.assertEqual(result["identity"],"NOT_VERIFIED")

    def test_virtual_census_is_bounded_and_requires_verified_scope(self):
        base=b"SWCOMPAT_PRIVATE_CENSUS=3,3,0,0\n"
        scope=b"SWCOMPAT_PRIVATE_CENSUS_SCOPE=VERIFIED_BROWSER_DESCENDANTS\n"
        virtual=b"SWCOMPAT_PRIVATE_VIRTUAL_CENSUS=BOUNDED,12,2,1,8\n"
        layout=b"SWCOMPAT_PRIVATE_BROWSER_LAYOUT=PARTIAL\n"
        runtime=b"SWCOMPAT_PRIVATE_BROWSER_RUNTIME_FILE=SAME_INSTALLED_FILE\n"
        result,_=self.trial(census_packet=base+scope+virtual+layout+runtime,require_virtual_census=True)
        self.assertEqual(result["identity"],"PASS")
        self.assertEqual(result["census"]["pushbuttons"],0)
        self.assertEqual(result["native_browser_layout"],"PARTIAL")
        self.assertEqual(result["native_browser_runtime_file"],"SAME_INSTALLED_FILE")
        self.assertEqual(result["virtual_accessibility_census"],
                         {"status":"BOUNDED","examined":12,"pushbuttons":2,"enabled":1,"limits":["CHILD_COUNT"]})
        mapped=virtual.replace(b",8\n",b",1024\n")
        result,_=self.trial(census_packet=base+scope+mapped+layout+runtime,require_virtual_census=True)
        self.assertEqual(result["virtual_accessibility_census"]["limits"],["OUTSIDE_SCOPE"])
        for packet in (base+virtual+layout+runtime, base+scope, base+scope+virtual,
                       base+scope+virtual+layout, base+scope+virtual+layout+runtime+runtime,
                       base+scope+virtual+layout.replace(b"PARTIAL",b"UNKNOWN")+runtime,
                       base+scope+virtual+layout+runtime.replace(b"SAME_INSTALLED_FILE",b"UNKNOWN"),
                       base+scope+virtual.replace(b"12,2,1",b"65,2,1")+layout+runtime,
                       base+scope+virtual.replace(b"12,2,1",b"12,1,2")+layout+runtime,
                       base+scope+virtual.replace(b",8\n",b",2048\n")+layout+runtime):
            result,_=self.trial(census_packet=packet,require_virtual_census=True)
            self.assertEqual(result["identity"],"NOT_VERIFIED")
            self.assertNotIn("virtual_accessibility_census",result)
        result,_=self.trial(census_packet=base+scope+virtual+layout+runtime,require_virtual_census=True,clean=False)
        self.assertNotIn("virtual_accessibility_census",result)
        self.assertNotIn("native_browser_layout",result)
        self.assertNotIn("native_browser_runtime_file",result)
        unavailable=b"SWCOMPAT_PRIVATE_VIRTUAL_CENSUS=UNAVAILABLE\n"
        no_layout=layout.replace(b"PARTIAL",b"UNAVAILABLE")
        no_runtime=runtime.replace(b"SAME_INSTALLED_FILE",b"UNAVAILABLE")
        result,_=self.trial(census_packet=base+unavailable+no_layout+runtime,require_virtual_census=True)
        self.assertEqual(result["identity"],"NOT_VERIFIED")
        result,_=self.trial(census_packet=base+unavailable+no_layout+no_runtime,require_virtual_census=True)
        self.assertEqual(result["native_browser_runtime_file"],"UNAVAILABLE")

    def test_final_held_handshake_is_required_for_timeout(self):
        result,_=self.trial(final_held=True,exit_kind=b"TIMEOUT")
        self.assertEqual(result["identity"],"PASS")
        self.assertEqual(result["root_exit"],"TIMEOUT")
        result,_=self.trial(final_held=True,exit_kind=b"TIMEOUT",prepared=False,reason="FENCE_TIMEOUT")
        self.assertEqual(result["observation"],"NATIVE_BINDING_FAILED")
        self.assertEqual(result["native_binding_phase"],"PREPARE_FINISH")
        self.assertEqual(result["native_binding_failure"],"FENCE_TIMEOUT")
        for options in (dict(exit_kind=b"TIMEOUT"),
                        dict(final_held=True,exit_kind=b"ZERO")):
            result,_=self.trial(**options)
            self.assertEqual(result["identity"],"NOT_VERIFIED")

    def test_delegated_timeout_requires_a_job_lease(self):
        result,_=self.trial(final_held=True,exit_kind=b"TIMEOUT",delegated=True,lease=True)
        self.assertEqual(result["identity"],"PASS")
        self.assertEqual(result["native_job_lease"],"HELD_THROUGH_FINAL_CHECK")
        result,_=self.trial(final_held=True,exit_kind=b"TIMEOUT",delegated=True)
        self.assertEqual(result["identity"],"NOT_VERIFIED")
        result,_=self.trial(final_held=True,exit_kind=b"TIMEOUT",delegated=True,lease=True,clean=False)
        self.assertNotIn("native_job_lease",result)

    def test_binding_failure_categories_are_bounded_and_discarded_on_cleanup_failure(self):
        for options,phase in ((dict(resolved=None),"RESOLVE"),
                              (dict(revalidated=False),"REVALIDATE"),
                              (dict(finished=False),"FINISH")):
            for reason,expected in (("FENCE_TIMEOUT","FENCE_TIMEOUT"),
                                    ("PID=321,HWND=42","UNCLASSIFIED"),
                                    (None,"UNCLASSIFIED")):
                result,_=self.trial(reason=reason,**options)
                self.assertEqual(result["observation"],"NATIVE_BINDING_FAILED")
                self.assertEqual(result["native_binding_phase"],phase)
                self.assertEqual(result["native_binding_failure"],expected)
                self.assertEqual(result["identity"],"NOT_VERIFIED")
                result,_=self.trial(reason=reason,clean=False,**options)
                self.assertNotIn("native_binding_phase",result)
                self.assertNotIn("native_binding_failure",result)

    def test_verified_browser_census_scope_is_bound(self):
        numeric=b"SWCOMPAT_PRIVATE_CENSUS=2,2,1,1\n"
        scope=b"SWCOMPAT_PRIVATE_CENSUS_SCOPE=VERIFIED_BROWSER_DESCENDANTS\n"
        result,_=self.trial(census_packet=numeric+scope)
        self.assertEqual(result["identity"],"PASS")
        self.assertEqual(result["census_scope"],"VERIFIED_BROWSER_DESCENDANTS")
        for options in (dict(clean=False),dict(finished=False),dict(revalidated=False)):
            result,_=self.trial(census_packet=numeric+scope,**options)
            self.assertNotIn("census_scope",result)
        for packet in (numeric+scope+scope,
                       numeric+b"SWCOMPAT_PRIVATE_CENSUS_SCOPE=OTHER\n",
                       b"SWCOMPAT_PRIVATE_CENSUS=UNAVAILABLE\n"+scope):
            result,_=self.trial(census_packet=packet)
            self.assertEqual(result["identity"],"NOT_VERIFIED")
            self.assertNotIn("census_scope",result)

    def test_census_failure_is_categorical_and_bound(self):
        unavailable=b"SWCOMPAT_PRIVATE_CENSUS=UNAVAILABLE\n"
        for reason in (b"ROOT_INVALID",b"WINDOW_LIMIT",b"WINDOW_CHANGED",
                       b"OWNER_MISMATCH",b"COM_INIT_FAILED",b"TREE_CHANGED",b"NO_FOREIGN_CHILD",
                       b"PROCESS_CHANGED",b"WINDOW_SET_CHANGED",b"ANCESTRY_CHANGED"):
            packet=b"SWCOMPAT_PRIVATE_CENSUS_FAILURE="+reason+b"\n"
            result,_=self.trial(census_packet=unavailable+packet)
            self.assertEqual(result["identity"],"PASS")
            self.assertIsNone(result["census"])
            self.assertEqual(result["census_failure"],reason.decode("ascii"))
            for options in (dict(clean=False),dict(finished=False),dict(revalidated=False)):
                result,_=self.trial(census_packet=unavailable+packet,**options)
                self.assertNotIn("census_failure",result)
        for packet in (b"SWCOMPAT_PRIVATE_CENSUS=2,2,1,1\nSWCOMPAT_PRIVATE_CENSUS_FAILURE=OWNER_MISMATCH\n",
                       unavailable+b"SWCOMPAT_PRIVATE_CENSUS_FAILURE=PRIVATE_NAME\n",
                       unavailable+b"SWCOMPAT_PRIVATE_CENSUS_FAILURE=OWNER_MISMATCH\n"*2):
            result,_=self.trial(census_packet=packet)
            self.assertEqual(result["identity"],"NOT_VERIFIED")
            self.assertNotIn("census_failure",result)

    def test_initial_browser_evidence_is_bound_and_categorical(self):
        late=b"SWCOMPAT_PRIVATE_MODULES=1,ROOT_BROWSER=OBSERVED,BROWSER_WINDOW=VISIBLE_CLASS,HIDDEN_REASON=NOT_APPLICABLE\n"
        early=b"SWCOMPAT_PRIVATE_INITIAL_BROWSER=HIDDEN_CLASS,MIXED\n"
        result,_=self.trial(modules=late+early)
        self.assertEqual(result["identity"],"PASS")
        self.assertEqual(result["owner_module_families"]["initial_browser_hidden_reason"],"MIXED")
        self.assertEqual(result["owner_module_families"]["browser_host_window"],"VISIBLE_CLASS")
        for packet in (late+early+early, late+early.replace(b"MIXED",b"NOT_APPLICABLE"),
                       late+early.replace(b"MIXED",b"PRIVATE_PID"),
                       b"SWCOMPAT_PRIVATE_MODULES=1\n"+early):
            result,_=self.trial(modules=packet)
            self.assertEqual(result["identity"],"NOT_VERIFIED")
            self.assertNotIn("owner_module_families",result)
        for options in (dict(clean=False),dict(finished=False),dict(revalidated=False)):
            result,_=self.trial(modules=late+early,**options)
            self.assertEqual(result["identity"],"NOT_VERIFIED")
            self.assertNotIn("owner_module_families",result)

    def test_host_family_requires_bound_categorical_evidence(self):
        modules=(b"SWCOMPAT_PRIVATE_MODULES=1,ROOT_BROWSER=OBSERVED,BROWSER_WINDOW=VISIBLE_CLASS,HIDDEN_REASON=NOT_APPLICABLE\n"
                 b"SWCOMPAT_PRIVATE_INITIAL_BROWSER=VISIBLE_CLASS,NOT_APPLICABLE\n"
                 b"SWCOMPAT_PRIVATE_BROWSER_ANCESTORS=NOT_APPLICABLE,NOT_APPLICABLE\n")
        host=b"SWCOMPAT_PRIVATE_HOST_FAMILY=25,WINDOW=WINFORMS,TOKEN=NOT_ELEVATED\n"
        structure=b"SWCOMPAT_PRIVATE_BROWSER_STRUCTURE=OBSERVED,COUNT=3,SAME=1,MIN=1,MAX=4,STYLE=3,WIDGETS=1,ARCH=X86,WIDGET_LAYOUT=PARTIAL,WIDGET_OCCLUSION=CLEAR,WIDGET_OCCLUDER=NONE,WIDGET_HITS=9/0/0\n"
        result,_=self.trial(modules=modules+host+structure,require_host_family=True)
        self.assertEqual(result["identity"],"PASS")
        self.assertEqual(result["native_browser_structure"]["max_depth"],4)
        self.assertEqual(result["native_browser_structure"]["widget_layout"],"PARTIAL")
        self.assertEqual(result["native_browser_structure"]["widget_occlusion"],"CLEAR")
        self.assertEqual(result["native_browser_structure"]["widget_occluder"],"NONE")
        family=result["native_host_family"]
        self.assertEqual(family["window_class"],"WINFORMS")
        self.assertEqual(family["token_elevation"],"NOT_ELEVATED")
        self.assertTrue(family["modules"]["clr"])
        self.assertTrue(family["modules"]["webview2_wpf"])
        self.assertTrue(family["modules"]["webview2_winforms"])
        self.assertFalse(family["modules"]["wpf"])
        for packet in (modules, modules+host, modules+host+structure+structure,
                       modules+host+structure.replace(b"MAX=4",b"MAX=33"),
                       modules+host+structure.replace(b"WIDGET_LAYOUT=PARTIAL",b"WIDGET_LAYOUT=NO_VISIBLE"),
                       modules+host+structure.replace(b"WIDGET_LAYOUT=PARTIAL",b"WIDGET_LAYOUT=PRIVATE"),
                       modules+host.replace(b"25,",b"128,")+structure,
                       modules+host.replace(b"25,",b"025,")+structure,
                       modules+host.replace(b"TOKEN=NOT_ELEVATED",b"TOKEN=PRIVATE")+structure,
                       modules+host.replace(b"WINFORMS",b"PRIVATE_NAME")+structure):
            result,_=self.trial(modules=packet,require_host_family=True)
            self.assertEqual(result["identity"],"NOT_VERIFIED")
            self.assertNotIn("native_host_family",result)
        result,_=self.trial(modules=modules+host+structure,require_host_family=True,clean=False)
        self.assertNotIn("native_host_family",result)

    def test_layout_and_structure_must_describe_the_same_visible_windows(self):
        census=(b"SWCOMPAT_PRIVATE_CENSUS=3,3,0,0\n"
                b"SWCOMPAT_PRIVATE_CENSUS_SCOPE=VERIFIED_BROWSER_DESCENDANTS\n"
                b"SWCOMPAT_PRIVATE_VIRTUAL_CENSUS=UNAVAILABLE\n"
                b"SWCOMPAT_PRIVATE_BROWSER_LAYOUT=PARTIAL\n"
                b"SWCOMPAT_PRIVATE_BROWSER_RUNTIME_FILE=SAME_INSTALLED_FILE\n")
        modules=(b"SWCOMPAT_PRIVATE_MODULES=1,ROOT_BROWSER=OBSERVED,BROWSER_WINDOW=VISIBLE_CLASS,HIDDEN_REASON=NOT_APPLICABLE\n"
                 b"SWCOMPAT_PRIVATE_INITIAL_BROWSER=VISIBLE_CLASS,NOT_APPLICABLE\n"
                 b"SWCOMPAT_PRIVATE_BROWSER_ANCESTORS=NOT_APPLICABLE,NOT_APPLICABLE\n"
                 b"SWCOMPAT_PRIVATE_HOST_FAMILY=0,WINDOW=MFC,TOKEN=ELEVATED\n")
        structure=b"SWCOMPAT_PRIVATE_BROWSER_STRUCTURE=OBSERVED,COUNT=1,SAME=0,MIN=2,MAX=2,STYLE=0,WIDGETS=1,ARCH=X86,WIDGET_LAYOUT=PARTIAL,WIDGET_OCCLUSION=CLEAR,WIDGET_OCCLUDER=NONE,WIDGET_HITS=9/0/0\n"
        result,_=self.trial(census_packet=census,modules=modules+structure,
                            require_virtual_census=True,require_host_family=True)
        self.assertEqual(result["identity"],"PASS")
        self.assertEqual(result["native_browser_structure"]["widget_layout"],"PARTIAL")
        self.assertEqual(result["native_browser_structure"]["widget_occlusion"],"CLEAR")
        self.assertEqual(result["native_browser_structure"]["widget_occluder"],"NONE")
        bad=census.replace(b"BROWSER_LAYOUT=PARTIAL",b"BROWSER_LAYOUT=NO_VISIBLE")
        result,_=self.trial(census_packet=bad,modules=modules+structure,
                            require_virtual_census=True,require_host_family=True)
        self.assertEqual(result["identity"],"NOT_VERIFIED")
        self.assertNotIn("native_browser_structure",result)

    def test_browser_ancestor_evidence_requires_bound_pair_and_fences(self):
        late=b"SWCOMPAT_PRIVATE_MODULES=1,ROOT_BROWSER=OBSERVED,BROWSER_WINDOW=HIDDEN_CLASS,HIDDEN_REASON=MIXED\n"
        early=b"SWCOMPAT_PRIVATE_INITIAL_BROWSER=HIDDEN_CLASS,SELF_STYLE_UNSET\n"
        ancestors=b"SWCOMPAT_PRIVATE_BROWSER_ANCESTORS=NOT_APPLICABLE,INTERMEDIATE\n"
        result,_=self.trial(modules=late+early+ancestors)
        self.assertEqual(result["identity"],"PASS")
        self.assertEqual(result["owner_module_families"]["initial_browser_ancestor_location"],"NOT_APPLICABLE")
        self.assertEqual(result["owner_module_families"]["browser_ancestor_location"],"INTERMEDIATE")
        for packet in (late+ancestors, late+early+ancestors+ancestors,
                       late+early+ancestors.replace(b"INTERMEDIATE",b"PID=123"),
                       late+early+ancestors.replace(b"NOT_APPLICABLE",b"BOUND_ROOT"),
                       late+early+ancestors.replace(b"INTERMEDIATE",b"NOT_APPLICABLE")):
            result,_=self.trial(modules=packet)
            self.assertEqual(result["identity"],"NOT_VERIFIED")
            self.assertNotIn("owner_module_families",result)
        for options in (dict(clean=False),dict(finished=False),dict(revalidated=False)):
            result,_=self.trial(modules=late+early+ancestors,**options)
            self.assertEqual(result["identity"],"NOT_VERIFIED")
            self.assertNotIn("owner_module_families",result)

    def test_unrequested_or_invalid_held_identity_never_captures(self):
        for options in (dict(binding=False),dict(resolved=None),
                        dict(packet=b"SWCOMPAT_SYNTHETIC_HELD_WINDOW=321,18446744073709551616")):
            result,calls=self.trial(**options)
            self.assertEqual(calls,0)
            self.assertEqual(result["identity"],"NOT_VERIFIED")
    def test_failed_fence_recheck_and_cleanup_strip_all_evidence(self):
        for options in (dict(revalidated=False),dict(finished=False),dict(clean=False),
                        dict(first=b"SWCOMPAT_PRIVATE_IDENTITY=FAIL"),
                        dict(capture=b"SWCOMPAT_OWNER_LATE_CAPTURE=INTERIOR_VARIATION,INTERIOR_VARIATION,FRAME_CHANGED,UNAMBIGUOUS\n")):
            result,_=self.trial(**options)
            self.assertEqual(result["identity"],"NOT_VERIFIED")
            for field in ("native_window_binding","census","initial_observation","late_observation"):
                self.assertNotIn(field,result)

class LaunchBindingTests(unittest.TestCase):
    def adapter(self,events=None,errors=None):
        import threading
        from scripts.launch_native_window_binding import LaunchBinding
        return LaunchBinding(events if events is not None else [],
                             errors if errors is not None else [],{},threading.Lock(),{},Path("observer"))

    def test_resolve_reports_only_fixed_failure_reasons(self):
        import time
        for events,state,reason in (
            ([],"VISIBLE","NO_PEER_WINDOW_EVENT"),
            ([(321,1,b"ADD",43,654)],"VISIBLE","NO_HELD_HWND_MAPPING"),
            ([(321,1,b"ADD",42,654)],"ABSENT","NATIVE_NOT_VISIBLE"),
            ([(321,1,b"ADD",42,654)],"MISMATCH","NATIVE_VISIBILITY_MISMATCH"),
        ):
            adapter=self.adapter(events)
            with patch.object(adapter,"state",return_value=state),patch.object(adapter,"fence") as fence:
                self.assertIsNone(adapter.resolve(321,42,time.monotonic()+.01))
                self.assertEqual(adapter.failure_reason,reason)
                fence.assert_not_called()
        adapter=self.adapter(errors=[True])
        self.assertIsNone(adapter.resolve(321,42,time.monotonic()+1))
        self.assertEqual(adapter.failure_reason,"COLLECTOR_ERROR")

    def test_fence_and_finish_fail_closed(self):
        import time
        events=[(321,1,b"ADD",42,654)]
        adapter=self.adapter(events)
        with patch.object(adapter,"state",return_value="VISIBLE"), \
             patch("scripts.launch_native_window_binding.secrets.randbits",return_value=7), \
             patch("scripts.launch_native_window_binding.time.sleep",
                   side_effect=lambda _:events.append((321,2,b"FENCE",7,0))):
            self.assertEqual(adapter.resolve(321,42,time.monotonic()+1),654)
        self.assertTrue(adapter.identity==(321,42,654))
        self.assertFalse(adapter.revalidate(322,42,654,time.monotonic()+1))
        self.assertEqual(adapter.failure_reason,"IDENTITY_MISMATCH")
        with patch.object(adapter,"state",return_value="VISIBLE"):
            self.assertFalse(adapter.finish(321,42,654,"ZERO",time.monotonic()+1))
            self.assertEqual(adapter.failure_reason,"WINDOW_STILL_VISIBLE")
        with patch.object(adapter,"state",return_value="MISMATCH"):
            self.assertFalse(adapter.finish(321,42,654,"ZERO",time.monotonic()+1))
            self.assertEqual(adapter.failure_reason,"FINISH_VISIBILITY_MISMATCH")
        with patch.object(adapter,"state",return_value="ABSENT"):
            self.assertTrue(adapter.finish(321,42,654,"ZERO",time.monotonic()+1))
        self.assertFalse(adapter.finish(321,42,654,"NONZERO",time.monotonic()+1))
        self.assertEqual(adapter.failure_reason,"ROOT_EXIT_NOT_ACCEPTED")

    def test_timeout_fixture_starts_with_one_window(self):
        source=(Path(__file__).resolve().parents[1]/"probes/solidworks_installer_ui_probe.cpp").read_text()
        self.assertIn('L"--owner-persistent-secondary-long-fixture") == 0)\n'
                      '        return owner_capture_fixture(false, true, 2, true);',source)
        self.assertNotIn('return owner_capture_fixture(true, true, 2, true);',source)

    def test_final_fence_must_be_fresh_and_mapping_must_survive(self):
        import time
        events=[(321,1,b"ADD",42,654)]
        adapter=self.adapter(events)
        adapter.identity=(321,42,654)
        deadline=time.monotonic()+3
        with patch.object(adapter,"fence",return_value=True),patch.object(adapter,"state",return_value="VISIBLE"):
            self.assertTrue(adapter.prepare_finish(321,42,654,deadline))
            self.assertTrue(adapter.finish(321,42,654,"TIMEOUT",deadline))
            events.append((321,2,b"ADD",43,655))
            self.assertTrue(adapter.finish(321,42,654,"TIMEOUT",deadline))
        with patch.object(adapter,"fence",return_value=False):
            self.assertFalse(adapter.prepare_finish(321,42,654,deadline))
        self.assertFalse(adapter.finish(321,42,654,"TIMEOUT",deadline))
        self.assertEqual(adapter.failure_reason,"FINAL_FENCE_MISSING")
        adapter.final_fenced=(321,42,654)
        events[0]=(321,1,b"ADD",43,654)
        events[1]=(321,2,b"ADD",44,655)
        self.assertFalse(adapter.finish(321,42,654,"TIMEOUT",deadline))
        self.assertEqual(adapter.failure_reason,"MAPPING_CHANGED")

    def test_missing_fence_is_distinct_from_missing_mapping(self):
        import time
        adapter=self.adapter([(321,1,b"ADD",42,654)])
        self.assertFalse(adapter.fence(321,42,654,time.monotonic()+.01))
        self.assertEqual(adapter.failure_reason,"FENCE_TIMEOUT")
        self.assertFalse(adapter.fence(321,42,655,time.monotonic()+1))
        self.assertEqual(adapter.failure_reason,"MAPPING_CHANGED")

    def test_exact_mapping_rejects_native_collision_and_stale_handle(self):
        from scripts.launch_native_window_binding import exact_mapping
        rows=[(99,b"ADD",10,100),(99,b"ADD",20,200)]
        self.assertEqual(exact_mapping(rows,99,10),100)
        self.assertIsNone(exact_mapping(rows,98,10))
        for extra in ([(99,b"ADD",30,100)],[(99,b"REMOVE",10,100),(99,b"ADD",10,100)]):
            with self.assertRaises(ValueError):
                exact_mapping(rows+extra,99,10)
    def test_visibility_is_exact_and_fail_closed(self):
        import time
        from scripts.launch_native_window_binding import visibility
        for packet,expected in ((b"SWCOMPAT_BINDING_VISIBILITY=VISIBLE\n","VISIBLE"),
                                (b"SWCOMPAT_BINDING_VISIBILITY=ABSENT\n","ABSENT"),
                                (b"SWCOMPAT_BINDING_VISIBILITY=VISIBLE\nextra","MISMATCH")):
            with patch("scripts.launch_native_window_binding.subprocess.run",
                       return_value=subprocess.CompletedProcess([],0,stdout=packet)) as call:
                self.assertEqual(visibility(Path("observer"),{},321,654,time.monotonic()+3),expected)
                self.assertEqual(call.call_args.kwargs["input"],b"321,654\n")
    def test_finish_requires_valid_root_exit(self):
        import threading,time
        from scripts.launch_native_window_binding import LaunchBinding
        adapter=LaunchBinding([(321,1,b"ADD",42,654)],[],{},threading.Lock(),{},Path("observer"))
        adapter.identity=(321,42,654)
        with patch.object(adapter,"state",return_value="ABSENT"),patch.object(adapter,"fence",return_value=True):
            self.assertTrue(adapter.finish(321,42,654,"ZERO",time.monotonic()+3))
            self.assertFalse(adapter.finish(321,42,654,"TIMEOUT",time.monotonic()+3))
            self.assertEqual(adapter.failure_reason,"FINAL_FENCE_MISSING")
            self.assertTrue(adapter.prepare_finish(321,42,654,time.monotonic()+3))
            self.assertFalse(adapter.finish(321,42,654,"TIMEOUT",time.monotonic()+3))
            self.assertEqual(adapter.failure_reason,"FINAL_WINDOW_NOT_VISIBLE")
            with patch.object(adapter,"state",return_value="VISIBLE"):
                self.assertTrue(adapter.finish(321,42,654,"TIMEOUT",time.monotonic()+3))
            self.assertFalse(adapter.finish(321,42,654,"NONZERO",time.monotonic()+3))
            self.assertFalse(adapter.finish(322,42,654,"TIMEOUT",time.monotonic()+3))


class BrowserDescendantPacketTests(unittest.TestCase):
    def test_fixed_categories_and_legacy_packets(self):
        from scripts.private_root_native_relay import parse_modules
        for status in ("OBSERVED","NOT_OBSERVED","UNAVAILABLE"):
            report=parse_modules(b"SWCOMPAT_PRIVATE_MODULES=1,ROOT_BROWSER="+status.encode())
            self.assertTrue(report["webview2_loader"])
            self.assertEqual(report["live_root_browser_descendant"],status)
        self.assertEqual(parse_modules(b"SWCOMPAT_PRIVATE_MODULES=UNAVAILABLE,ROOT_BROWSER=OBSERVED"),
                         {"status":"UNAVAILABLE","live_root_browser_descendant":"OBSERVED"})
        self.assertNotIn("live_root_browser_descendant",parse_modules(b"SWCOMPAT_PRIVATE_MODULES=1"))
        for suffix in (b"123",b"OBSERVED,PID=123",b"OBSERVED\n",b"ABSENT",b""):
            with self.subTest(suffix=suffix):
                with self.assertRaises(ValueError):
                    parse_modules(b"SWCOMPAT_PRIVATE_MODULES=1,ROOT_BROWSER="+suffix)


class BrowserHostWindowPacketTests(unittest.TestCase):
    def test_categories_and_legacy(self):
        from scripts.private_root_native_relay import parse_modules
        base = b"SWCOMPAT_PRIVATE_MODULES=1,ROOT_BROWSER=OBSERVED"
        self.assertNotIn("browser_host_window", parse_modules(base))
        for category in ("VISIBLE_CLASS", "HIDDEN_CLASS", "NOT_OBSERVED", "UNAVAILABLE"):
            self.assertEqual(parse_modules(base + b",BROWSER_WINDOW=" + category.encode())[
                "browser_host_window"], category)
        for invalid in (b"VISIBLE", b"VISIBLE_CLASS,PID=123", b"VISIBLE_CLASS\n", b""):
            with self.assertRaises(ValueError):
                parse_modules(base + b",BROWSER_WINDOW=" + invalid)
        with self.assertRaises(ValueError):
            parse_modules(b"SWCOMPAT_PRIVATE_MODULES=1,BROWSER_WINDOW=VISIBLE_CLASS")


class BrowserHiddenReasonPacketTests(unittest.TestCase):
    def test_visibility_reason_consistency(self):
        from scripts.private_root_native_relay import parse_modules
        base = b"SWCOMPAT_PRIVATE_MODULES=1,ROOT_BROWSER=OBSERVED,BROWSER_WINDOW="
        allowed = {
            b"HIDDEN_CLASS": (b"SELF_STYLE_UNSET", b"ANCESTOR_VISIBILITY", b"MIXED", b"UNAVAILABLE"),
            b"VISIBLE_CLASS": (b"NOT_APPLICABLE",),
            b"NOT_OBSERVED": (b"NOT_APPLICABLE",),
            b"UNAVAILABLE": (b"UNAVAILABLE",),
        }
        reasons = {r for group in allowed.values() for r in group} | {b"PID=123", b""}
        for status, valid in allowed.items():
            self.assertNotIn("browser_hidden_reason", parse_modules(base + status))
            for reason in reasons:
                packet = base + status + b",HIDDEN_REASON=" + reason
                if reason in valid:
                    self.assertEqual(parse_modules(packet)["browser_hidden_reason"], reason.decode())
                else:
                    with self.assertRaises(ValueError):
                        parse_modules(packet)


class BrowserAncestorPacketTests(unittest.TestCase):
    def test_ancestor_location_consistency(self):
        from scripts.private_root_native_relay import parse_browser_ancestors
        allowed = {
            "SELF_STYLE_UNSET": ("NOT_APPLICABLE",),
            "NOT_APPLICABLE": ("NOT_APPLICABLE",),
            "UNAVAILABLE": ("UNAVAILABLE",),
            "MIXED": ("BOUND_ROOT","INTERMEDIATE","BOUND_AND_INTERMEDIATE","UNAVAILABLE"),
            "ANCESTOR_VISIBILITY": ("BOUND_ROOT","INTERMEDIATE","BOUND_AND_INTERMEDIATE","UNAVAILABLE"),
        }
        locations = {v for values in allowed.values() for v in values} | {"PID=123", ""}
        for reason, valid in allowed.items():
            modules = {"initial_browser_hidden_reason": reason, "browser_hidden_reason": reason}
            for location in locations:
                packet = ("SWCOMPAT_PRIVATE_BROWSER_ANCESTORS=" + location + "," + location).encode()
                if location in valid:
                    self.assertEqual(parse_browser_ancestors(packet, modules),
                        {"initial_browser_ancestor_location": location, "browser_ancestor_location": location})
                else:
                    with self.assertRaises(ValueError):
                        parse_browser_ancestors(packet, modules)
        with self.assertRaises(ValueError):
            parse_browser_ancestors(b"SWCOMPAT_PRIVATE_BROWSER_ANCESTORS=NOT_APPLICABLE,NOT_APPLICABLE", {})

from pathlib import Path
import unittest

from scripts.netfx481_webview2_render import measure, PROFILES, native_result, native_ready, native_stages, compositor_evidence, native_late_ready, presentation_phase_ready, PRESENT_PHASES, phase_compositor_evidence, gdi_order_verified


class SamePrefixRenderTests(unittest.TestCase):
    def test_dxgi_evidence_is_allowlisted_and_deduplicated(self):
        log = ("SWCOMPAT_DXGI_API=COMPOSITION_CREATE.\n"
               "SWCOMPAT_DXGI_API=COMPOSITION_NONZERO_FLAGS.\n"
               "SWCOMPAT_DXGI_API=COMPOSITION_CREATE_UNSUPPORTED.\n"
               "SWCOMPAT_DXGI_API=COMPOSITION_CREATE.\n"
               "SWCOMPAT_DXGI_API=PRIVATE_DATA.\n")
        self.assertEqual(compositor_evidence(log)["dxgi_calls"],
                         ["COMPOSITION_CREATE", "COMPOSITION_NONZERO_FLAGS",
                          "COMPOSITION_CREATE_UNSUPPORTED"])
        self.assertEqual(compositor_evidence("")["dxgi_calls"], [])

    def test_receiver_outcomes_are_fixed_and_deduplicated(self):
        log = ("warn:swcompatframe: SWCOMPAT_DCOMP_API=CHILD_RECV_CLIP.\n"
               "warn:swcompatframe: SWCOMPAT_DCOMP_API=CHILD_RECV_RETURN_OK.\n"
               "warn:swcompatframe: SWCOMPAT_DCOMP_API=CHILD_RECV_CLIP.\n"
               "warn:swcompatframe: SWCOMPAT_DCOMP_API=CHILD_RECV_PRIVATE.\n"
               "warn:swcompatframe: SWCOMPAT_DCOMP_API=CHILD_ROOT_SURFACE_FLUSH_CALLED.\n"
               "warn:dcomp: SWCOMPAT_DCOMP_API=OFFSET_Y_ZERO.\n"
               "warn:dcomp: SWCOMPAT_DCOMP_API=OFFSET_Y_UNSUPPORTED.\n"
                "warn:dcomp: SWCOMPAT_DCOMP_API=MATRIX_IDENTITY.\n"
                "warn:dcomp: SWCOMPAT_DCOMP_API=MATRIX_UNSUPPORTED.\n"
                "warn:dcomp: SWCOMPAT_DCOMP_API=CONTENT_SWAPCHAIN_DEVICE_FAILED.\n"
                "warn:dcomp: SWCOMPAT_DCOMP_API=CONTENT_SURFACE_DEVICE_FAILED.\n"
                "warn:dcomp: SWCOMPAT_DCOMP_API=CONTENT_SURFACE_UNSUPPORTED.\n"
                "warn:dcomp: SWCOMPAT_DCOMP_API=CONTENT_TYPE_UNSUPPORTED.\n"
                "warn:dcomp: SWCOMPAT_DCOMP_API=CONTENT_D2D_DEVICE_FAILED.\n"
                "warn:dcomp: SWCOMPAT_DCOMP_API=CONTENT_D2D_CONTEXT_FAILED.\n"
                "warn:dcomp: SWCOMPAT_DCOMP_API=CONTENT_D2D_INTEROP_FAILED.\n"
                "warn:dcomp: SWCOMPAT_DCOMP_API=CONTENT_ATTACHED.\n"
                "warn:dcomp: SWCOMPAT_DCOMP_API=CONTENT_CLEARED.\n"
                "warn:dcomp: SWCOMPAT_DCOMP_API=MATRIX_TRANSLATION_INTEGRAL.\n"
                "warn:dcomp: SWCOMPAT_DCOMP_API=MATRIX_TRANSLATION_FRACTIONAL.\n"
                "warn:dcomp: SWCOMPAT_DCOMP_API=MATRIX_SCALE_POSITIVE.\n"
                "warn:dcomp: SWCOMPAT_DCOMP_API=MATRIX_AXIS_NONPOSITIVE.\n"
                "warn:dcomp: SWCOMPAT_DCOMP_API=MATRIX_AFFINE_OTHER.\n"
                "warn:dcomp: SWCOMPAT_DCOMP_API=MATRIX_OUT_OF_RANGE.\n"
                "warn:dcomp: SWCOMPAT_DCOMP_API=MATRIX_AXIS_ACCEPTED.\n"
                "warn:dcomp: SWCOMPAT_DCOMP_API=MATRIX_RASTERIZED.\n"
                "warn:dcomp: SWCOMPAT_DCOMP_API=MATRIX_RASTER_REJECTED.\n"
                "warn:dcomp: SWCOMPAT_DCOMP_API=MATRIX_AXIS_SMALL_SCALE.\n"
                "warn:dcomp: SWCOMPAT_DCOMP_API=MATRIX_AXIS_LARGE_SCALE.\n"
                "warn:dcomp: SWCOMPAT_DCOMP_API=MATRIX_AXIS_LARGE_TRANSLATION.\n")
        self.assertEqual(compositor_evidence(log)["dcomp_calls"],
                         ["CHILD_RECV_CLIP", "CHILD_RECV_RETURN_OK", "CHILD_ROOT_SURFACE_FLUSH_CALLED", "OFFSET_Y_ZERO", "OFFSET_Y_UNSUPPORTED", "MATRIX_IDENTITY", "MATRIX_UNSUPPORTED", "CONTENT_SWAPCHAIN_DEVICE_FAILED", "CONTENT_SURFACE_DEVICE_FAILED", "CONTENT_SURFACE_UNSUPPORTED", "CONTENT_TYPE_UNSUPPORTED", "CONTENT_D2D_DEVICE_FAILED", "CONTENT_D2D_CONTEXT_FAILED", "CONTENT_D2D_INTEROP_FAILED", "CONTENT_ATTACHED", "CONTENT_CLEARED", "MATRIX_TRANSLATION_INTEGRAL", "MATRIX_TRANSLATION_FRACTIONAL", "MATRIX_SCALE_POSITIVE", "MATRIX_AXIS_NONPOSITIVE", "MATRIX_AFFINE_OTHER", "MATRIX_OUT_OF_RANGE", "MATRIX_AXIS_ACCEPTED", "MATRIX_RASTERIZED", "MATRIX_RASTER_REJECTED", "MATRIX_AXIS_SMALL_SCALE", "MATRIX_AXIS_LARGE_SCALE", "MATRIX_AXIS_LARGE_TRANSLATION"])

    def test_compositor_evidence_sanitizes_and_bounds_topology(self):
        log = ("SWCOMPAT_WV2_HOST_TOPOLOGY=3,2,1,3,1,0,0\n"
               "SWCOMPAT_WV2_HOST_JS_TIMERS=TICKED\n"
               "warn:dcomp: SWCOMPAT_DCOMP_API=COMMIT.\n"
               "warn:dcomp: SWCOMPAT_DCOMP_API=COMMIT.\n"
               "SWCOMPAT_DCOMP_API=PRIVATE.\n")
        result = compositor_evidence(log)
        self.assertEqual(result["window_topology"]["foreign"], 2)
        self.assertEqual(result["javascript_timers"], "TICKED")
        self.assertEqual(result["dcomp_calls"], ["COMMIT"])
        self.assertIsNone(compositor_evidence(log+log)["window_topology"])
        self.assertIsNone(compositor_evidence("SWCOMPAT_WV2_HOST_TOPOLOGY=1,2,0,0,0,0,0\n")["window_topology"])

    def test_exact_visibility_is_bounded_and_optional(self):
        topology = "SWCOMPAT_WV2_HOST_TOPOLOGY=4,3,2,3,3,0,0\n"
        prefix = "SWCOMPAT_WV2_HOST_EXACT_VISIBILITY="
        valid = prefix + "3,2,0,1,0,0\n"
        self.assertIsNone(compositor_evidence(topology)["exact_browser_visibility"])
        self.assertEqual(compositor_evidence(topology+valid)["exact_browser_visibility"],
                         {"total":3,"visible":2,"self_style_unset":0,
                          "ancestor_visibility":1,"unknown":0,"incomplete":False})
        for bad in ("4,2,1,1,0,0", "3,3,1,0,0,0", "3,1,0,0,0,0",
                    "3,2,0,1,0,2", "3,2,0,1,0,0,PID=123"):
            self.assertIsNone(compositor_evidence(topology+prefix+bad+"\n")[
                "exact_browser_visibility"])
        self.assertIsNone(compositor_evidence(topology+valid+valid)["exact_browser_visibility"])
        self.assertIsNone(compositor_evidence(valid)["exact_browser_visibility"])
        truncated = topology.replace(",0,0\n",",0,1\n")
        self.assertIsNone(compositor_evidence(truncated+valid)["exact_browser_visibility"])
        incomplete = valid.replace(",0,0\n",",0,1\n")
        self.assertTrue(compositor_evidence(truncated+incomplete)["exact_browser_visibility"]["incomplete"])

    def test_visibility_lifecycle_requires_order_and_consistent_states(self):
        from scripts.netfx481_webview2_render import visibility_lifecycle
        prefix = "SWCOMPAT_WV2_VISIBILITY_PHASE="
        lines = [
            prefix+"BASELINE,VISIBLE,VISIBLE,3,3,0,0,0,0",
            prefix+"CONTROLLER_HIDDEN,VISIBLE,HIDDEN,3,0,1,2,0,0",
            prefix+"CONTROLLER_RESTORED,VISIBLE,VISIBLE,3,3,0,0,0,0",
            prefix+"PARENT_HIDDEN,HIDDEN,VISIBLE,3,0,0,3,0,0",
            prefix+"PARENT_RESTORED,VISIBLE,VISIBLE,3,3,0,0,0,0",
            "SWCOMPAT_WV2_VISIBILITY_RESTORED_DOM=PASS",
            "SWCOMPAT_WV2_VISIBILITY_LIFECYCLE=PASS",
        ]
        log = "\n".join(lines)+"\n"
        report = visibility_lifecycle(log)
        self.assertEqual(report["outcome"],"PASS")
        self.assertEqual(report["phases"]["CONTROLLER_HIDDEN"]["ancestor_visibility"],2)
        for bad in (log.replace("BASELINE","PARENT_HIDDEN"), log+lines[0]+"\n",
                    log.replace("3,3,0,0,0,0","129,129,0,0,0,0"),
                    log.replace("PARENT_RESTORED,VISIBLE,VISIBLE","PARENT_RESTORED,HIDDEN,VISIBLE"),
                    log.replace("RESTORED_DOM=PASS","RESTORED_DOM=FAIL"),
                    log.replace("CONTROLLER_HIDDEN,VISIBLE,HIDDEN","CONTROLLER_HIDDEN,VISIBLE,UNKNOWN")):
            self.assertIsNone(visibility_lifecycle(bad))
        self.assertIsNone(visibility_lifecycle(""))
        failed = log.replace("PARENT_RESTORED,VISIBLE,VISIBLE","PARENT_RESTORED,HIDDEN,VISIBLE").replace(
            "LIFECYCLE=PASS","LIFECYCLE=FAIL")
        self.assertEqual(visibility_lifecycle(failed)["outcome"],"FAIL")

    def test_restored_capture_requires_complete_lifecycle_and_order(self):
        from scripts.netfx481_webview2_render import (restored_capture_ready,
            VISIBILITY_PHASES, PRESENT_PHASES, VISIBILITY_BEGIN, RESTORED_READY)
        rows=[marker for _, marker in PRESENT_PHASES]+[VISIBILITY_BEGIN]
        for phase, state in zip(VISIBILITY_PHASES, ("VISIBLE,VISIBLE","VISIBLE,HIDDEN",
                              "VISIBLE,VISIBLE","HIDDEN,VISIBLE","VISIBLE,VISIBLE")):
            rows.append(("SWCOMPAT_WV2_VISIBILITY_PHASE="+phase+","+state+",0,0,0,0,0,0").encode())
        rows += [b"SWCOMPAT_WV2_VISIBILITY_RESTORED_DOM=PASS",b"SWCOMPAT_WV2_VISIBILITY_LIFECYCLE=PASS",
                 RESTORED_READY]
        raw=b"\n".join(rows)
        self.assertTrue(restored_capture_ready(raw))
        for index in range(len(rows)):
            self.assertFalse(restored_capture_ready(b"\n".join(rows[:index]+rows[index+1:])))
            self.assertFalse(restored_capture_ready(raw+b"\n"+rows[index]))
        for index in range(len(rows)-1):
            swapped=rows.copy()
            swapped[index],swapped[index+1]=swapped[index+1],swapped[index]
            self.assertFalse(restored_capture_ready(b"\n".join(swapped)))
        self.assertFalse(restored_capture_ready(raw.replace(b"RESTORED_DOM=PASS",b"RESTORED_DOM=FAIL")))
        self.assertFalse(restored_capture_ready(raw+b"\nSWCOMPAT_WV2_VISIBILITY_BEGIN=NO"))


    def test_native_readiness_and_observer_stages_are_exact(self):
        marker = b'SWCOMPAT_WV2_HOST_NATIVE_READY=YES\n'
        self.assertTrue(native_ready(marker))
        self.assertFalse(native_ready(marker + marker))
        self.assertFalse(native_ready(b'prefix:' + marker))
        self.assertFalse(native_ready(b'SWCOMPAT_WV2_HOST_NATIVE_READY=NO\n'))
        raw = b'SWCOMPAT_CAPTURE_STAGE=PREFLIGHT\nSWCOMPAT_CAPTURE_STAGE=CAPTURE_REQUEST\nSWCOMPAT_CAPTURE_STAGE=CAPTURE_REQUEST\nSWCOMPAT_CAPTURE_STAGE=private path\n'
        self.assertEqual(native_stages(raw), ['PREFLIGHT', 'CAPTURE_REQUEST'])

    def test_late_readiness_requires_both_ordered_unique_markers(self):
        early = b"SWCOMPAT_WV2_HOST_NATIVE_READY=YES\n"
        late = b"SWCOMPAT_WV2_HOST_NATIVE_LATE_READY=YES\n"
        self.assertTrue(native_late_ready(early + late))
        for raw in (late, late + early, early + early + late, early + late + late, early + b"prefix:" + late):
            self.assertFalse(native_late_ready(raw))

    def test_presentation_phases_require_unique_ordered_unsuperseded_markers(self):
        markers = [marker + b"\n" for _, marker in PRESENT_PHASES]
        for i, (phase, _) in enumerate(PRESENT_PHASES):
            self.assertTrue(presentation_phase_ready(b"".join(markers[:i+1]), phase))
            self.assertFalse(presentation_phase_ready(b"".join(markers[:i]), phase))
            self.assertFalse(presentation_phase_ready(b"".join(markers[:i+1]) + markers[i], phase))
            if i < len(markers)-1:
                self.assertFalse(presentation_phase_ready(b"".join(markers[:i+2]), phase))
            if i:
                self.assertFalse(presentation_phase_ready(markers[i] + b"".join(markers[:i]), phase))
        self.assertFalse(presentation_phase_ready(b"prefix:" + markers[0], "early"))
        self.assertFalse(presentation_phase_ready(b"".join(markers), "unknown"))

    def test_phase_evidence_and_gdi_order(self):
        early, pre, post, late = (marker.decode("ascii") for _, marker in PRESENT_PHASES)
        event = "warn:dcomp: SWCOMPAT_DCOMP_API=COMMIT."
        owner = "warn:dcomp: SWCOMPAT foreign child transfer PASS."
        gdi = "SWCOMPAT_WV2_GDI_PROBE=COMPLETE"
        mode = "SWCOMPAT_WV2_HOST_GDI_ORDER="
        normal = "\n".join([early, event, pre, mode+"NORMAL", gdi, post, owner, late])
        deferred = "\n".join([early, event, pre, mode+"DEFERRED", post, owner, gdi, late])
        self.assertTrue(gdi_order_verified(normal, False))
        self.assertTrue(gdi_order_verified(deferred, True))
        self.assertFalse(gdi_order_verified(normal, True))
        self.assertFalse(gdi_order_verified(deferred, False))
        self.assertFalse(gdi_order_verified(deferred+"\n"+gdi, True))
        self.assertFalse(gdi_order_verified(deferred+"\n"+mode+"NORMAL", True))
        evidence = phase_compositor_evidence(normal)
        self.assertEqual(evidence["early_to_pre_gdi"]["dcomp_calls"], ["COMMIT"])
        self.assertEqual(evidence["post_gdi_to_late"]["owner_transfer"], "OBSERVED")
        self.assertEqual(evidence["before_early"]["dcomp_calls"], [])
        self.assertEqual(phase_compositor_evidence(normal+"\n"+early), {})
        self.assertEqual(phase_compositor_evidence(normal.replace(pre,"")), {})

    def test_native_capture_requires_single_successful_fixed_marker(self):
        valid = b'SWCOMPAT_CAPTURE_STAGE=PIXEL_READBACK\nSWCOMPAT_NATIVE_WINDOW=MATCH\n'
        self.assertEqual(native_result(valid, 0), 'MATCH')
        self.assertEqual(native_result(valid, -6), 'OBSERVER_FAILED')
        self.assertEqual(native_result(valid + valid, 0), 'OBSERVER_FAILED')
        self.assertEqual(native_result(b'SWCOMPAT_NATIVE_WINDOW=private path', 0), 'OBSERVER_FAILED')
        self.assertEqual(native_result(b'', 0), 'OBSERVER_FAILED')

    def test_missing_browser_output_cannot_claim_compatibility(self):
        result = measure("", 124, None, {})
        self.assertEqual(result["result"], "UNEXPECTED_FAILURE")
        self.assertEqual(result["browser_pixels"], "NOT_VERIFIED")
        self.assertFalse(result["diagnostic_complete"])

    def test_same_prefix_workflow_runs_before_private_launch(self):
        body = (Path(__file__).resolve().parents[1] / ".github/workflows/netfx40-legacy-ci.yml").read_text()
        install = body.index("- name: Recheck installed WebView2")
        render = body.index("- name: Measure browser DOM and composition", install)
        launch = body.index("- name: Launch verified original SOLIDWORKS", render)
        self.assertLess(install, render)
        self.assertLess(render, launch)
        self.assertIn('scripts.netfx481_webview2_render', body[render:launch])
        self.assertIn('netfx40-msxml3-prefix', body[render:launch])
        self.assertIn('build/ipd-webview2-render.json', body[launch:])
        self.assertIn('--target webview2_controller_probe webview2_render_probe', body)

    def test_browser_first_then_clr_then_live_recheck(self):
        body = (Path(__file__).resolve().parents[1] / ".github/workflows/netfx40-legacy-ci.yml").read_text()
        first = body.index("- name: Install official WebView2 in fresh prefix")
        clr = body.index("- name: Install native msxml3 through original Winetricks verb", first)
        retry = body.index("- name: One genuine CLR4 retry", clr)
        apply = body.index("- name: Attempt gated original-payload IPD servicing", retry)
        recheck = body.index("- name: Recheck installed WebView2", apply)
        self.assertLess(first, clr)
        self.assertLess(clr, apply)
        self.assertLess(apply, recheck)
        self.assertIn("mv build/solidworks-webview2-prerequisite.json build/solidworks-webview2-attempt1.json", body[retry:apply])
        self.assertIn("bash scripts/netfx481_webview2_first.sh", body[retry:apply])
        self.assertIn("scripts.netfx481_webview2_persistence", body[recheck:])

    def test_compositor_profiles_are_synthetic_and_allowlisted(self):
        self.assertEqual(PROFILES["default"], ())
        for profile in PROFILES.values():
            for flag in profile:
                self.assertNotIn("sandbox", flag)
                self.assertNotIn("security", flag)
                self.assertNotIn("certificate", flag)
        body = (Path(__file__).resolve().parents[1] / ".github/workflows/netfx40-legacy-ci.yml").read_text()
        start = body.index("- name: Compare foreground scheduling")
        launch = body.index("- name: Launch verified original SOLIDWORKS", start)
        self.assertIn("github.event_name == 'pull_request'", body[start:launch])
        self.assertIn("--compare-compositor-profiles", body[start:launch])
        self.assertIn("ipd-webview2-compositor-differential.json", body[launch:])

    def test_dxmt_canvas_isolation_keeps_gpu_compositing_enabled(self):
        self.assertEqual(PROFILES["dxmt"], ())
        self.assertEqual(PROFILES["dxmt_cpu_canvas"], ("--disable-accelerated-2d-canvas",))
        self.assertEqual(PROFILES["dxmt_cpu_canvas_foreground"],
                         PROFILES["dxmt_cpu_canvas"] + PROFILES["foreground"])
        self.assertEqual(PROFILES["dxmt_cpu_canvas_no_dcomp"],
                         PROFILES["dxmt_cpu_canvas"] + ("--disable-direct-composition",))
        for name in ("dxmt_cpu_canvas", "dxmt_cpu_canvas_no_dcomp"):
            self.assertNotIn("--disable-gpu", PROFILES[name])
            self.assertNotIn("--disable-gpu-compositing", PROFILES[name])

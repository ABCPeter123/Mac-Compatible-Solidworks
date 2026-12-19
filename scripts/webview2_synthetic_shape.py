"""Parse bounded synthetic WebView2 window shape markers."""
import re

PATTERN = re.compile(
    r"SWCOMPAT_WV2_SYNTHETIC_SHAPE=COUNT=([0-9]{1,2}),SAME=([0-9]{1,2}),"
    r"MIN=([0-9]{1,2}),MAX=([0-9]{1,2}),BOUND=([0-9]{1,2}),TARGET=([0-9]{1,2}),"
    r"PARENT=([0-9]{1,2}),WIDGET=([0-9]{1,2}),WIDGETS=([0-9]{1,2})")


def parse_synthetic_shape(log):
    lines = [line for line in log.splitlines() if line.startswith("SWCOMPAT_WV2_SYNTHETIC_SHAPE=")]
    if not lines:
        return None
    match = PATTERN.fullmatch(lines[0]) if len(lines) == 1 else None
    if not match:
        return {"status": "UNAVAILABLE"}
    count, same, low, high, bound, target, parent, widget, widgets = map(int, match.groups())
    if not (1 <= count <= 16 and same <= count and 1 <= low <= high <= 32
            and max(bound, target, parent, widget) <= 31 and widgets <= count
            and (not widget or widgets)):
        return {"status": "UNAVAILABLE"}
    return dict(status="OBSERVED", count=count, same_owner=same, min_depth=low, max_depth=high,
                bound_style=bound, target_style=target, parent_style=parent,
                widget_style=widget, render_widgets=widgets)

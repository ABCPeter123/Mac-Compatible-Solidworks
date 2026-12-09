"""Narrow source patch for standard MSAA pushbutton role and default action.

Exact pinned source, no vendor-specific behavior, no UIA identity bypass.
Other control styles retain their existing implementation.
"""
from pathlib import Path
import subprocess
import sys

PIN = "f72bc6d08d6239b9c831454a8b3dca0251c0c1f3"

def replace_once(text, anchor, replacement):
    if text.count(anchor) != 1:
        raise ValueError("Unexpected pinned oleacc source anchor")
    return text.replace(anchor, replacement, 1)

def patch(text):
    text = replace_once(text, "static HRESULT WINAPI Client_get_accDefaultAction(", """static BOOL is_standard_pushbutton(Client *client)
{
    WCHAR name[32];
    LONG style;

    if (!IsWindow(client->hwnd) ||
        !RealGetWindowClassW(client->hwnd, name, ARRAY_SIZE(name)) ||
        lstrcmpiW(name, WC_BUTTONW)) return FALSE;
    style = GetWindowLongW(client->hwnd, GWL_STYLE) & BS_TYPEMASK;
    return style == BS_PUSHBUTTON || style == BS_DEFPUSHBUTTON;
}

static HRESULT WINAPI Client_get_accDefaultAction(""")
    text = replace_once(text, """    *pszDefaultAction = NULL;
    if(convert_child_id(&varID) != CHILDID_SELF)
        return E_INVALIDARG;
    return S_FALSE;""", """    *pszDefaultAction = NULL;
    if(convert_child_id(&varID) != CHILDID_SELF)
        return E_INVALIDARG;
    if (is_standard_pushbutton(This))
    {
        *pszDefaultAction = SysAllocString(L"Press");
        return *pszDefaultAction ? S_OK : E_OUTOFMEMORY;
    }
    return S_FALSE;""")
    text = replace_once(text, """static HRESULT WINAPI Client_accDoDefaultAction(IAccessible *iface, VARIANT varID)
{
    Client *This = impl_from_Client(iface);
    FIXME("(%p)->(%s)\\n", This, debugstr_variant(&varID));
    return E_NOTIMPL;
}""", """static HRESULT WINAPI Client_accDoDefaultAction(IAccessible *iface, VARIANT varID)
{
    Client *This = impl_from_Client(iface);
    DWORD_PTR result;

    if (!is_standard_pushbutton(This))
        return E_NOTIMPL;
    if (convert_child_id(&varID) != CHILDID_SELF)
        return E_INVALIDARG;
    if (!IsWindowEnabled(This->hwnd) || !IsWindowVisible(This->hwnd))
        return E_ACCESSDENIED;
    if (!SendMessageTimeoutW(This->hwnd, BM_CLICK, 0, 0,
                            SMTO_ABORTIFHUNG | SMTO_BLOCK, 2000, &result))
        return E_FAIL;
    return S_OK;
}""")
    text = replace_once(text, "    client->role = ROLE_SYSTEM_CLIENT;",
                        "    client->role = is_standard_pushbutton(client) ? ROLE_SYSTEM_PUSHBUTTON : ROLE_SYSTEM_CLIENT;")
    return text

def main(root):
    root = root.resolve(strict=True)
    if subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip() != PIN:
        raise ValueError("Unexpected Wiage revision")
    path = root / "dlls/oleacc/client.c"
    if path.is_symlink():
        raise ValueError("Linked source rejected")
    source = path.read_text()
    path.write_text(patch(source))
    print("SWCOMPAT_OLEACC_PUSHBUTTON_PATCH=APPLIED")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(2)
    main(Path(sys.argv[1]))

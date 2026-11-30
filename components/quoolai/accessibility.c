/* MSAA servers run in other applications and may stop answering. Only this
   short-lived helper makes COM calls. Its only output is a role and child ID. */
#define COBJMACROS
#include "quoolai.h"
#include <oleacc.h>
#include <wchar.h>

static QuaRole role_name(long role)
{
    switch (role) {
    case ROLE_SYSTEM_MENUITEM: return Q_MENUITEM;
    case ROLE_SYSTEM_LISTITEM: return Q_LISTITEM;
    case ROLE_SYSTEM_OUTLINEITEM: return Q_TREEITEM;
    case ROLE_SYSTEM_PAGETAB: return Q_TABITEM;
    case ROLE_SYSTEM_PUSHBUTTON:
    case ROLE_SYSTEM_BUTTONDROPDOWN: return Q_BUTTON;
    case ROLE_SYSTEM_RADIOBUTTON: return Q_RADIO;
    case ROLE_SYSTEM_CHECKBUTTON: return Q_CHECK;
    case ROLE_SYSTEM_INDICATOR:
    case ROLE_SYSTEM_STATICTEXT: return Q_LABEL;
    case ROLE_SYSTEM_ALERT: return Q_ERROR;
    default: return Q_UNKNOWN;
    }
}

int qua_accessible_role(const WCHAR *args)
{
    unsigned long top, target;
    long x,y;
    WCHAR extra;
    HWND root, item;
    IAccessible *accessible=NULL, *child=NULL;
    VARIANT selected, index, result, state;
    QuaRole role=Q_UNKNOWN;
    unsigned long child_id=0;
    if (swscanf(args,L"%lx %lx %ld %ld %lc",&top,&target,&x,&y,&extra)!=4) return 0;
    root=(HWND)(ULONG_PTR)top;
    item=(HWND)(ULONG_PTR)target;
    if (!IsWindow(item) || GetAncestor(item,GA_ROOT)!=root || GetForegroundWindow()!=root ||
        !qua_target_allowed(root) || FAILED(CoInitializeEx(NULL,COINIT_APARTMENTTHREADED))) return 0;
    VariantInit(&selected); VariantInit(&index); VariantInit(&result); VariantInit(&state);
    if (SUCCEEDED(AccessibleObjectFromWindow(item,OBJID_CLIENT,&IID_IAccessible,(void **)&accessible)) &&
        accessible && SUCCEEDED(IAccessible_accHitTest(accessible,x,y,&selected))) {
        if (V_VT(&selected)==VT_I4 && V_I4(&selected)>=0) {
            child=accessible; IAccessible_AddRef(child);
            if (V_I4(&selected)<=0xffff) child_id=(unsigned long)V_I4(&selected);
            V_VT(&index)=VT_I4; V_I4(&index)=V_I4(&selected);
        } else if (V_VT(&selected)==VT_DISPATCH && V_DISPATCH(&selected)) {
            IDispatch_QueryInterface(V_DISPATCH(&selected),&IID_IAccessible,(void **)&child);
            V_VT(&index)=VT_I4; V_I4(&index)=CHILDID_SELF;
        }
        if (child && SUCCEEDED(IAccessible_get_accState(child,index,&state)) &&
            V_VT(&state)==VT_I4 && !(V_I4(&state)&STATE_SYSTEM_PROTECTED) &&
            SUCCEEDED(IAccessible_get_accRole(child,index,&result)) && V_VT(&result)==VT_I4)
            role=role_name(V_I4(&result));
    }
    if (child) IAccessible_Release(child);
    if (accessible) IAccessible_Release(accessible);
    VariantClear(&selected); VariantClear(&state); VariantClear(&result);
    CoUninitialize();
    return role ? (int)((child_id<<8)|(unsigned)role) : 0;
}

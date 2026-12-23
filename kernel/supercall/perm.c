#include <linux/types.h>
#include <linux/cred.h>
#include <linux/version.h>

#include "avc.h"
#include "supercall/internal.h"
#include "manager/manager_identity.h"
#include "policy/allowlist.h"
#include "selinux/selinux_defs.h"
#include "avc.h"
#include "objsec.h"

#include "compat/kernel_compat.h"

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0) || \
    (LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0) && !defined(KSU_COMPAT_USE_SELINUX_STATE))
#define ksu_perm_avc_has_perm(...) avc_has_perm(__VA_ARGS__)
#else
#define ksu_perm_avc_has_perm(...) avc_has_perm(&selinux_state, __VA_ARGS__)
#endif

static inline u32 ksu_perm_current_sid(void)
{
#ifdef KSU_COMPAT_HAS_CURRENT_SID
    return current_sid();
#elif LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
    const struct task_security_struct *tsec = selinux_cred(current_cred());
    return tsec->sid;
#else
    const struct cred_security_struct *tsec = selinux_cred(current_cred());
    return tsec->sid;
#endif
}

bool only_manager(void)
{
    return is_manager();
}

bool only_root(void)
{
    return ksu_get_uid_t(current_uid()) == 0;
}

bool require_load_policy_perm(void)
{
    return ksu_perm_avc_has_perm(ksu_perm_current_sid(), SECINITSID_SECURITY,
                                 SECCLASS_SECURITY, SECURITY__LOAD_POLICY, NULL) == 0;
}

bool manager_or_root(void)
{
    return ksu_get_uid_t(current_uid()) == 0 || is_manager();
}

bool always_allow(void)
{
    return true;
}

bool allowed_for_su(void)
{
    bool is_allowed = is_manager() || ksu_is_allow_uid_for_current(ksu_get_uid_t(current_uid()));

    return is_allowed;
}

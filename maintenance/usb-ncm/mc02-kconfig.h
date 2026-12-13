/*
 * MC02 stock kernel skb_release_head_state() releases nfct at 0x68
 * and has no security path or bridge pointer. The generic SDK enables
 * both optional members. Scope the overrides to these external modules.
 */
#include <linux/kconfig.h>
#undef CONFIG_XFRM
#undef CONFIG_BRIDGE_NETFILTER

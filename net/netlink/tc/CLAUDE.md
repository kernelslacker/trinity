# net/netlink/tc/ — tc payloads carved out of msg-rtnl-tc.c

`act.c` builds the tc action payloads: each kind's `TCA_ACT_OPTIONS`, typed to
its `tcf_*_init()` parse, and the `TCA_ROOT_TAB` array that
`build_tca_root_tab_nested()` lays down for `RTM_NEWACTION` and for a matchall
filter's `TCA_MATCHALL_ACT` (`append_tfilter_shape()` in `../msg-rtnl-tc.c`,
which keeps the qdisc, class, filter and link-stats payloads).  The one
cross-file symbol is declared in `include/rtnl-tc-internal.h`.  The netlink
headers that live beside `msg-rtnl-tc.c` are included as `../msg-internal.h`
and `../msg-rtnl-common.h`.  `tests/rtnl_gen_test.c` holds the filter adds and
their actions to a model of `mall_change()`.

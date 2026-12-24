# net/netlink/tc/ — tc payloads carved out of msg-rtnl-tc.c

`act.c` builds the tc action payloads: each kind's `TCA_ACT_OPTIONS`, typed to
its `tcf_*_init()` parse, and the `TCA_ROOT_TAB` array that
`build_tca_root_tab_nested()` lays down for `RTM_NEWACTION` and for a filter
add's actions.  `cls.c` builds the filter add (`append_tfilter_shape()`): a
classifier drawn from its table, its `TCA_KIND` and the `TCA_OPTIONS` its
change() parses, with that action array inside, and for basic, cgroup and
flow an ematch tree half the time (`put_ematches()`).  `sch.c` builds the
qdisc add (`append_qdisc_shape()`): a kind drawn from its table, its
`TCA_KIND` and the `TCA_OPTIONS` its init() parses, or for ingress and clsact
their parent and shared blocks.  `../msg-rtnl-tc.c` keeps the payloads of the random attribute draws
(`TCA_*`, `TCA_ROOT_*`, `IFLA_STATS_*`).  The one cross-file symbol of `act.c`
is declared in `include/rtnl-tc-internal.h`, `append_tfilter_shape()` and
`append_qdisc_shape()` in `../msg-internal.h`.  The netlink headers that live beside `msg-rtnl-tc.c` are
included as `../msg-internal.h` and `../msg-rtnl-common.h`.
`tests/rtnl_gen_test.c` holds the filter adds and their actions to a model of
each classifier's change(), and the qdisc adds to one of each kind's init().

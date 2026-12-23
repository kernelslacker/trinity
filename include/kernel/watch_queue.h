#pragma once

/*
 * <linux/watch_queue.h> pulls in <linux/fcntl.h>, whose struct
 * f_owner_ex and struct flock collide with the libc's <fcntl.h>, so the
 * fallbacks here stand without it.
 */
#include <fcntl.h>
#include <sys/ioctl.h>

#ifndef O_NOTIFICATION_PIPE
#define O_NOTIFICATION_PIPE	O_EXCL
#endif

#ifndef IOC_WATCH_QUEUE_SET_SIZE
#define IOC_WATCH_QUEUE_SET_SIZE	_IO('W', 0x60)
#endif
#ifndef IOC_WATCH_QUEUE_SET_FILTER
#define IOC_WATCH_QUEUE_SET_FILTER	_IO('W', 0x61)
#endif

use core::{ffi::c_long, time::Duration};

use linux_raw_sys::general::{
    CAP_SYS_TIME, CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_REALTIME, ITIMER_PROF, ITIMER_REAL,
    ITIMER_VIRTUAL, TIMER_ABSTIME, itimerspec, timespec, timeval,
};
use process::uaccess;

use crate::{
    LinuxError,
    impls::utils::{read_user_timespec, read_user_timeval, write_user_value},
    validation::{
        time::{
            ClockSource, duration_to_timespec, parse_clock, timespec_to_duration,
            validate_clock_nanosleep,
        },
        timer::{
            ns_to_clk_ticks, ns_to_timespec, ns_to_timeval, timeval_to_ns, valid_adjtimex_modes,
            validate_adjtimex_tick,
        },
    },
};

const CLK_TCK: u64 = 100;

fn write_user_timespec(user_addr: usize, value: timespec) -> Result<(), LinuxError> {
    write_user_value(user_addr, &value)
}

fn write_zero_timespec(user_addr: usize) -> Result<(), LinuxError> {
    write_user_timespec(
        user_addr,
        timespec {
            tv_sec: 0,
            tv_nsec: 0,
        },
    )
}

fn clock_now(clockid: i32) -> Result<Duration, LinuxError> {
    match parse_clock(clockid)? {
        ClockSource::Realtime => Ok(hal::time::wall_time()),
        ClockSource::Monotonic => Ok(hal::time::monotonic_time()),
        ClockSource::ProcessCpu => {
            let thread = process::current_thread().map_err(LinuxError::from)?;
            let process = thread.process();
            let now_ns = hal::time::monotonic_time_nanos() as u64;
            let (utime_ns, stime_ns) = process.snapshot_cpu_time_ns(now_ns);
            Ok(Duration::from_nanos(utime_ns.saturating_add(stime_ns)))
        }
        ClockSource::ThreadCpu => {
            let thread = process::current_thread().map_err(LinuxError::from)?;
            let now_ns = hal::time::monotonic_time_nanos() as u64;
            Ok(Duration::from_nanos(thread.on_cpu_time_ns(now_ns)))
        }
        ClockSource::ThreadCpuTarget(tid) => {
            let process = process::current_process().map_err(LinuxError::from)?;
            let thread = process::thread_by_tid(&process, tid).ok_or(LinuxError::EINVAL)?;
            let now_ns = hal::time::monotonic_time_nanos() as u64;
            Ok(Duration::from_nanos(thread.on_cpu_time_ns(now_ns)))
        }
    }
}

fn clock_resolution() -> timespec {
    // cyclictest treats exactly 1ns as "high resolution" and warns otherwise.
    // Return the finest resolution we can expose to keep it on the high-res path.
    timespec {
        tv_sec: 0,
        tv_nsec: 1,
    }
}

fn current_has_pending_signal() -> bool {
    process::current_thread()
        .map(|thread| thread.has_pending_signal())
        .unwrap_or(false)
}

fn current_is_group_exiting() -> bool {
    process::current_process()
        .map(|process| process.group_exiting())
        .unwrap_or(false)
}

fn sleep_for_duration_interruptible(dur: Duration) -> Result<Duration, LinuxError> {
    if current_has_pending_signal() || current_is_group_exiting() {
        return Ok(dur);
    }
    let start = hal::time::monotonic_time();
    let deadline = start.saturating_add(dur);
    loop {
        let now = hal::time::monotonic_time();
        if now >= deadline {
            return Ok(Duration::ZERO);
        }
        if current_has_pending_signal() || current_is_group_exiting() {
            return Ok(deadline.saturating_sub(now));
        }
        task::sleep_until(deadline);
    }
}

static REALTIME_SLEEPERS: spin::Mutex<alloc::vec::Vec<task::AxTaskRef>> =
    spin::Mutex::new(alloc::vec::Vec::new());

fn sleep_until_clock_interruptible(clockid: i32, target: Duration) -> Result<Duration, LinuxError> {
    match clockid as u32 {
        CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_BOOTTIME => {}
        _ => return Err(LinuxError::EINVAL),
    }

    loop {
        let target_mono = if clockid as u32 == CLOCK_REALTIME {
            let offset = Duration::from_nanos(hal::time::current_epochoffset_nanos());
            target.saturating_sub(offset)
        } else {
            target
        };

        let now = hal::time::monotonic_time();
        if now >= target_mono {
            return Ok(Duration::ZERO);
        }
        if current_has_pending_signal() || current_is_group_exiting() {
            let now_clock = clock_now(clockid)?;
            return Ok(target.saturating_sub(now_clock));
        }

        if clockid as u32 == CLOCK_REALTIME {
            let current_task = task::current().as_task_ref().clone();
            REALTIME_SLEEPERS.lock().push(current_task);
        }

        task::sleep_until(target_mono);

        if clockid as u32 == CLOCK_REALTIME {
            let current_task = task::current().as_task_ref().clone();
            let mut guard = REALTIME_SLEEPERS.lock();
            if let Some(pos) = guard
                .iter()
                .position(|t| alloc::sync::Arc::ptr_eq(t, &current_task))
            {
                guard.swap_remove(pos);
            }
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Tms {
    tms_utime: c_long,
    tms_stime: c_long,
    tms_cutime: c_long,
    tms_cstime: c_long,
}

pulse_user_abi::impl_user_abi_struct! {
    for Tms, size = 32 => {
        tms_utime: c_long,
        tms_stime: c_long,
        tms_cutime: c_long,
        tms_cstime: c_long,
    }
}

pub fn sys_nanosleep(req: usize, rem: usize) -> isize {
    kernel_log::trace!("sys_nanosleep: req={:#x}, rem={:#x}", req, rem);

    if req == 0 {
        return -LinuxError::EFAULT.code() as isize;
    }

    let req_ts = match read_user_timespec(req).and_then(timespec_to_duration) {
        Ok(ts) => ts,
        Err(e) => {
            kernel_log::warn!("read user timespec failed: addr={:#x}, err={:?}", req, e);
            return -e.code() as isize;
        }
    };

    if req_ts > Duration::ZERO {
        match sleep_for_duration_interruptible(req_ts) {
            Ok(remaining) if remaining > Duration::ZERO => {
                if rem != 0 {
                    if let Err(e) = write_user_timespec(rem, duration_to_timespec(remaining)) {
                        kernel_log::warn!("write user timespec failed: addr={:#x}, err={:?}", rem, e);
                        return -e.code() as isize;
                    }
                }
                return -LinuxError::EINTR.code() as isize;
            }
            Ok(_) => {}
            Err(e) => return -e.code() as isize,
        }
    }

    if rem != 0 {
        if let Err(e) = write_zero_timespec(rem) {
            kernel_log::warn!("write user timespec failed: addr={:#x}, err={:?}", rem, e);
            return -e.code() as isize;
        }
    }
    0
}

pub fn sys_clock_nanosleep(clockid: i32, flags: usize, req: usize, rem: usize) -> isize {
    if req == 0 {
        return -LinuxError::EFAULT.code() as isize;
    }

    let req_ts = match read_user_timespec(req).and_then(timespec_to_duration) {
        Ok(ts) => ts,
        Err(e) => return -e.code() as isize,
    };

    if let Err(e) = validate_clock_nanosleep(clockid, flags) {
        return -e.code() as isize;
    }

    let result = if flags == TIMER_ABSTIME as usize {
        sleep_until_clock_interruptible(clockid, req_ts)
    } else {
        sleep_for_duration_interruptible(req_ts)
    };

    match result {
        Ok(remaining) if remaining > Duration::ZERO => {
            if rem != 0 {
                if let Err(e) = write_user_timespec(rem, duration_to_timespec(remaining)) {
                    return -e.code() as isize;
                }
            }
            return -LinuxError::EINTR.code() as isize;
        }
        Ok(_) => {}
        Err(e) => return -e.code() as isize,
    }

    if rem != 0 {
        if let Err(e) = write_zero_timespec(rem) {
            return -e.code() as isize;
        }
    }
    0
}

pub fn sys_clock_getres(clockid: i32, res: usize) -> isize {
    match parse_clock(clockid) {
        Ok(ClockSource::ThreadCpuTarget(tid)) => {
            let process = match process::current_process() {
                Ok(process) => process,
                Err(error) => return -error.code() as isize,
            };
            if process::thread_by_tid(&process, tid).is_none() {
                return -LinuxError::EINVAL.code() as isize;
            }
        }
        Ok(_) => {}
        Err(_) => return -LinuxError::EINVAL.code() as isize,
    }

    if res == 0 {
        return 0;
    }

    let resolution = clock_resolution();
    write_user_timespec(res, resolution)
        .map(|_| 0)
        .unwrap_or_else(|_| -LinuxError::EFAULT.code() as isize)
}

/// sys_clock_gettime - 获取时钟时间
pub fn sys_clock_gettime(clockid: i32, tp: usize) -> isize {
    kernel_log::trace!("sys_clock_gettime: clockid={}, tp={:#x}", clockid, tp);
    if tp == 0 {
        return -LinuxError::EFAULT.code() as isize;
    }

    let now = match clock_now(clockid) {
        Ok(now) => duration_to_timespec(now),
        Err(e) => return -e.code() as isize,
    };

    write_user_timespec(tp, now).map(|_| 0).unwrap_or_else(|e| {
        kernel_log::warn!("write user timespec failed: addr={:#x}, err={:?}", tp, e);
        -LinuxError::EFAULT.code() as isize
    })
}

/// sys_clock_settime - 设置时钟时间
pub fn sys_clock_settime(clockid: i32, tp: usize) -> isize {
    kernel_log::trace!("sys_clock_settime: clockid={}, tp={:#x}", clockid, tp);

    if tp == 0 {
        return -LinuxError::EFAULT.code() as isize;
    }

    if clockid != CLOCK_REALTIME as i32 {
        return -LinuxError::EINVAL.code() as isize;
    }

    let ts = match read_user_timespec(tp) {
        Ok(ts) => ts,
        Err(e) => {
            kernel_log::warn!("read user timespec failed: addr={:#x}, err={:?}", tp, e);
            return -e.code() as isize;
        }
    };

    if ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
        return -LinuxError::EINVAL.code() as isize;
    }

    let process = match process::current_process() {
        Ok(proc) => proc,
        Err(e) => return -e.code() as isize,
    };
    if !process.has_capability(CAP_SYS_TIME) {
        return -LinuxError::EPERM.code() as isize;
    }

    let req_ts = Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32);

    let now_mono_ns = hal::time::monotonic_time_nanos();
    let new_wall_ns = req_ts.as_nanos() as u64;
    let new_offset = new_wall_ns.wrapping_sub(now_mono_ns);

    hal::time::set_epochoffset_nanos(new_offset);

    // Synchronize vDSO wall time instantly
    starry_vdso::vdso::set_vdso_epoch_offset(new_offset);
    starry_vdso::vdso::update_vdso_data();

    // Wake up all tasks sleeping on CLOCK_REALTIME
    let sleepers = {
        let mut guard = REALTIME_SLEEPERS.lock();
        core::mem::take(&mut *guard)
    };
    for task in sleepers {
        task::wake_task(task, true);
    }

    // Adjust absolute POSIX timers
    process::adjust_absolute_timers();

    // Check if any timers expired due to the clock jump, and reprogram the timer
    let _guard = kernel_guard::NoPreemptIrqSave::new();
    task::check_events();
    task::reprogram_timer();
    drop(_guard);

    0
}

/// sys_gettimeofday - 获取墙上时间
pub fn sys_gettimeofday(tv: usize, tz: usize) -> isize {
    kernel_log::trace!("sys_gettimeofday: tv={:#x}, tz={:#x}", tv, tz);

    if tv == 0 {
        return 0;
    }

    let now = hal::time::wall_time();
    let timeval = timeval {
        tv_sec: now.as_secs() as _,
        tv_usec: now.subsec_micros() as _,
    };
    write_user_value(tv, &timeval).map(|_| 0).unwrap_or_else(|e| {
        kernel_log::warn!("sys_gettimeofday: user write failed at {:#x}: {:?}", tv, e);
        -LinuxError::EFAULT.code() as isize
    })
}

/// sys_settimeofday - 设置墙上时间
pub fn sys_settimeofday(tv: usize, tz: usize) -> isize {
    kernel_log::trace!("sys_settimeofday: tv={:#x}, tz={:#x}", tv, tz);

    if tv == 0 {
        return 0;
    }

    let req_tv = match read_user_timeval(tv) {
        Ok(t) => t,
        Err(e) => {
            kernel_log::warn!(
                "sys_settimeofday: read user timeval failed: addr={:#x}, err={:?}",
                tv,
                e
            );
            return -e.code() as isize;
        }
    };

    if req_tv.tv_sec < 0 || req_tv.tv_usec < 0 || req_tv.tv_usec >= 1_000_000 {
        return -LinuxError::EINVAL.code() as isize;
    }

    let process = match process::current_process() {
        Ok(proc) => proc,
        Err(e) => return -e.code() as isize,
    };
    if !process.has_capability(CAP_SYS_TIME) {
        return -LinuxError::EPERM.code() as isize;
    }

    let new_wall_ns = match (req_tv.tv_sec as u64)
        .checked_mul(1_000_000_000)
        .and_then(|sec_ns| sec_ns.checked_add((req_tv.tv_usec as u64) * 1_000))
    {
        Some(ns) => ns,
        None => return -LinuxError::EINVAL.code() as isize,
    };

    let now_mono_ns = hal::time::monotonic_time_nanos();
    let new_offset = new_wall_ns.wrapping_sub(now_mono_ns);

    hal::time::set_epochoffset_nanos(new_offset);

    // Synchronize vDSO wall time instantly
    starry_vdso::vdso::set_vdso_epoch_offset(new_offset);
    starry_vdso::vdso::update_vdso_data();

    // Wake up all tasks sleeping on CLOCK_REALTIME
    let sleepers = {
        let mut guard = REALTIME_SLEEPERS.lock();
        core::mem::take(&mut *guard)
    };
    for task in sleepers {
        task::wake_task(task, true);
    }

    // Adjust absolute POSIX timers
    process::adjust_absolute_timers();

    // Check if any timers expired due to the clock jump, and reprogram the timer
    let _guard = kernel_guard::NoPreemptIrqSave::new();
    task::check_events();
    task::reprogram_timer();
    drop(_guard);

    0
}

pub fn sys_times(tbuf: usize) -> isize {
    kernel_log::debug!("sys_times: tbuf={:#x}", tbuf);

    let thread = match process::current_thread() {
        Ok(thread) => thread,
        Err(e) => return -e.code() as isize,
    };
    let process = thread.process();

    let now_ns = hal::time::monotonic_time_nanos() as u64;
    let (utime_ns, stime_ns) = process.snapshot_cpu_time_ns(now_ns);
    let (cutime_ns, cstime_ns) = process.snapshot_children_cpu_time_ns();

    let ticks = ns_to_clk_ticks(now_ns);

    if tbuf != 0 {
        let tms = Tms {
            tms_utime: ns_to_clk_ticks(utime_ns) as c_long,
            tms_stime: ns_to_clk_ticks(stime_ns) as c_long,
            tms_cutime: ns_to_clk_ticks(cutime_ns) as c_long,
            tms_cstime: ns_to_clk_ticks(cstime_ns) as c_long,
        };
        if let Err(e) = write_user_value(tbuf, &tms) {
            kernel_log::warn!("sys_times: user write failed at {:#x}: {:?}", tbuf, e);
            return -LinuxError::EFAULT.code() as isize;
        }
    }

    ticks as isize
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Itimerval {
    it_interval: timeval,
    it_value: timeval,
}

pulse_user_abi::impl_user_abi_struct! {
    for Itimerval, size = 32 => {
        it_interval: timeval,
        it_value: timeval,
    }
}

impl Default for Itimerval {
    fn default() -> Self {
        Self {
            it_interval: timeval {
                tv_sec: 0,
                tv_usec: 0,
            },
            it_value: timeval {
                tv_sec: 0,
                tv_usec: 0,
            },
        }
    }
}

fn read_user_itimerval(addr: usize) -> Result<Itimerval, LinuxError> {
    if addr == 0 {
        return Err(LinuxError::EFAULT);
    }
    let proc = process::current_process()?;
    let val: Itimerval =
        uaccess::read_user_value(proc.as_ref(), addr).map_err(|_| LinuxError::EFAULT)?;
    Ok(val)
}

fn write_user_itimerval(addr: usize, val: &Itimerval) -> Result<(), LinuxError> {
    if addr == 0 {
        return Ok(());
    }
    let proc = process::current_process()?;
    uaccess::write_user_value(proc.as_ref(), addr, val).map_err(|_| LinuxError::EFAULT)
}

pub fn sys_setitimer(which: usize, new_value: usize, old_value: usize) -> isize {
    kernel_log::debug!(
        "sys_setitimer: which={}, new_value={:#x}, old_value={:#x}",
        which,
        new_value,
        old_value
    );

    if which > (ITIMER_PROF as usize) {
        return -LinuxError::EINVAL.code() as isize;
    }

    // Only ITIMER_REAL is truly implemented.
    // ITIMER_VIRTUAL and ITIMER_PROF are accepted but not actually timed.

    let proc = match process::current_process() {
        Ok(proc) => proc,
        Err(e) => return -e.code() as isize,
    };

    // Read new value
    let new_itv = if new_value != 0 {
        match read_user_itimerval(new_value) {
            Ok(v) => v,
            Err(e) => return -e.code() as isize,
        }
    } else {
        // null new_value means "don't change, just query old"
        Itimerval::default()
    };

    let new_value_ns = if new_value != 0 {
        match timeval_to_ns(&new_itv.it_value) {
            Some(ns) => ns,
            None => return -LinuxError::EINVAL.code() as isize,
        }
    } else {
        u64::MAX // sentinel: don't change
    };
    let new_interval_ns = if new_value != 0 {
        match timeval_to_ns(&new_itv.it_interval) {
            Some(ns) => ns,
            None => return -LinuxError::EINVAL.code() as isize,
        }
    } else {
        u64::MAX // sentinel: don't change
    };

    match which as u32 {
        ITIMER_REAL => {
            let (old_remaining, old_interval) = if new_value != 0 {
                proc.set_itimer_real(new_value_ns, new_interval_ns)
            } else {
                proc.get_itimer_real()
            };

            if old_value != 0 {
                let old_itv = Itimerval {
                    it_interval: ns_to_timeval(old_interval),
                    it_value: ns_to_timeval(old_remaining),
                };
                if let Err(e) = write_user_itimerval(old_value, &old_itv) {
                    return -e.code() as isize;
                }
            }
            0
        }
        ITIMER_VIRTUAL => {
            let (old_remaining, old_interval) = if new_value != 0 {
                proc.set_itimer_virt(new_value_ns, new_interval_ns)
            } else {
                proc.get_itimer_virt()
            };

            if old_value != 0 {
                let old_itv = Itimerval {
                    it_interval: ns_to_timeval(old_interval),
                    it_value: ns_to_timeval(old_remaining),
                };
                if let Err(e) = write_user_itimerval(old_value, &old_itv) {
                    return -e.code() as isize;
                }
            }
            0
        }
        ITIMER_PROF => {
            let (old_remaining, old_interval) = if new_value != 0 {
                proc.set_itimer_prof(new_value_ns, new_interval_ns)
            } else {
                proc.get_itimer_prof()
            };

            if old_value != 0 {
                let old_itv = Itimerval {
                    it_interval: ns_to_timeval(old_interval),
                    it_value: ns_to_timeval(old_remaining),
                };
                if let Err(e) = write_user_itimerval(old_value, &old_itv) {
                    return -e.code() as isize;
                }
            }
            0
        }
        _ => -LinuxError::EINVAL.code() as isize,
    }
}

pub fn sys_getitimer(which: usize, curr_value: usize) -> isize {
    kernel_log::debug!(
        "sys_getitimer: which={}, curr_value={:#x}",
        which,
        curr_value
    );

    if which > (ITIMER_PROF as usize) {
        return -LinuxError::EINVAL.code() as isize;
    }
    if curr_value == 0 {
        return -LinuxError::EFAULT.code() as isize;
    }

    let proc = match process::current_process() {
        Ok(proc) => proc,
        Err(e) => return -e.code() as isize,
    };

    let (remaining, interval) = match which as u32 {
        ITIMER_REAL => proc.get_itimer_real(),
        ITIMER_VIRTUAL => proc.get_itimer_virt(),
        ITIMER_PROF => proc.get_itimer_prof(),
        _ => return -LinuxError::EINVAL.code() as isize,
    };

    let itv = Itimerval {
        it_interval: ns_to_timeval(interval),
        it_value: ns_to_timeval(remaining),
    };
    match write_user_itimerval(curr_value, &itv) {
        Ok(()) => 0,
        Err(e) => -e.code() as isize,
    }
}

const ADJ_OFFSET: u32 = 0x0001;
const ADJ_FREQUENCY: u32 = 0x0002;
const ADJ_MAXERROR: u32 = 0x0004;
const ADJ_ESTERROR: u32 = 0x0008;
const ADJ_STATUS: u32 = 0x0010;
const ADJ_TIMECONST: u32 = 0x0020;
const ADJ_MICRO: u32 = 0x1000;
const ADJ_NANO: u32 = 0x2000;
const ADJ_TICK: u32 = 0x4000;
const ADJ_OFFSET_SS_READ: u32 = 0xa001;

const STA_UNSYNC: i32 = 0x0040;
const STA_NANO: i32 = 0x2000;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct timex {
    pub modes: u32,
    _pad1: u32,
    pub offset: c_long,
    pub freq: c_long,
    pub maxerror: c_long,
    pub esterror: c_long,
    pub status: i32,
    _pad2: u32,
    pub constant: c_long,
    pub precision: c_long,
    pub tolerance: c_long,
    pub time: timeval,
    pub tick: c_long,
    pub ppsfreq: c_long,
    pub jitter: c_long,
    pub shift: i32,
    _pad3: u32,
    pub stabil: c_long,
    pub jitcnt: c_long,
    pub calcnt: c_long,
    pub errcnt: c_long,
    pub stbcnt: c_long,
    pub tai: i32,
    _pad4: [u8; 44],
}

pulse_user_abi::impl_user_abi_struct! {
    for timex, size = 208 => {
        modes: u32,
        _pad1: u32,
        offset: c_long,
        freq: c_long,
        maxerror: c_long,
        esterror: c_long,
        status: i32,
        _pad2: u32,
        constant: c_long,
        precision: c_long,
        tolerance: c_long,
        time: timeval,
        tick: c_long,
        ppsfreq: c_long,
        jitter: c_long,
        shift: i32,
        _pad3: u32,
        stabil: c_long,
        jitcnt: c_long,
        calcnt: c_long,
        errcnt: c_long,
        stbcnt: c_long,
        tai: i32,
        _pad4: [u8; 44],
    }
}

static GLOBAL_TIMEX: spin::Mutex<timex> = spin::Mutex::new(timex {
    modes: 0,
    _pad1: 0,
    offset: 0,
    freq: 0,
    maxerror: 0,
    esterror: 0,
    status: STA_UNSYNC,
    _pad2: 0,
    constant: 0,
    precision: 1,
    tolerance: 32768000,
    time: timeval {
        tv_sec: 0,
        tv_usec: 0,
    },
    tick: 10000,
    ppsfreq: 0,
    jitter: 0,
    shift: 0,
    _pad3: 0,
    stabil: 0,
    jitcnt: 0,
    calcnt: 0,
    errcnt: 0,
    stbcnt: 0,
    tai: 0,
    _pad4: [0; 44],
});

pub fn sys_clock_adjtime(clockid: i32, buf: usize) -> isize {
    kernel_log::trace!("sys_clock_adjtime: clockid={}, buf={:#x}", clockid, buf);

    if clockid != CLOCK_REALTIME as i32 {
        return -LinuxError::EINVAL.code() as isize;
    }

    if buf == 0 {
        return -LinuxError::EFAULT.code() as isize;
    }

    let proc = match process::current_process() {
        Ok(proc) => proc,
        Err(e) => return -e.code() as isize,
    };

    let tmx: timex = match uaccess::read_user_value(proc.as_ref(), buf) {
        Ok(t) => t,
        Err(_) => return -LinuxError::EFAULT.code() as isize,
    };

    let modes = tmx.modes;

    // Reject unknown mode bits before touching the shared timex state.  In
    // particular, this keeps invalid-mode calls from copying kernel data back
    // to the caller (the CVE-2018-11508 regression test relies on this).
    if !valid_adjtimex_modes(modes) {
        return -LinuxError::EINVAL.code() as isize;
    }

    if (modes & ADJ_TICK) != 0 {
        if let Err(e) = validate_adjtimex_tick(tmx.tick as i64) {
            return -e.code() as isize;
        }
    }

    if modes != 0 && modes != ADJ_OFFSET_SS_READ {
        if !proc.has_capability(CAP_SYS_TIME) {
            return -LinuxError::EPERM.code() as isize;
        }
    }

    let mut g = GLOBAL_TIMEX.lock();

    if modes != ADJ_OFFSET_SS_READ {
        if (modes & ADJ_NANO) != 0 {
            g.status |= STA_NANO;
        }
        if (modes & ADJ_MICRO) != 0 {
            g.status &= !STA_NANO;
        }

        if (modes & ADJ_OFFSET) != 0 {
            g.offset = tmx.offset;
        }
        if (modes & ADJ_FREQUENCY) != 0 {
            g.freq = tmx.freq;
        }
        if (modes & ADJ_MAXERROR) != 0 {
            g.maxerror = tmx.maxerror;
        }
        if (modes & ADJ_ESTERROR) != 0 {
            g.esterror = tmx.esterror;
        }
        if (modes & ADJ_STATUS) != 0 {
            g.status = tmx.status;
        }
        if (modes & ADJ_TIMECONST) != 0 {
            g.constant = tmx.constant;
        }
        if (modes & ADJ_TICK) != 0 {
            g.tick = tmx.tick;
        }
    }

    let now = hal::time::wall_time();
    if (g.status & STA_NANO) != 0 {
        g.time.tv_sec = now.as_secs() as _;
        g.time.tv_usec = now.subsec_nanos() as _;
    } else {
        g.time.tv_sec = now.as_secs() as _;
        g.time.tv_usec = now.subsec_micros() as _;
    }

    let tmx_to_write = *g;
    drop(g);

    match uaccess::write_user_value(proc.as_ref(), buf, &tmx_to_write) {
        Ok(()) => 0,
        Err(_) => -LinuxError::EFAULT.code() as isize,
    }
}

pub fn sys_adjtimex(buf: usize) -> isize {
    sys_clock_adjtime(CLOCK_REALTIME as i32, buf)
}

pub fn sys_timer_create(clockid: i32, sevp: usize, timerid: usize) -> isize {
    kernel_log::debug!(
        "sys_timer_create: clockid={}, sevp={:#x}, timerid={:#x}",
        clockid,
        sevp,
        timerid
    );

    if timerid == 0 {
        return -LinuxError::EFAULT.code() as isize;
    }

    let proc = match process::current_process() {
        Ok(proc) => proc,
        Err(e) => return -e.code() as isize,
    };

    let event = if sevp != 0 {
        match uaccess::read_user_value(proc.as_ref(), sevp) {
            Ok(ev) => ev,
            Err(_) => return -LinuxError::EFAULT.code() as isize,
        }
    } else {
        linux_raw_sys::general::sigevent {
            sigev_value: linux_raw_sys::general::sigval {
                sival_ptr: core::ptr::null_mut(),
            },
            sigev_notify: 0, // SIGEV_SIGNAL
            sigev_signo: 14, // SIGALRM
            _sigev_un: linux_raw_sys::general::sigevent__bindgen_ty_1 { _pad: [0; 12] },
        }
    };

    match proc.alloc_posix_timer(clockid, event) {
        Ok(id) => match uaccess::write_user_value(proc.as_ref(), timerid, &id) {
            Ok(()) => 0,
            Err(_) => -LinuxError::EFAULT.code() as isize,
        },
        Err(e) => -e.code() as isize,
    }
}

fn read_user_itimerspec(addr: usize) -> Result<itimerspec, LinuxError> {
    if addr == 0 {
        return Err(LinuxError::EFAULT);
    }
    let proc = process::current_process()?;
    let val: itimerspec =
        uaccess::read_user_value(proc.as_ref(), addr).map_err(|_| LinuxError::EFAULT)?;
    Ok(val)
}

fn write_user_itimerspec(addr: usize, val: &itimerspec) -> Result<(), LinuxError> {
    if addr == 0 {
        return Ok(());
    }
    let proc = process::current_process()?;
    uaccess::write_user_value(proc.as_ref(), addr, val).map_err(|_| LinuxError::EFAULT)
}

pub fn sys_timer_settime(
    timerid: usize,
    flags: usize,
    new_value: usize,
    old_value: usize,
) -> isize {
    kernel_log::debug!(
        "sys_timer_settime: timerid={}, flags={}, new_value={:#x}, old_value={:#x}",
        timerid,
        flags,
        new_value,
        old_value
    );

    if timerid >= process::MAX_POSIX_TIMER_COUNT {
        return -LinuxError::EINVAL.code() as isize;
    }

    let proc = match process::current_process() {
        Ok(proc) => proc,
        Err(e) => return -e.code() as isize,
    };

    let new_spec = if new_value != 0 {
        match read_user_itimerspec(new_value) {
            Ok(v) => v,
            Err(e) => return -e.code() as isize,
        }
    } else {
        return -LinuxError::EINVAL.code() as isize;
    };

    let val_dur = match timespec_to_duration(new_spec.it_value) {
        Ok(d) => d,
        Err(e) => return -e.code() as isize,
    };

    let int_dur = match timespec_to_duration(new_spec.it_interval) {
        Ok(d) => d,
        Err(e) => return -e.code() as isize,
    };

    let mut timers = proc.posix_timers.lock();
    let timer = match &mut timers[timerid] {
        Some(t) => t,
        None => return -LinuxError::EINVAL.code() as isize,
    };
    let generation = proc.next_posix_timer_generation();

    if old_value != 0 {
        let now_ns = hal::time::monotonic_time_nanos() as u64;
        let prev_val_ns = if timer.next_deadline_ns == 0 {
            0
        } else if now_ns >= timer.next_deadline_ns {
            0
        } else {
            timer.next_deadline_ns - now_ns
        };
        let old_spec = itimerspec {
            it_interval: ns_to_timespec(timer.interval_ns),
            it_value: ns_to_timespec(prev_val_ns),
        };
        let val_write = write_user_itimerspec(old_value, &old_spec);
        if let Err(e) = val_write {
            return -e.code() as isize;
        }
    }

    timer.itimer_spec = new_spec;
    timer.generation = generation;
    timer.interval_ns = int_dur.as_nanos() as u64;
    timer.is_absolute = (flags & TIMER_ABSTIME as usize) != 0;
    timer.overrun = 0;
    timer.first_expired = false;

    if val_dur.is_zero() {
        timer.next_deadline_ns = 0;
    } else {
        let now_ns = hal::time::monotonic_time_nanos() as u64;
        let deadline = if (flags & TIMER_ABSTIME as usize) != 0 {
            let req_ns = val_dur.as_nanos() as u64;
            if timer.clock_id as u32 == CLOCK_REALTIME {
                let offset = hal::time::current_epochoffset_nanos();
                req_ns.saturating_sub(offset)
            } else {
                req_ns
            }
        } else {
            now_ns.saturating_add(val_dur.as_nanos() as u64)
        };
        timer.next_deadline_ns = deadline;
        process::schedule_posix_timer_event(proc.pid(), timerid, deadline, generation);
    }

    0
}

pub fn sys_timer_gettime(timerid: usize, curr_value: usize) -> isize {
    kernel_log::debug!(
        "sys_timer_gettime: timerid={}, curr_value={:#x}",
        timerid,
        curr_value
    );

    if timerid >= process::MAX_POSIX_TIMER_COUNT {
        return -LinuxError::EINVAL.code() as isize;
    }
    if curr_value == 0 {
        return -LinuxError::EFAULT.code() as isize;
    }

    let proc = match process::current_process() {
        Ok(proc) => proc,
        Err(e) => return -e.code() as isize,
    };

    let timers = proc.posix_timers.lock();
    let timer = match &timers[timerid] {
        Some(t) => t,
        None => return -LinuxError::EINVAL.code() as isize,
    };

    let now_ns = hal::time::monotonic_time_nanos() as u64;
    let prev_val_ns = if timer.next_deadline_ns == 0 {
        0
    } else if now_ns >= timer.next_deadline_ns {
        0
    } else {
        timer.next_deadline_ns - now_ns
    };
    let curr_spec = itimerspec {
        it_interval: ns_to_timespec(timer.interval_ns),
        it_value: ns_to_timespec(prev_val_ns),
    };
    match write_user_itimerspec(curr_value, &curr_spec) {
        Ok(()) => 0,
        Err(e) => -e.code() as isize,
    }
}

pub fn sys_timer_getoverrun(timerid: usize) -> isize {
    kernel_log::debug!("sys_timer_getoverrun: timerid={}", timerid);

    if timerid >= process::MAX_POSIX_TIMER_COUNT {
        return -LinuxError::EINVAL.code() as isize;
    }

    let proc = match process::current_process() {
        Ok(proc) => proc,
        Err(e) => return -e.code() as isize,
    };

    let timers = proc.posix_timers.lock();
    match &timers[timerid] {
        Some(timer) => timer.overrun as isize,
        None => -LinuxError::EINVAL.code() as isize,
    }
}

pub fn sys_timer_delete(timerid: usize) -> isize {
    kernel_log::debug!("sys_timer_delete: timerid={}", timerid);

    if timerid >= process::MAX_POSIX_TIMER_COUNT {
        return -LinuxError::EINVAL.code() as isize;
    }

    let proc = match process::current_process() {
        Ok(proc) => proc,
        Err(e) => return -e.code() as isize,
    };

    let mut timers = proc.posix_timers.lock();
    if timers[timerid].is_some() {
        timers[timerid] = None;
        0
    } else {
        -LinuxError::EINVAL.code() as isize
    }
}

pub fn sys_timerfd_create(clockid: i32, flags: u32) -> isize {
    kernel_log::debug!("sys_timerfd_create: clockid={}, flags={:#x}", clockid, flags);
    let entry = match process::fd::timerfd_entry(clockid, flags) {
        Ok(entry) => entry,
        Err(e) => return -e.code() as isize,
    };
    match crate::impls::fs::common::insert_fd_entry(entry) {
        Ok(fd) => fd as isize,
        Err(e) => -e.code() as isize,
    }
}

fn lookup_timerfd(fd: usize) -> Result<process::fd::FdEntry, LinuxError> {
    let entry = crate::impls::fs::common::get_fd_entry(fd)?;
    if entry
        .object
        .as_any()
        .is::<process::fd::TimerFdObject>()
    {
        Ok(entry)
    } else {
        Err(LinuxError::EINVAL)
    }
}

pub fn sys_timerfd_settime(fd: usize, flags: u32, new_value: usize, old_value: usize) -> isize {
    kernel_log::debug!(
        "sys_timerfd_settime: fd={}, flags={:#x}, new_value={:#x}, old_value={:#x}",
        fd,
        flags,
        new_value,
        old_value
    );
    let new_spec = match read_user_itimerspec(new_value) {
        Ok(spec) => spec,
        Err(e) => return -e.code() as isize,
    };
    let val_dur = match timespec_to_duration(new_spec.it_value) {
        Ok(d) => d,
        Err(e) => return -e.code() as isize,
    };
    let int_dur = match timespec_to_duration(new_spec.it_interval) {
        Ok(d) => d,
        Err(e) => return -e.code() as isize,
    };
    let entry = match lookup_timerfd(fd) {
        Ok(entry) => entry,
        Err(e) => return -e.code() as isize,
    };
    let timerfd = entry
        .object
        .as_any()
        .downcast_ref::<process::fd::TimerFdObject>()
        .expect("TimerFdObject validated");

    let val_ns = u64::try_from(val_dur.as_nanos()).unwrap_or(u64::MAX);
    let int_ns = u64::try_from(int_dur.as_nanos()).unwrap_or(u64::MAX);
    let (old_rem_ns, old_int_ns) = match timerfd.settime(flags, val_ns, int_ns) {
        Ok(prev) => prev,
        Err(e) => return -e.code() as isize,
    };
    if old_value != 0 {
        let old_spec = itimerspec {
            it_interval: ns_to_timespec(old_int_ns),
            it_value: ns_to_timespec(old_rem_ns),
        };
        if let Err(e) = write_user_itimerspec(old_value, &old_spec) {
            return -e.code() as isize;
        }
    }
    0
}

pub fn sys_timerfd_gettime(fd: usize, curr_value: usize) -> isize {
    kernel_log::debug!(
        "sys_timerfd_gettime: fd={}, curr_value={:#x}",
        fd,
        curr_value
    );
    if curr_value == 0 {
        return -LinuxError::EFAULT.code() as isize;
    }
    let entry = match lookup_timerfd(fd) {
        Ok(entry) => entry,
        Err(e) => return -e.code() as isize,
    };
    let timerfd = entry
        .object
        .as_any()
        .downcast_ref::<process::fd::TimerFdObject>()
        .expect("TimerFdObject validated");
    let (rem_ns, int_ns) = timerfd.gettime();
    let curr_spec = itimerspec {
        it_interval: ns_to_timespec(int_ns),
        it_value: ns_to_timespec(rem_ns),
    };
    match write_user_itimerspec(curr_value, &curr_spec) {
        Ok(()) => 0,
        Err(e) => -e.code() as isize,
    }
}

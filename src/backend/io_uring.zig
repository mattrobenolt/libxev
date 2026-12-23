const std = @import("std");
const assert = std.debug.assert;
const linux = std.os.linux;
const posix = std.posix;
const builtin = @import("builtin");

const looppkg = @import("../loop.zig");
const CallbackAction = looppkg.CallbackAction;
const CompletionState = looppkg.CompletionState;
const queue = @import("../queue.zig");

const Callback = looppkg.Callback(@This());
const noopCallback = looppkg.NoopCallback(@This());

// Zig 0.16 std does not expose the Linux 6.15+ NO_IOWAIT bits yet.
const IOURING_ENTER_NO_IOWAIT: u32 = 1 << 7;
const IOURING_FEAT_NO_IOWAIT: u32 = 1 << 17;

/// True if this backend is available on this platform.
pub fn available() bool {
    if (comptime builtin.os.tag != .linux) return false;

    // Perform a harmless syscall to determine if we have io_uring support.
    // We should really only be checking for a subset of possible errors
    // to determine if io_uring is available but there isn't really a strong
    // course of action for any other error so we just mark it as unavailable.
    //
    // Also, this is a bit expensive -- we could get away with a single
    // io_uring_register syscall to check for availability but that involves
    // manually handling errors vs. the tried and true Zig stdlib here.
    var ring = linux.IoUring.init(256, 0) catch return false;
    ring.deinit();

    return true;
}

fn ring_submit_and_wait(self: *linux.IoUring, wait_nr: u32) !u32 {
    const submitted = self.flush_sq();
    var flags: u32 = 0;
    if (self.sq_ring_needs_enter(&flags) or wait_nr > 0) {
        if (wait_nr > 0 or self.flags & linux.IORING_SETUP_IOPOLL != 0) {
            flags |= linux.IORING_ENTER_GETEVENTS;
            if (self.features & IOURING_FEAT_NO_IOWAIT != 0) {
                flags |= IOURING_ENTER_NO_IOWAIT;
            }
        }
        return self.enter(submitted, wait_nr, flags);
    }

    return submitted;
}

pub const Loop = struct {
    ring: linux.IoUring,

    /// The number of active completions. This DOES NOT include completions that
    /// are queued in the submissions queue.
    active: usize = 0,

    /// Our queue of submissions that failed to enqueue.
    submissions: queue.Intrusive(Completion) = .{},

    /// Cached time
    cached_now: posix.timespec = undefined,

    flags: packed struct {
        /// True if the "now" field is outdated and should be updated
        /// when it is used.
        now_outdated: bool = true,

        /// Whether the loop is stopped or not.
        stopped: bool = false,

        /// Whether we're in a run or not (to prevent nested runs).
        in_run: bool = false,
    } = .{},

    /// Initialize the event loop. "entries" is the maximum number of
    /// submissions that can be queued at one time. The number of completions
    /// always matches the number of entries so the memory allocated will be
    /// 2x entries (plus the basic loop overhead).
    pub fn init(options: looppkg.Options) !Loop {
        const entries = std.math.cast(u13, options.entries) orelse
            return error.TooManyEntries;

        var result: Loop = .{
            .ring = try linux.IoUring.init(entries, options.io_uring_flags.toInt()),
        };
        result.update_now();

        return result;
    }

    pub fn deinit(self: *Loop) void {
        self.ring.deinit();
    }

    /// Run the event loop. See RunMode documentation for details on modes.
    pub fn run(self: *Loop, mode: looppkg.RunMode) !void {
        switch (mode) {
            .no_wait => try self.tick_(.no_wait),
            .once => try self.tick_(.once),
            .until_done => try self.tick_(.until_done),
        }
    }

    /// Stop the loop. This can only be called from the main thread.
    /// This will stop the loop forever. Future ticks will do nothing.
    /// All completions are safe to read/write once any outstanding
    /// `run` or `tick` calls are returned.
    pub fn stop(self: *Loop) void {
        self.flags.stopped = true;
    }

    /// Returns true if the loop is stopped. This may mean there
    /// are still pending completions to be processed.
    pub fn stopped(self: *Loop) bool {
        return self.flags.stopped;
    }

    /// Returns the "loop" time in milliseconds. The loop time is updated
    /// once per loop tick, before IO polling occurs. It remains constant
    /// throughout callback execution.
    ///
    /// You can force an update of the "now" value by calling update_now()
    /// at any time from the main thread.
    ///
    /// The clock that is used is not guaranteed. In general, a monotonic
    /// clock source is always used if available. This value should typically
    /// just be used for relative time calculations within the loop, such as
    /// answering the question "did this happen <x> ms ago?".
    pub fn now(self: *Loop) i64 {
        if (self.flags.now_outdated) self.update_now();

        // If anything overflows we just return the max value.
        const max = std.math.maxInt(i64);

        // Calculate all the values, being careful about overflows in order
        // to just return the maximum value.
        const sec = std.math.mul(isize, self.cached_now.sec, std.time.ms_per_s) catch return max;
        const nsec = @divFloor(self.cached_now.nsec, std.time.ns_per_ms);
        return std.math.lossyCast(i64, sec +| nsec);
    }

    /// Update the cached time.
    pub fn update_now(self: *Loop) void {
        var new_time: posix.timespec = undefined;
        switch (linux.errno(linux.clock_gettime(linux.CLOCK.MONOTONIC, &new_time))) {
            .SUCCESS => {
                self.cached_now = new_time;
                self.flags.now_outdated = false;
            },
            // Errors are ignored.
            else => {},
        }
    }

    /// Tick the loop. The mode is comptime so we can do some tricks to
    /// avoid function calls and runtime branching.
    fn tick_(self: *Loop, comptime mode: looppkg.RunMode) !void {
        // We can't nest runs.
        if (self.flags.in_run) return error.NestedRunsNotAllowed;
        self.flags.in_run = true;
        defer self.flags.in_run = false;

        // The total number of events we're waiting for.
        const wait = switch (mode) {
            // until_done is one because we need to wait for at least one
            // (if we have any).
            .until_done => 1,
            .once => 1,
            .no_wait => 0,
        };

        var cqes: [128]linux.io_uring_cqe = undefined;
        while (true) {
            // If we're stopped then the loop is fully over.
            if (self.flags.stopped) break;

            // We always note that our "now" value is outdated even if we have
            // no completions to execute.
            self.flags.now_outdated = true;

            if (self.active == 0 and self.submissions.empty()) break;

            // If we have no queued submissions then we do the wait as part
            // of the submit call, because then we can do exactly once syscall
            // to get all our events.
            if (self.submissions.empty()) {
                _ = ring_submit_and_wait(&self.ring, wait) catch |err| switch (err) {
                    error.SignalInterrupt => continue,
                    else => return err,
                };
            } else {
                // We have submissions, meaning we have to do multiple submissions
                // anyways so we always just do non-waiting ones.
                _ = self.submit() catch |err| switch (err) {
                    error.SignalInterrupt => continue,
                    else => return err,
                };
            }

            // Wait for completions...
            const count = self.ring.copy_cqes(&cqes, wait) catch |err| switch (err) {
                // EINTR means our blocking syscall was interrupted by some
                // process signal. We just retry when we can. See signal(7).
                error.SignalInterrupt => continue,
                else => return err,
            };

            for (cqes[0..count]) |cqe| {
                const c = @as(?*Completion, @ptrFromInt(@as(usize, @intCast(cqe.user_data)))) orelse continue;

                // For multishot operations, IORING_CQE_F_MORE indicates more
                // completions will follow. Don't mark as dead or decrement active.
                const more = cqe.flags & linux.IORING_CQE_F_MORE != 0;

                // Skip completions that were already disarmed (e.g., from a
                // previous multishot callback returning .disarm). The kernel
                // may still send CQEs until the operation fully completes.
                // Don't decrement active — it was already decremented when
                // .disarm set the state to .dead.
                if (c.flags.state == .dead) {
                    continue;
                }

                if (!more) {
                    self.active -= 1;
                    c.flags.state = .dead;
                }

                switch (c.invoke(self, cqe.res, cqe.flags)) {
                    .disarm => if (more) {
                        // User wants to stop a multishot operation.
                        // Mark as inactive so the loop can exit.
                        self.active -= 1;
                        c.flags.state = .dead;
                    },
                    .rearm => if (!more) self.add(c),
                }
            }

            // Subtract our waiters. If we reached zero then we're done.
            switch (mode) {
                .no_wait => break,
                .once => if (count > 0) break,
                .until_done => {},
            }
        }
    }

    /// The errors that can come from submit. This has to be explicit
    /// for now since Zig 0.11 has issues with the inferred error set.
    /// We should try again someday.
    pub const SubmitError = error{
        Unexpected,
        InvalidThread,
        SystemResources,
        FileDescriptorInvalid,
        FileDescriptorInBadState,
        CompletionQueueOvercommitted,
        SubmissionQueueEntryInvalid,
        BufferInvalid,
        RingShuttingDown,
        OpcodeNotSupported,
        SignalInterrupt,
    };

    /// Submit all queued operations. This never does an io_uring submit
    /// and wait operation.
    pub fn submit(self: *Loop) SubmitError!void {
        _ = try self.ring.submit();

        // If we have any submissions that failed to submit, we try to
        // send those now. We have to make a copy so that any failures are
        // resubmitted without an infinite loop.
        var queued = self.submissions;
        self.submissions = .{};
        while (queued.pop()) |c| self.add_(c, true);
    }

    /// Add a timer to the loop. The timer will initially execute in "next_ms"
    /// from now and will repeat every "repeat_ms" thereafter. If "next_ms" is
    /// zero then the timer will invoke on the next loop tick.
    ///
    /// If next_ms is too large of a value that it doesn't fit into the
    /// kernel time structure, the maximum sleep value will be used for your
    /// system (this is at least 45 days on a 32-bit system, and thousands of
    /// years on a 64-bit system).
    pub fn timer(
        self: *Loop,
        c: *Completion,
        next_ms: u64,
        userdata: ?*anyopaque,
        comptime cb: Callback,
    ) void {
        c.* = .{
            .op = .{
                .timer = .{
                    .next = self.timer_next(next_ms),
                },
            },
            .userdata = userdata,
            .callback = cb,
        };

        self.add(c);
    }

    /// Reset a timer to trigger in next_ms.
    ///
    /// Important: c and c_cancel must NEVER be undefined. If you are using
    /// timer_reset you should always initial c to the zero value ".{}".
    ///
    /// If the timer completion "c" is dead, this is equivalent to calling
    /// "timer" and "c_cancel" is not used. You can verify this scenario by
    /// checking "c_cancel.state()" after this call.
    ///
    /// If the timer completion "c" is active, and "c_cancel" is also active,
    /// it is assumed that c_cancel is already resetting the timer. The
    /// "next_ms" time is updated but otherwise the cancellation continues
    /// and reset works.
    ///
    /// If the timer completion "c" is active, and "c_cancel" is dead,
    /// "c" is cancelled and restarted to trigger in next_ms.
    ///
    /// There is no guarantee that c_cancel will ever be used. Check the
    /// resulting state to know if you can reclaim its memory or not.
    pub fn timer_reset(
        self: *Loop,
        c: *Completion,
        c_cancel: *Completion,
        next_ms: u64,
        userdata: ?*anyopaque,
        comptime cb: Callback,
    ) void {
        if (c.state() == .dead) {
            self.timer(c, next_ms, userdata, cb);
            return;
        }

        // Update the reset time for the timer to the desired time
        // along with all the callbacks.
        c.op.timer.reset = self.timer_next(next_ms);
        c.userdata = userdata;
        c.callback = cb;

        // If the cancellation is active, we assume its for this timer
        // and do nothing.
        if (c_cancel.state() == .active) return;

        assert(c_cancel.state() == .dead and c.state() == .active);

        // Note: we COULD use IORING_TIMEOUT_UPDATE here with the
        // IORING_TIMEOUT_REMOVE op. We don't right now because it complicates
        // our logic and ups our required kernel version to 5.11 while this
        // works good enough. If there is a compelling reason to use
        // IORING_TIMEOUT_UPDATE, I'm open to hearing it.

        c_cancel.* = .{
            .op = .{ .timer_remove = .{ .timer = c } },
        };
        self.add(c_cancel);
    }

    fn timer_next(self: *Loop, next_ms: u64) linux.kernel_timespec {
        // Get the timestamp of the absolute time that we'll execute this timer.
        // There are lots of failure scenarios here in math. If we see any
        // of them we just use the maximum value.
        const max: linux.kernel_timespec = .{
            .sec = std.math.maxInt(isize),
            .nsec = std.math.maxInt(isize),
        };

        const next_s = std.math.cast(isize, next_ms / std.time.ms_per_s) orelse
            return max;
        const next_ns = std.math.cast(
            isize,
            (next_ms % std.time.ms_per_s) * std.time.ns_per_ms,
        ) orelse return max;

        if (self.flags.now_outdated) self.update_now();

        return .{
            .sec = std.math.add(isize, self.cached_now.sec, next_s) catch
                return max,
            .nsec = std.math.add(isize, self.cached_now.nsec, next_ns) catch
                return max,
        };
    }

    /// Add a completion to the loop. This does NOT start the operation!
    /// You must call "submit" at some point to submit all of the queued
    /// work.
    pub fn add(self: *Loop, completion: *Completion) void {
        self.add_(completion, false);
    }

    /// Internal add function. The only difference is try_submit. If try_submit
    /// is true, then this function will attempt to submit the queue to the
    /// ring if the submission queue is full rather than filling up our FIFO.
    inline fn add_(
        self: *Loop,
        completion: *Completion,
        try_submit: bool,
    ) void {
        // The completion at this point is active no matter what because
        // it is going to be queued.
        completion.flags.state = .active;

        const sqe = self.ring.get_sqe() catch |err| switch (err) {
            error.SubmissionQueueFull => retry: {
                // If the queue is full and we're in try_submit mode then we
                // attempt to submit. This is used during submission flushing.
                if (try_submit) {
                    if (self.submit()) {
                        // Submission succeeded but we may still fail (unlikely)
                        // to get an SQE...
                        if (self.ring.get_sqe()) |sqe| {
                            break :retry sqe;
                        } else |retry_err| switch (retry_err) {
                            error.SubmissionQueueFull => {},
                        }
                    } else |_| {}
                }

                // Add the completion to our submissions to try to flush later.
                self.submissions.push(completion);
                return;
            },
        };

        // Increase active to the amount in the ring.
        self.active += 1;

        // Setup the submission depending on the operation
        switch (completion.op) {
            // Do nothing with noop completions.
            .noop => {
                completion.flags.state = .dead;
                self.active -= 1;
                return;
            },

            .accept => |*v| {
                sqe.prep_accept(
                    v.socket,
                    &v.addr,
                    &v.addr_size,
                    v.flags,
                );
                if (v.multishot) sqe.ioprio |= linux.IORING_ACCEPT_MULTISHOT;
            },

            .close => |v| sqe.prep_close(v.fd),

            .connect => |*v| sqe.prep_connect(
                v.socket,
                @ptrCast(&v.addr),
                @sizeOf(posix.sockaddr.in),
            ),

            .poll => |v| {
                sqe.prep_poll_add(v.fd, v.events);
                if (v.multishot) sqe.len = linux.IORING_POLL_ADD_MULTI;
            },

            .read => |*v| switch (v.buffer) {
                .array => |*buf| sqe.prep_read(
                    v.fd,
                    buf,

                    // offset is a u64 but if the value is -1 then it uses
                    // the offset in the fd.
                    @bitCast(@as(i64, -1)),
                ),

                .slice => |buf| sqe.prep_read(
                    v.fd,
                    buf,

                    // offset is a u64 but if the value is -1 then it uses
                    // the offset in the fd.
                    @bitCast(@as(i64, -1)),
                ),
            },

            .pread => |*v| switch (v.buffer) {
                .array => |*buf| sqe.prep_read(
                    v.fd,
                    buf,
                    v.offset,
                ),

                .slice => |buf| sqe.prep_read(
                    v.fd,
                    buf,
                    v.offset,
                ),
            },

            .recv => |*v| {
                switch (v.buffer) {
                    .array => |*buf| sqe.prep_recv(
                        v.fd,
                        buf,
                        0,
                    ),

                    .slice => |buf| sqe.prep_recv(
                        v.fd,
                        buf,
                        0,
                    ),
                }
                if (v.multishot) sqe.ioprio |= linux.IORING_RECV_MULTISHOT;
            },

            .recvmsg => |*v| {
                sqe.prep_recvmsg(
                    v.fd,
                    v.msghdr,
                    0,
                );
                if (v.pool != null) {
                    sqe.flags |= linux.IOSQE_BUFFER_SELECT;
                    sqe.buf_index = v.buffer_group_id;
                }
            },

            .recvmsg_cmsg => |*v| {
                sqe.prep_recvmsg(
                    v.fd,
                    &v.msghdr,
                    v.flags,
                );
            },

            .sendmsg_cmsg => |*v| {
                sqe.prep_sendmsg(
                    v.fd,
                    &v.msghdr,
                    v.flags,
                );
            },

            .send => |*v| switch (v.buffer) {
                .array => |*buf| sqe.prep_send(
                    v.fd,
                    buf.array[0..buf.len],
                    0,
                ),

                .slice => |buf| sqe.prep_send(
                    v.fd,
                    buf,
                    0,
                ),
            },

            .sendmsg => |*v| {
                if (v.buffer) |_| {
                    @panic("TODO: sendmsg with buffer");
                }

                sqe.prep_sendmsg(
                    v.fd,
                    v.msghdr,
                    0,
                );
            },

            .shutdown => |v| sqe.prep_shutdown(
                v.socket,
                switch (v.how) {
                    .both => linux.SHUT.RDWR,
                    .send => linux.SHUT.WR,
                    .recv => linux.SHUT.RD,
                },
            ),

            .timer => |*v| sqe.prep_timeout(
                &v.next,
                0,
                linux.IORING_TIMEOUT_ABS,
            ),

            .timer_remove => |v| sqe.prep_timeout_remove(
                @intFromPtr(v.timer),
                0,
            ),

            .write => |*v| switch (v.buffer) {
                .array => |*buf| sqe.prep_write(
                    v.fd,
                    buf.array[0..buf.len],

                    // offset is a u64 but if the value is -1 then it uses
                    // the offset in the fd.
                    @bitCast(@as(i64, -1)),
                ),

                .slice => |buf| sqe.prep_write(
                    v.fd,
                    buf,

                    // offset is a u64 but if the value is -1 then it uses
                    // the offset in the fd.
                    @bitCast(@as(i64, -1)),
                ),
            },

            .pwrite => |*v| switch (v.buffer) {
                .array => |*buf| sqe.prep_write(
                    v.fd,
                    buf.array[0..buf.len],
                    v.offset,
                ),

                .slice => |buf| sqe.prep_write(
                    v.fd,
                    buf,
                    v.offset,
                ),
            },

            .cancel => |v| sqe.prep_cancel(@intCast(@intFromPtr(v.c)), 0),

            .recv_pool => |*v| {
                // Use recv with null buffer - kernel will select from buffer group
                // Must use prep_rw directly to set buffer addr to 0 (not prep_recv which would deref)
                sqe.prep_rw(.RECV, v.fd, 0, 0, 0);
                sqe.flags |= linux.IOSQE_BUFFER_SELECT;
                sqe.buf_index = v.buffer_group_id;
                if (v.multishot) sqe.ioprio |= linux.IORING_RECV_MULTISHOT;
            },
        }

        // Our sqe user data always points back to the completion.
        // The prep functions above reset the user data so we have to do this
        // here.
        sqe.user_data = @intFromPtr(completion);
    }

    /// Submits a completion cancelation request.
    /// Results in error.NotFound if the completion couldn't be located because
    /// it was already completed or an invalid Completion was provided.
    pub fn cancel(
        self: *Loop,
        c: *Completion,
        c_cancel: *Completion,
        comptime Userdata: type,
        userdata: ?*Userdata,
        comptime cb: *const fn (
            ud: ?*Userdata,
            l: *Loop,
            c: *Completion,
            r: CancelError!void,
        ) CallbackAction,
    ) void {
        c_cancel.* = .{
            .op = .{
                .cancel = .{
                    .c = c,
                },
            },
            .userdata = userdata,
            .callback = (struct {
                fn callback(
                    ud: ?*anyopaque,
                    l_inner: *Loop,
                    c_inner: *Completion,
                    r: Result,
                ) CallbackAction {
                    return @call(.always_inline, cb, .{
                        @as(?*Userdata, if (Userdata == void) null else @ptrCast(@alignCast(ud))),
                        l_inner,
                        c_inner,
                        if (r.cancel) |_| {} else |err| err,
                    });
                }
            }).callback,
        };
        self.add(c_cancel);
    }
};

/// A completion represents a single queued request in the ring.
/// Completions must have stable pointers.
///
/// For the lowest overhead, these can be created manually and queued
/// directly. The API over the individual fields isn't the most user-friendly
/// since it is tune for performance. For user-friendly operations,
/// use the higher-level functions on this structure or the even
/// higher-level abstractions like the Timer struct.
pub const Completion = struct {
    /// Internally set. Kept first so loop bookkeeping (next, flags) shares
    /// cache line 0 with userdata/callback, avoiding a third cache line touch
    /// in Loop.add() which previously occurred because flags landed just past
    /// a 64-byte boundary after the large Operation union.
    next: ?*Completion = null,
    flags: struct {
        state: State = .dead,
        errno: posix.E = .SUCCESS,
    } align(8) = .{},

    /// Userdata and callback for when the completion is finished.
    userdata: ?*anyopaque = null,
    callback: Callback = noopCallback,

    /// Operation to execute. This is only safe to read BEFORE the completion
    /// is queued. After being queued (with "add"), the operation may change.
    op: Operation = .{ .noop = {} },

    const State = enum(u1) {
        /// completion is not part of any loop
        dead = 0,

        /// completion is registered with the loop
        active = 1,
    };

    /// Returns the state of this completion. There are some things to
    /// be caution about when calling this function.
    ///
    /// First, this is only safe to call from the main thread. This cannot
    /// be called from any other thread.
    ///
    /// Second, if you are using default "undefined" completions, this will
    /// NOT return a valid value if you access it. You must zero your
    /// completion using ".{}". You only need to zero the completion once.
    /// Once the completion is in use, it will always be valid.
    ///
    /// Third, if you stop the loop (loop.stop()), the completions registered
    /// with the loop will NOT be reset to a dead state.
    pub fn state(self: Completion) CompletionState {
        return switch (self.flags.state) {
            .dead => .dead,
            .active => .active,
        };
    }

    /// The kernel errno for this CQE, even when the result is error.Unexpected.
    /// A nonnegative result, including EOF, has no errno. Read it in the
    /// callback before reuse: each shot replaces the previous value.
    pub fn resultErrno(self: *const Completion) ?posix.E {
        return if (self.flags.errno == .SUCCESS) null else self.flags.errno;
    }

    /// Invokes the callback for this completion after properly constructing
    /// the Result based on the res code.
    fn invoke(self: *Completion, loop: *Loop, res: i32, cqe_flags: u32) CallbackAction {
        self.flags.errno = if (res < 0) @fromBackingInt(@intCast(-res)) else .SUCCESS;
        const result: Result = switch (self.op) {
            .noop => unreachable,

            .accept => .{
                .accept = if (res >= 0)
                    @intCast(res)
                else switch (self.flags.errno) {
                    .CANCELED => error.Canceled,
                    .AGAIN => error.Again,
                    else => |errno| posix.unexpectedErrno(errno),
                },
            },

            .close => .{
                .close = if (res >= 0) {} else switch (self.flags.errno) {
                    else => |errno| posix.unexpectedErrno(errno),
                },
            },

            .connect => .{
                .connect = if (res >= 0) {} else switch (self.flags.errno) {
                    .CANCELED => error.Canceled,
                    .CONNREFUSED => error.ConnectionRefused,
                    .TIMEDOUT => error.TimedOut,
                    .HOSTUNREACH => error.HostUnreachable,
                    else => |errno| posix.unexpectedErrno(errno),
                },
            },

            .poll => .{
                .poll = if (res >= 0) {} else switch (self.flags.errno) {
                    else => |errno| posix.unexpectedErrno(errno),
                },
            },

            .read => .{
                .read = self.readResult(.read, res),
            },

            .pread => .{
                .pread = self.readResult(.pread, res),
            },

            .recv => .{
                .recv = self.readResult(.recv, res),
            },

            .recvmsg_cmsg => recvmsg_cmsg: {
                const op = &self.op.recvmsg_cmsg;
                const bytes: RecvmsgCmsgError!usize = if (res > 0)
                    @intCast(res)
                else if (res == 0)
                    error.EOF
                else switch (self.flags.errno) {
                    .CANCELED => error.Canceled,
                    .CONNRESET => error.ConnectionResetByPeer,
                    .TIMEDOUT => error.ConnectionTimedOut,
                    .IO => error.InputOutput,
                    .KEYEXPIRED => error.KeyExpired,
                    else => error.Unexpected,
                };
                break :recvmsg_cmsg .{ .recvmsg_cmsg = .{
                    .bytes = bytes,
                    .cmsg_len = if (res >= 0) op.msghdr.controllen else 0,
                    .msg_flags = if (res >= 0) op.msghdr.flags else 0,
                } };
            },

            inline .recvmsg, .recv_pool => |_, op| @unionInit(Result, @tagName(op), .{
                .result = if (res > 0)
                    @intCast(res)
                else if (res == 0)
                    error.EOF
                else switch (self.flags.errno) {
                    .CANCELED => error.Canceled,
                    .CONNRESET => error.ConnectionResetByPeer,
                    .TIMEDOUT => error.ConnectionTimedOut,
                    .NOBUFS => error.NoBuffersAvailable,
                    .IO => error.InputOutput,
                    .KEYEXPIRED => error.KeyExpired,
                    else => error.Unexpected,
                },
                .cqe = .{ .user_data = 0, .res = res, .flags = cqe_flags },
            }),

            .send => .{ .send = self.writeResult(res) },

            .sendmsg_cmsg => sendmsg_cmsg: {
                const op = &self.op.sendmsg_cmsg;
                break :sendmsg_cmsg .{ .sendmsg_cmsg = .{
                    .written = self.writeResult(res),
                    .msg_flags = if (res >= 0) op.msghdr.flags else 0,
                } };
            },

            .sendmsg => .{ .sendmsg = self.writeResult(res) },

            .shutdown => .{
                .shutdown = if (res >= 0) {} else switch (self.flags.errno) {
                    .CANCELED => error.Canceled,
                    .NOTCONN => error.NotConnected,
                    else => |errno| posix.unexpectedErrno(errno),
                },
            },

            .timer => |*op| timer: {
                const e = self.flags.errno;

                // If we have reset set, that means that we were canceled so
                // that we can update our expiration time.
                if (op.reset) |r| {
                    op.next = r;
                    op.reset = null;
                    return .rearm;
                }

                break :timer .{
                    .timer = if (res >= 0) .request else switch (e) {
                        .TIME => .expiration,
                        .CANCELED => .cancel,
                        else => |errno| posix.unexpectedErrno(errno),
                    },
                };
            },

            .timer_remove => .{
                .timer_remove = if (res >= 0) {} else switch (self.flags.errno) {
                    .NOENT => error.NotFound,
                    .BUSY => error.ExpirationInProgress,

                    // Okay, I don't know why this might happen. It appears to
                    // happen when the timer you're attempting to cancel has
                    // already expired, but I can't reproduce this in a unit
                    // test. If this isn't safe to ignore or someone can find
                    // the meaning of this, I'd be curious.
                    .TIME => {},

                    else => |errno| posix.unexpectedErrno(errno),
                },
            },

            inline .write, .pwrite => |_, op| blk: {
                // If a write is interrupted, we retry it automatically.
                if (self.flags.errno == .INTR) return .rearm;
                break :blk @unionInit(Result, @tagName(op), self.writeResult(res));
            },

            .cancel => .{
                .cancel = if (res >= 0) {} else switch (self.flags.errno) {
                    .NOENT => error.NotFound,
                    .ALREADY => error.ExpirationInProgress,
                    else => |errno| posix.unexpectedErrno(errno),
                },
            },
        };

        return self.callback(self.userdata, loop, self, result);
    }

    // Unmapped I/O failures are available through resultErrno(). Do not
    // dump a debug stack trace for a network error that callers can handle.
    fn readResult(self: *const Completion, comptime op: OperationType, res: i32) ReadError!usize {
        if (res > 0) {
            return @intCast(res);
        }

        if (res == 0) {
            const active = @field(self.op, @tagName(op));
            if (!@hasField(@TypeOf(active), "buffer")) return ReadError.EOF;

            // If we receieve a zero byte read, it is an EOF _unless_
            // the requestesd buffer size was zero (weird).
            return switch (active.buffer) {
                .slice => |b| if (b.len == 0) 0 else ReadError.EOF,
                .array => ReadError.EOF,
            };
        }

        return switch (self.flags.errno) {
            .CANCELED => error.Canceled,
            .CONNRESET => error.ConnectionResetByPeer,
            .TIMEDOUT => error.ConnectionTimedOut,
            else => error.Unexpected,
        };
    }

    fn writeResult(self: *const Completion, res: i32) WriteError!usize {
        return switch (self.flags.errno) {
            .SUCCESS => @intCast(res),
            .CANCELED => error.Canceled,
            .PIPE => error.BrokenPipe,
            .CONNRESET => error.ConnectionResetByPeer,
            .TIMEDOUT => error.ConnectionTimedOut,
            else => error.Unexpected,
        };
    }
};

pub const OperationType = enum {
    /// Do nothing. This operation will not be queued and will never
    /// have its callback fired. This is NOT equivalent to the io_uring
    /// "nop" operation.
    noop,

    /// Accept a connection on a socket.
    accept,

    /// Close a file descriptor.
    close,

    /// Initiate a connection on a socket.
    connect,

    /// Poll a fd. Only oneshot mode is supported today.
    poll,

    /// Read
    read,

    /// PRead
    pread,

    /// Receive a message from a socket.
    recv,

    /// Send a message on a socket.
    send,

    /// Send a message on a socket using sendmsg (i.e. UDP).
    sendmsg,

    /// Receive a message on a socket using recvmsg.
    /// Supports optional provided buffer pool for payload and cmsg passthrough.
    recvmsg,

    /// Shutdown all or part of a full-duplex connection.
    shutdown,

    /// PWrite
    pwrite,

    /// Write
    write,

    /// A oneshot or repeating timer. For io_uring, this is implemented
    /// using the timeout mechanism.
    timer,

    /// Cancel an existing timer.
    timer_remove,

    /// Cancel an existing operation.
    cancel,

    /// Receive with provided buffer pool (kernel 6.0+).
    recv_pool,

    /// Receive a message on a socket using recvmsg with caller-supplied
    /// payload and ancillary (cmsg) buffers. The msghdr and iovec storage
    /// live inline in the Operation; the buffers themselves are caller-owned.
    recvmsg_cmsg,

    /// Send a message on a socket using sendmsg with caller-supplied
    /// payload and ancillary (cmsg) buffers. Symmetric to recvmsg_cmsg;
    /// msghdr_const + iovec_const storage live inline in the Operation.
    sendmsg_cmsg,
};

/// The result type based on the operation type. For a callback, the
/// result tag will ALWAYS match the operation tag.
pub const Result = union(OperationType) {
    noop: void,
    accept: AcceptError!posix.socket_t,
    close: CloseError!void,
    connect: ConnectError!void,
    poll: PollError!void,
    read: ReadError!usize,
    pread: ReadError!usize,
    recv: ReadError!usize,
    send: WriteError!usize,
    sendmsg: WriteError!usize,
    recvmsg: RecvPoolResult,
    shutdown: ShutdownError!void,
    pwrite: WriteError!usize,
    write: WriteError!usize,
    timer: TimerError!TimerTrigger,
    timer_remove: TimerRemoveError!void,
    cancel: CancelError!void,
    recv_pool: RecvPoolResult,
    recvmsg_cmsg: RecvmsgCmsgResult,
    sendmsg_cmsg: SendmsgCmsgResult,
};

/// All the supported operations of this event loop. These are always
/// backend-specific and therefore the structure and types change depending
/// on the underlying system in use. The high level operations are
/// done by initializing the request handles.
/// How to shut down a socket. Replaces `std.posix.ShutdownHow`, removed in
/// Zig 0.16; mapped to `linux.SHUT` constants at prep time.
pub const ShutdownHow = enum { recv, send, both };

pub const Operation = union(OperationType) {
    noop: void,

    accept: struct {
        socket: posix.socket_t,
        addr: posix.sockaddr = undefined,
        addr_size: posix.socklen_t = @sizeOf(posix.sockaddr),
        flags: u32 = posix.SOCK.CLOEXEC,
        /// Enable multishot mode. When enabled, the completion will fire
        /// for each incoming connection without needing to be rearmed.
        /// Requires kernel 5.19+.
        multishot: bool = false,
    },

    close: struct {
        fd: posix.fd_t,
    },

    connect: struct {
        socket: posix.socket_t,
        addr: posix.sockaddr.in,
    },

    poll: struct {
        fd: posix.fd_t,
        events: u32 = posix.POLL.IN,
        /// Enable multishot mode. When enabled, the completion will fire
        /// multiple times without needing to be rearmed. The callback should
        /// return .disarm when it no longer wants to receive events.
        /// Requires kernel 5.13+.
        multishot: bool = false,
    },

    read: struct {
        fd: posix.fd_t,
        buffer: ReadBuffer,
    },

    pread: struct {
        fd: posix.fd_t,
        buffer: ReadBuffer,
        offset: u64,
    },

    recv: struct {
        fd: posix.fd_t,
        buffer: ReadBuffer,
        /// Enable multishot mode. When enabled, the completion will fire
        /// multiple times as data arrives without needing to be rearmed.
        /// Note: Multishot recv works best with provided buffer pools.
        /// Requires kernel 6.0+.
        multishot: bool = false,
    },

    send: struct {
        fd: posix.fd_t,
        buffer: WriteBuffer,
    },

    sendmsg: struct {
        fd: posix.fd_t,
        msghdr: *posix.msghdr_const,

        /// Optionally, a write buffer can be specified and the given
        /// msghdr will be populated with information about this buffer.
        buffer: ?WriteBuffer = null,

        /// Do not use this, it is only used internally.
        iov: [1]posix.iovec_const = undefined,
    },

    recvmsg: struct {
        fd: posix.fd_t,
        msghdr: *posix.msghdr,
        /// When non-null, use provided buffer pool (IOSQE_BUFFER_SELECT).
        /// The kernel selects a buffer from the pool for the payload iovec;
        /// the msghdr control buffer remains caller-owned (for cmsg passthrough).
        buffer_group_id: u16 = 0,
        pool: ?*anyopaque = null,
    },

    shutdown: struct {
        socket: posix.socket_t,
        how: ShutdownHow = .both,
    },

    pwrite: struct {
        fd: posix.fd_t,
        buffer: WriteBuffer,
        offset: u64,
    },

    write: struct {
        fd: posix.fd_t,
        buffer: WriteBuffer,
    },

    timer: struct {
        next: linux.kernel_timespec,

        /// Only used internally. If this is non-null and timer is
        /// CANCELLED, then the timer is rearmed automatically with this
        /// as the next time. The callback will not be called on the
        /// cancellation.
        reset: ?linux.kernel_timespec = null,
    },

    timer_remove: struct {
        timer: *Completion,
    },

    cancel: struct {
        c: *Completion,
    },

    recv_pool: struct {
        fd: posix.fd_t,
        buffer_group_id: u16,
        /// Opaque pointer to the BufferPool for buffer retrieval in callback
        pool: *anyopaque,
        /// Enable multishot mode. When enabled, the completion will fire
        /// multiple times as data arrives without needing to be rearmed.
        /// Requires kernel 6.0+.
        multishot: bool = false,
    },

    recvmsg_cmsg: struct {
        fd: posix.fd_t,
        flags: u32 = 0,
        /// Inline storage referenced by the io_uring SQE. Both must outlive
        /// the in-flight operation, which they do because the enclosing
        /// Completion outlives it.
        msghdr: posix.msghdr = undefined,
        iov: [1]posix.iovec = undefined,
    },

    sendmsg_cmsg: struct {
        fd: posix.fd_t,
        flags: u32 = 0,
        /// Inline storage referenced by the io_uring SQE. Both must outlive
        /// the in-flight operation, which they do because the enclosing
        /// Completion outlives it.
        msghdr: posix.msghdr_const = undefined,
        iov: [1]posix.iovec_const = undefined,
    },
};

/// ReadBuffer are the various options for reading.
pub const ReadBuffer = union(enum) {
    /// Read into this slice.
    slice: []u8,

    /// Read into this array, just set this to undefined and it will
    /// be populated up to the size of the array. This is an option because
    /// the other union members force a specific size anyways so this lets us
    /// use the other size in the union to support small reads without worrying
    /// about buffer allocation.
    ///
    /// To know the size read you have to use the return value of the
    /// read operations (i.e. recv).
    ///
    /// Note that the union at the time of this writing could accomodate a
    /// much larger fixed size array here but we want to retain flexiblity
    /// for future fields.
    array: [32]u8,

    // TODO: future will have vectors
};

/// WriteBuffer are the various options for writing.
pub const WriteBuffer = union(enum) {
    /// Write from this buffer.
    slice: []const u8,

    /// Write from this array. See ReadBuffer.array for why we support this.
    array: struct {
        array: [32]u8,
        len: usize,
    },

    // TODO: future will have vectors
};

pub const AcceptError = error{
    Canceled,
    Again,
    Unexpected,
};

pub const CancelError = error{
    NotFound,
    ExpirationInProgress,
    Unexpected,
};

pub const CloseError = error{
    Canceled,
    Unexpected,
};

pub const ConnectError = error{
    Canceled,
    Unexpected,
    ConnectionRefused,
    HostUnreachable,
    TimedOut,
};

pub const PollError = error{
    Canceled,
    Unexpected,
};

pub const ReadError = error{
    EOF,
    Canceled,
    Unexpected,
    ConnectionResetByPeer,
    ConnectionTimedOut,
};

pub const ShutdownError = error{
    Canceled,
    NotConnected,
    Unexpected,
};

pub const WriteError = error{
    Canceled,
    BrokenPipe,
    ConnectionResetByPeer,
    ConnectionTimedOut,
    Unexpected,
};

pub const TimerError = error{
    Unexpected,
};

pub const TimerRemoveError = error{
    NotFound,
    ExpirationInProgress,
    Unexpected,
};

pub const TimerTrigger = enum {
    /// Timer completed due to linked request completing in time.
    request,

    /// Timer expired.
    expiration,

    /// Timer was canceled.
    cancel,
};

pub const RecvPoolError = error{
    EOF,
    Canceled,
    NoBuffersAvailable,
    ConnectionResetByPeer,
    ConnectionTimedOut,
    InputOutput,
    KeyExpired,
    Unexpected,
};

pub const RecvPoolResult = struct {
    result: RecvPoolError!usize,
    cqe: linux.io_uring_cqe,
};

/// Result of a recvmsg_cmsg operation. `bytes` is the payload byte count,
/// `cmsg_len` is the number of ancillary bytes written into the caller's
/// cmsg buffer, and `msg_flags` reflects msghdr.flags after the call
/// (e.g. MSG_CTRUNC indicates the cmsg buffer was too small).
pub const RecvmsgCmsgError = error{
    EOF,
    Canceled,
    ConnectionResetByPeer,
    ConnectionTimedOut,
    InputOutput,
    /// kTLS: a non-application-data record (alert, handshake, key update)
    /// was received. The control message in the caller's cmsg buffer
    /// identifies the record type via TLS_GET_RECORD_TYPE.
    KeyExpired,
    Unexpected,
};

pub const RecvmsgCmsgResult = struct {
    bytes: RecvmsgCmsgError!usize,
    cmsg_len: usize,
    msg_flags: u32,
};

/// Result of a sendmsg_cmsg operation. `written` is the payload byte count
/// reported by sendmsg(2); `msg_flags` reflects msghdr.flags after the call.
pub const SendmsgCmsgResult = struct {
    written: WriteError!usize,
    msg_flags: u32,
};

const CmsgHeader = extern struct {
    len: usize,
    level: c_int,
    kind: c_int,
};

fn cmsgAlign(len: usize) usize {
    return std.mem.alignForward(usize, len, @sizeOf(usize));
}

fn cmsgSpace(comptime T: type) usize {
    return cmsgAlign(@sizeOf(CmsgHeader)) + cmsgAlign(@sizeOf(T));
}

fn cmsgData(header: *CmsgHeader) [*]u8 {
    const bytes: [*]u8 = @ptrCast(header);
    return bytes + cmsgAlign(@sizeOf(CmsgHeader));
}

// --- Test helpers: raw socket ops. The std.posix mid-level wrappers
// (socket/bind/listen/connect/close) were removed in Zig 0.16, so decode
// errno ourselves at the raw linux layer.

fn testSa(port: u16) posix.sockaddr.in {
    return .{
        .port = std.mem.nativeToBig(u16, port),
        .addr = std.mem.nativeToBig(u32, 0x7f000001), // 127.0.0.1
    };
}

fn testSocket(extra_flags: u32) !posix.fd_t {
    const rc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC | extra_flags, 0);
    return switch (linux.errno(rc)) {
        .SUCCESS => @intCast(rc),
        else => |e| posix.unexpectedErrno(e),
    };
}

fn testBindListen(fd: posix.fd_t, port: u16, backlog: u31) !void {
    try posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.REUSEADDR, &std.mem.toBytes(@as(c_int, 1)));
    const sa = testSa(port);
    switch (linux.errno(linux.bind(fd, @ptrCast(&sa), @sizeOf(posix.sockaddr.in)))) {
        .SUCCESS => {},
        else => |e| return posix.unexpectedErrno(e),
    }
    switch (linux.errno(linux.listen(fd, backlog))) {
        .SUCCESS => {},
        else => |e| return posix.unexpectedErrno(e),
    }
}

/// Non-blocking connect; EINPROGRESS is the expected success case.
fn testConnect(fd: posix.fd_t, port: u16) !void {
    const sa = testSa(port);
    switch (linux.errno(linux.connect(fd, @ptrCast(&sa), @sizeOf(posix.sockaddr.in)))) {
        .SUCCESS, .INPROGRESS => {},
        else => |e| return posix.unexpectedErrno(e),
    }
}

test "io_uring: recvmsg_cmsg receives SCM_RIGHTS" {
    const testing = std.testing;
    if (builtin.os.tag != .linux) return;

    var sockets: [2]posix.fd_t = undefined;
    switch (linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &sockets))) {
        .SUCCESS => {},
        else => |errno| return posix.unexpectedErrno(errno),
    }
    defer _ = linux.close(sockets[0]);
    defer _ = linux.close(sockets[1]);

    var loop = try Loop.init(.{});
    defer loop.deinit();

    const payload = "x";
    var send_iov = [_]posix.iovec_const{.{ .base = payload.ptr, .len = payload.len }};
    var control: [cmsgSpace(posix.fd_t)]u8 align(@sizeOf(usize)) = @splat(0);
    const header: *CmsgHeader = @ptrCast(&control);
    header.* = .{
        .len = @sizeOf(CmsgHeader) + @sizeOf(posix.fd_t),
        .level = linux.SOL.SOCKET,
        .kind = 0x01, // SCM_RIGHTS.
    };
    const passed_fd: *posix.fd_t = @ptrCast(@alignCast(cmsgData(header)));
    passed_fd.* = sockets[0];
    const send_msg: posix.msghdr_const = .{
        .name = null,
        .namelen = 0,
        .iov = &send_iov,
        .iovlen = send_iov.len,
        .control = &control,
        .controllen = control.len,
        .flags = 0,
    };
    const sent_rc = linux.sendmsg(sockets[1], @ptrCast(&send_msg), 0);
    const sent = switch (linux.errno(sent_rc)) {
        .SUCCESS => sent_rc,
        else => |e| return posix.unexpectedErrno(e),
    };
    try testing.expectEqual(payload.len, sent);

    const State = struct {
        bytes: usize = 0,
        cmsg_len: usize = 0,
        err: ?anyerror = null,
    };
    var state: State = .{};
    var recv_buf: [8]u8 = undefined;
    var recv_control: [cmsgSpace(posix.fd_t)]u8 align(@sizeOf(usize)) = @splat(0);
    var completion: Completion = .{
        .op = .{ .recvmsg_cmsg = .{ .fd = sockets[0] } },
        .userdata = &state,
        .callback = (struct {
            fn callback(
                userdata: ?*anyopaque,
                _: *Loop,
                _: *Completion,
                result: Result,
            ) CallbackAction {
                const state_inner: *State = @ptrCast(@alignCast(userdata.?));
                if (result.recvmsg_cmsg.bytes) |bytes| {
                    state_inner.bytes = bytes;
                } else |err| {
                    state_inner.err = err;
                }
                state_inner.cmsg_len = result.recvmsg_cmsg.cmsg_len;
                return .disarm;
            }
        }).callback,
    };
    completion.op.recvmsg_cmsg.iov[0] = .{ .base = &recv_buf, .len = recv_buf.len };
    completion.op.recvmsg_cmsg.msghdr = std.mem.zeroes(posix.msghdr);
    completion.op.recvmsg_cmsg.msghdr.iov = &completion.op.recvmsg_cmsg.iov;
    completion.op.recvmsg_cmsg.msghdr.iovlen = 1;
    completion.op.recvmsg_cmsg.msghdr.control = &recv_control;
    completion.op.recvmsg_cmsg.msghdr.controllen = recv_control.len;

    loop.add(&completion);
    try loop.run(.until_done);

    try testing.expect(state.err == null);
    try testing.expectEqual(payload.len, state.bytes);
    try testing.expectEqualSlices(u8, payload, recv_buf[0..state.bytes]);
    try testing.expect(state.cmsg_len >= @sizeOf(CmsgHeader) + @sizeOf(posix.fd_t));

    const recv_header: *CmsgHeader = @ptrCast(&recv_control);
    try testing.expectEqual(@as(c_int, linux.SOL.SOCKET), recv_header.level);
    try testing.expectEqual(@as(c_int, 0x01), recv_header.kind);
    const recv_fd: *posix.fd_t = @ptrCast(@alignCast(cmsgData(recv_header)));
    defer _ = linux.close(recv_fd.*);
    try testing.expect(recv_fd.* >= 0);
}

comptime {
    // Keep the result errno inside the space reserved for loop bookkeeping.
    assert(@sizeOf(Completion) == 128);
}

test "io_uring: socket completions distinguish a timeout from a reset" {
    const testing = std.testing;
    const capture = struct {
        fn callback(ud: ?*anyopaque, _: *Loop, _: *Completion, result: Result) CallbackAction {
            const out: *Result = @ptrCast(@alignCast(ud.?));
            out.* = result;
            return .disarm;
        }
    };
    var loop: Loop = undefined;
    var result: Result = undefined;
    var c: Completion = .{ .userdata = &result, .callback = capture.callback };
    const ops = [_]OperationType{
        .read,  .pread,  .recv, .recv_pool, .recvmsg,      .recvmsg_cmsg,
        .write, .pwrite, .send, .sendmsg,   .sendmsg_cmsg,
    };
    inline for (ops) |op| {
        // A failed CQE needs no submission buffers or ancillary data.
        c.op = @unionInit(Operation, @tagName(op), undefined);
        for ([_]posix.E{ .TIMEDOUT, .CONNRESET, .HOSTUNREACH }) |errno| {
            _ = c.invoke(&loop, -@as(i32, @backingInt(errno)), 0);
            try testing.expectEqual(errno, c.resultErrno());
            const expected = switch (errno) {
                .TIMEDOUT => error.ConnectionTimedOut,
                .CONNRESET => error.ConnectionResetByPeer,
                .HOSTUNREACH => error.Unexpected,
                else => unreachable,
            };
            switch (result) {
                .read, .pread, .recv => |r| try testing.expectError(expected, r),
                .recv_pool, .recvmsg => |r| try testing.expectError(expected, r.result),
                .recvmsg_cmsg => |r| try testing.expectError(expected, r.bytes),
                .write, .pwrite, .send, .sendmsg => |r| try testing.expectError(expected, r),
                .sendmsg_cmsg => |r| try testing.expectError(expected, r.written),
                else => unreachable,
            }
        }
    }
}

test "io_uring: completion clears errno on success and EOF" {
    const testing = std.testing;
    var loop: Loop = undefined;
    var buf: [1]u8 = undefined;
    var c: Completion = .{ .op = .{ .recv = .{ .fd = -1, .buffer = .{ .slice = &buf } } } };
    try testing.expectEqual(null, c.resultErrno());
    _ = c.invoke(&loop, -@as(i32, @backingInt(posix.E.HOSTUNREACH)), 0);
    try testing.expectEqual(posix.E.HOSTUNREACH, c.resultErrno());
    _ = c.invoke(&loop, 1, 0);
    try testing.expectEqual(null, c.resultErrno());
    _ = c.invoke(&loop, -@as(i32, @backingInt(posix.E.CANCELED)), 0);
    try testing.expectEqual(posix.E.CANCELED, c.resultErrno());
    _ = c.invoke(&loop, 0, 0);
    try testing.expectEqual(null, c.resultErrno());
}

test "io_uring: available" {
    try std.testing.expect(available());
}

test "io_uring: overflow entries count" {
    const testing = std.testing;

    {
        var loop = try Loop.init(.{});
        defer loop.deinit();
    }

    {
        try testing.expectError(error.TooManyEntries, Loop.init(.{
            .entries = std.math.pow(u14, 2, 13),
        }));
    }
}

test "io_uring: default completion" {
    const testing = std.testing;

    var loop = try Loop.init(.{});
    defer loop.deinit();

    // Due to implementation details, we need to have an ongoing completion to test that the noop operation works properly
    var timer_called = false;
    var c1: Completion = undefined;
    loop.timer(&c1, 1, &timer_called, (struct {
        fn callback(ud: ?*anyopaque, l: *Loop, _: *Completion, r: Result) CallbackAction {
            _ = l;
            _ = r;
            const b = @as(*bool, @ptrCast(ud.?));
            b.* = true;
            return .disarm;
        }
    }).callback);

    var c: Completion = .{};
    loop.add(&c);

    // Tick
    try loop.run(.until_done);

    // Completion should have been called and be dead.
    try testing.expect(c.state() == .dead);
    try testing.expect(timer_called);
}

test "io_uring: timerfd" {
    const testing = std.testing;

    var loop = try Loop.init(.{});
    defer loop.deinit();

    // We'll try with a simple timerfd
    const Timerfd = @import("../linux/timerfd.zig").Timerfd;
    var t = try Timerfd.init(.MONOTONIC, .{});
    defer t.deinit();
    try t.set(.{}, &.{ .value = .{ .nanoseconds = 1 } }, null);

    // Add the timer
    var called = false;
    var c: Completion = .{
        .op = .{
            // Note: we should be able to use `read` here but on
            // Kernel 6.15.4 there is a bug that prevents the read
            // from ever firing with io_uring. I don't know why. I changed
            // this to a poll so tests pass, which should also be fine!
            .poll = .{
                .fd = t.fd,
            },
        },

        .userdata = &called,
        .callback = (struct {
            fn callback(
                ud: ?*anyopaque,
                l: *Loop,
                c: *Completion,
                r: Result,
            ) CallbackAction {
                _ = c;
                _ = r;
                _ = l;
                const b = @as(*bool, @ptrCast(ud.?));
                b.* = true;
                return .disarm;
            }
        }).callback,
    };
    loop.add(&c);

    // Verify states
    try testing.expect(c.state() == .active);

    // Tick
    try loop.run(.until_done);
    try testing.expect(called);
    try testing.expect(c.state() == .dead);
}

test "io_uring: timer" {
    const testing = std.testing;

    var loop = try Loop.init(.{});
    defer loop.deinit();

    // Add the timer
    var called = false;
    var c1: Completion = undefined;
    loop.timer(&c1, 1, &called, (struct {
        fn callback(ud: ?*anyopaque, l: *Loop, _: *Completion, r: Result) CallbackAction {
            _ = l;
            _ = r;
            const b = @as(*bool, @ptrCast(ud.?));
            b.* = true;
            return .disarm;
        }
    }).callback);

    // Add another timer
    var called2 = false;
    var c2: Completion = undefined;
    loop.timer(&c2, 100_000, &called2, (struct {
        fn callback(ud: ?*anyopaque, l: *Loop, _: *Completion, r: Result) CallbackAction {
            _ = l;
            _ = r;
            const b = @as(*bool, @ptrCast(ud.?));
            b.* = true;
            return .disarm;
        }
    }).callback);

    // State checking
    try testing.expect(c1.state() == .active);
    try testing.expect(c2.state() == .active);

    // Tick
    while (!called) try loop.run(.no_wait);
    try testing.expect(called);
    try testing.expect(!called2);

    // State checking
    try testing.expect(c1.state() == .dead);
    try testing.expect(c2.state() == .active);
}

test "io_uring: timer reset" {
    const testing = std.testing;

    var loop = try Loop.init(.{});
    defer loop.deinit();

    const cb: Callback = (struct {
        fn callback(
            ud: ?*anyopaque,
            l: *Loop,
            _: *Completion,
            r: Result,
        ) CallbackAction {
            _ = l;
            const v = @as(*?TimerTrigger, @ptrCast(ud.?));
            v.* = r.timer catch unreachable;
            return .disarm;
        }
    }).callback;

    // Add the timer
    var trigger: ?TimerTrigger = null;
    var c1: Completion = undefined;
    loop.timer(&c1, 100_000, &trigger, cb);

    // We know timer won't be called from the timer test previously.
    try loop.run(.no_wait);
    try testing.expect(trigger == null);

    // Reset the timer
    var c_cancel: Completion = .{};
    loop.timer_reset(&c1, &c_cancel, 1, &trigger, cb);
    try testing.expect(c1.state() == .active);
    try testing.expect(c_cancel.state() == .active);

    // Run
    try loop.run(.until_done);
    try testing.expect(trigger.? == .expiration);
    try testing.expect(c1.state() == .dead);
    try testing.expect(c_cancel.state() == .dead);
}

test "io_uring: stop" {
    const testing = std.testing;

    var loop = try Loop.init(.{});
    defer loop.deinit();

    // Add the timer
    var called = false;
    var c1: Completion = undefined;
    loop.timer(&c1, 1_000_000, &called, (struct {
        fn callback(ud: ?*anyopaque, l: *Loop, _: *Completion, r: Result) CallbackAction {
            _ = l;
            _ = r;
            const b = @as(*bool, @ptrCast(ud.?));
            b.* = true;
            return .disarm;
        }
    }).callback);

    // Tick
    try loop.run(.no_wait);
    try testing.expect(!called);

    // Stop
    loop.stop();
    try loop.run(.until_done);
    try testing.expect(!called);
}

test "io_uring: loop time" {
    const testing = std.testing;

    var loop = try Loop.init(.{});
    defer loop.deinit();

    // should never init zero
    const now = loop.now();
    try testing.expect(now > 0);

    // should update on a loop tick
    while (now == loop.now()) try loop.run(.no_wait);
}

test "io_uring: timer remove" {
    const testing = std.testing;

    var loop = try Loop.init(.{});
    defer loop.deinit();

    // Add the timer
    var trigger: ?TimerTrigger = null;
    var c1: Completion = undefined;
    loop.timer(&c1, 100_000, &trigger, (struct {
        fn callback(ud: ?*anyopaque, l: *Loop, _: *Completion, r: Result) CallbackAction {
            _ = l;
            const b = @as(*?TimerTrigger, @ptrCast(ud.?));
            b.* = r.timer catch unreachable;
            return .disarm;
        }
    }).callback);

    // Remove it
    var c_remove: Completion = .{
        .op = .{
            .timer_remove = .{
                .timer = &c1,
            },
        },

        .userdata = null,
        .callback = (struct {
            fn callback(ud: ?*anyopaque, l: *Loop, c: *Completion, r: Result) CallbackAction {
                _ = l;
                _ = c;
                _ = ud;
                _ = r.timer_remove catch unreachable;
                return .disarm;
            }
        }).callback,
    };
    loop.add(&c_remove);

    // Tick
    try loop.run(.until_done);
    try testing.expect(trigger.? == .cancel);
}

test "io_uring: socket accept/connect/send/recv/close" {
    const os = posix;
    const testing = std.testing;

    var loop = try Loop.init(.{});
    defer loop.deinit();

    // Create a TCP server socket
    const kernel_backlog = 1;
    var ln = try testSocket(0);
    errdefer _ = linux.close(ln);
    try testBindListen(ln, 3131, kernel_backlog);

    // Create a TCP client socket
    var client_conn = try testSocket(0);
    errdefer _ = linux.close(client_conn);

    // Accept
    var server_conn: os.socket_t = 0;
    var c_accept: Completion = .{
        .op = .{
            .accept = .{
                .socket = ln,
            },
        },

        .userdata = &server_conn,
        .callback = (struct {
            fn callback(ud: ?*anyopaque, l: *Loop, c: *Completion, r: Result) CallbackAction {
                _ = l;
                _ = c;
                const conn = @as(*os.socket_t, @ptrCast(@alignCast(ud.?)));
                conn.* = r.accept catch unreachable;
                return .disarm;
            }
        }).callback,
    };
    loop.add(&c_accept);

    // Connect
    var connected = false;
    var c_connect: Completion = .{
        .op = .{
            .connect = .{
                .socket = client_conn,
                .addr = testSa(3131),
            },
        },

        .userdata = &connected,
        .callback = (struct {
            fn callback(ud: ?*anyopaque, l: *Loop, c: *Completion, r: Result) CallbackAction {
                _ = l;
                _ = c;
                _ = r.connect catch unreachable;
                const b = @as(*bool, @ptrCast(ud.?));
                b.* = true;
                return .disarm;
            }
        }).callback,
    };
    loop.add(&c_connect);

    // Wait for the connection to be established
    try loop.run(.until_done);
    try testing.expect(server_conn > 0);
    try testing.expect(connected);

    // Send
    var c_send: Completion = .{
        .op = .{
            .send = .{
                .fd = client_conn,
                .buffer = .{ .slice = &[_]u8{ 1, 1, 2, 3, 5, 8, 13 } },
            },
        },

        .callback = (struct {
            fn callback(ud: ?*anyopaque, l: *Loop, c: *Completion, r: Result) CallbackAction {
                _ = l;
                _ = c;
                _ = r.send catch unreachable;
                _ = ud;
                return .disarm;
            }
        }).callback,
    };
    loop.add(&c_send);

    // Receive
    var recv_buf: [128]u8 = undefined;
    var recv_len: usize = 0;
    var c_recv: Completion = .{
        .op = .{
            .recv = .{
                .fd = server_conn,
                .buffer = .{ .slice = &recv_buf },
            },
        },

        .userdata = &recv_len,
        .callback = (struct {
            fn callback(ud: ?*anyopaque, l: *Loop, c: *Completion, r: Result) CallbackAction {
                _ = l;
                _ = c;
                const ptr = @as(*usize, @ptrCast(@alignCast(ud.?)));
                ptr.* = r.recv catch unreachable;
                return .disarm;
            }
        }).callback,
    };
    loop.add(&c_recv);

    // Wait for the send/receive
    try loop.run(.until_done);
    try testing.expectEqualSlices(u8, c_send.op.send.buffer.slice, recv_buf[0..recv_len]);

    // Shutdown
    var shutdown = false;
    var c_client_shutdown: Completion = .{
        .op = .{
            .shutdown = .{
                .socket = client_conn,
            },
        },

        .userdata = &shutdown,
        .callback = (struct {
            fn callback(ud: ?*anyopaque, l: *Loop, c: *Completion, r: Result) CallbackAction {
                _ = l;
                _ = c;
                _ = r.shutdown catch unreachable;
                const ptr = @as(*bool, @ptrCast(@alignCast(ud.?)));
                ptr.* = true;
                return .disarm;
            }
        }).callback,
    };
    loop.add(&c_client_shutdown);
    try loop.run(.until_done);
    try testing.expect(shutdown);

    // Read should be EOF
    var eof: ?bool = null;
    c_recv = .{
        .op = .{
            .recv = .{
                .fd = server_conn,
                .buffer = .{ .slice = &recv_buf },
            },
        },

        .userdata = &eof,
        .callback = (struct {
            fn callback(ud: ?*anyopaque, l: *Loop, c: *Completion, r: Result) CallbackAction {
                _ = l;
                _ = c;
                const ptr = @as(*?bool, @ptrCast(@alignCast(ud.?)));
                ptr.* = if (r.recv) |_| false else |err| switch (err) {
                    error.EOF => true,
                    else => false,
                };
                return .disarm;
            }
        }).callback,
    };
    loop.add(&c_recv);

    try loop.run(.until_done);
    try testing.expect(eof.? == true);

    // Close
    var c_client_close: Completion = .{
        .op = .{
            .close = .{
                .fd = client_conn,
            },
        },

        .userdata = &client_conn,
        .callback = (struct {
            fn callback(ud: ?*anyopaque, l: *Loop, c: *Completion, r: Result) CallbackAction {
                _ = l;
                _ = c;
                _ = r.close catch unreachable;
                const ptr = @as(*os.socket_t, @ptrCast(@alignCast(ud.?)));
                ptr.* = 0;
                return .disarm;
            }
        }).callback,
    };
    loop.add(&c_client_close);

    var c_server_close: Completion = .{
        .op = .{
            .close = .{
                .fd = ln,
            },
        },

        .userdata = &ln,
        .callback = (struct {
            fn callback(ud: ?*anyopaque, l: *Loop, c: *Completion, r: Result) CallbackAction {
                _ = l;
                _ = c;
                _ = r.close catch unreachable;
                const ptr = @as(*os.socket_t, @ptrCast(@alignCast(ud.?)));
                ptr.* = 0;
                return .disarm;
            }
        }).callback,
    };
    loop.add(&c_server_close);

    // Wait for the sockets to close
    try loop.run(.until_done);
    try testing.expect(ln == 0);
    try testing.expect(client_conn == 0);
}

test "io_uring: multishot accept" {
    const os = posix;
    const testing = std.testing;

    var loop = try Loop.init(.{});
    defer loop.deinit();

    // Create a TCP server socket
    const ln = try testSocket(0);
    defer _ = linux.close(ln);
    try testBindListen(ln, 3139, 8);

    // Track accepted connections
    const State = struct {
        accept_count: usize = 0,
        connections: [3]os.socket_t = .{ 0, 0, 0 },
    };
    var state = State{};

    // Multishot accept completion
    var c_accept: Completion = .{
        .op = .{
            .accept = .{
                .socket = ln,
                .multishot = true,
            },
        },
        .userdata = &state,
        .callback = (struct {
            fn callback(ud: ?*anyopaque, l: *Loop, c: *Completion, r: Result) CallbackAction {
                _ = l;
                _ = c;
                const s = @as(*State, @ptrCast(@alignCast(ud.?)));
                const conn = r.accept catch unreachable;
                if (s.accept_count < 3) {
                    s.connections[s.accept_count] = conn;
                }
                s.accept_count += 1;
                // Stop after 3 accepts
                return if (s.accept_count >= 3) .disarm else .rearm;
            }
        }).callback,
    };
    loop.add(&c_accept);

    // Create 3 client connections
    var clients: [3]os.socket_t = undefined;
    for (&clients) |*client| {
        client.* = try testSocket(linux.SOCK.NONBLOCK);
        try testConnect(client.*, 3139);
    }
    defer {
        for (clients) |client| _ = linux.close(client);
    }

    // Run until all accepts complete
    try loop.run(.until_done);

    // Verify we got 3 connections from a single multishot accept
    try testing.expectEqual(@as(usize, 3), state.accept_count);
    for (state.connections) |conn| {
        try testing.expect(conn > 0);
        _ = linux.close(conn);
    }
}

test "io_uring: multishot poll" {
    const os = posix;
    const testing = std.testing;

    var loop = try Loop.init(.{});
    defer loop.deinit();

    // Create a pipe for testing poll
    var pipe: [2]os.fd_t = undefined;
    switch (linux.errno(linux.pipe2(&pipe, .{ .NONBLOCK = true }))) {
        .SUCCESS => {},
        else => |e| return posix.unexpectedErrno(e),
    }
    defer _ = linux.close(pipe[0]);
    defer _ = linux.close(pipe[1]);

    const State = struct {
        poll_count: usize = 0,
    };
    var state = State{};

    // Multishot poll completion
    var c_poll: Completion = .{
        .op = .{
            .poll = .{
                .fd = pipe[0],
                .events = os.POLL.IN,
                .multishot = true,
            },
        },
        .userdata = &state,
        .callback = (struct {
            fn callback(ud: ?*anyopaque, l: *Loop, c: *Completion, r: Result) CallbackAction {
                _ = l;
                _ = c;
                _ = r.poll catch unreachable;
                const s = @as(*State, @ptrCast(@alignCast(ud.?)));
                s.poll_count += 1;
                // Stop after 3 polls
                return if (s.poll_count >= 3) .disarm else .rearm;
            }
        }).callback,
    };
    loop.add(&c_poll);

    // Write data multiple times to trigger poll events
    for (0..3) |_| {
        switch (linux.errno(linux.write(pipe[1], "x", 1))) {
            .SUCCESS => {},
            else => |e| return posix.unexpectedErrno(e),
        }
        try loop.run(.once);
        // Read to reset the poll state
        var buf: [1]u8 = undefined;
        _ = os.read(pipe[0], &buf) catch {};
    }

    // Verify poll fired multiple times
    try testing.expectEqual(@as(usize, 3), state.poll_count);
}

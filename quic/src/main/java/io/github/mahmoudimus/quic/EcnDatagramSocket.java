package io.github.mahmoudimus.quic;

import java.io.IOException;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.ref.Reference;
import java.lang.reflect.Array;
import java.net.BindException;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketException;
import java.nio.Buffer;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.nio.channels.UnsupportedAddressTypeException;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.ForkJoinPool;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Optional POSIX UDP socket backed by {@code java.lang.foreign} (FFM) on 64-bit Linux and macOS,
 * enabling per-datagram outbound ECN marking ({@code sendmsg} with {@code IP_TOS} /
 * {@code IPV6_TCLASS}) and inbound ECN ancillary-data reading ({@code recvmsg} with
 * {@code IP_RECVTOS} / {@code IPV6_RECVTCLASS}) without JNI libraries or external dependencies.
 *
 * <p>Invokes {@code java.lang.foreign} through {@link MethodHandles} so the module compiles as
 * standard {@code --release 21} bytecode (without {@code --enable-preview}) and runs unchanged on
 * JDK 21 and JDK 22+/25+. When unavailable or disabled via
 * {@code -Dio.github.mahmoudimus.quic.ecnSocket=false}, {@link EndpointDriver} falls back to
 * {@link java.nio.channels.DatagramChannel}.
 */
final class EcnDatagramSocket implements AutoCloseable {

    private static final boolean IS_LINUX;
    private static final boolean IS_MAC;

    // Platform socket constants (verified on Linux x86_64/aarch64 and macOS arm64/x86_64)
    private static final int AF_INET = 2;
    private static final int AF_INET6;
    private static final int SOCK_DGRAM = 2;
    private static final int SOCK_CLOEXEC_LINUX = 0x80000;
    private static final int SOL_SOCKET;
    private static final int SO_RCVBUF;
    private static final int SO_SNDBUF;
    private static final int IPPROTO_IP = 0;
    private static final int IP_TOS;
    private static final int IP_RECVTOS;
    private static final int IP_MTU_DISCOVER_LINUX = 10;
    private static final int IP_PMTUDISC_DO_LINUX = 2;
    private static final int IP_PMTUDISC_PROBE_LINUX = 3;
    private static final int IP_DONTFRAG_MAC = 28;
    private static final int IPPROTO_IPV6 = 41;
    private static final int IPV6_V6ONLY;
    private static final int IPV6_TCLASS;
    private static final int IPV6_RECVTCLASS;
    private static final int IPV6_MTU_DISCOVER_LINUX = 23;
    private static final int IPV6_PMTUDISC_DO_LINUX = 2;
    private static final int IPV6_PMTUDISC_PROBE_LINUX = 3;
    private static final int IPV6_DONTFRAG = 62;
    private static final int MSG_DONTWAIT;
    private static final int F_GETFD = 1;
    private static final int F_SETFD = 2;
    private static final int FD_CLOEXEC = 1;
    private static final short POLLIN = 1;
    private static final short POLLOUT = 4;

    private static final int EINTR = 4;
    private static final int EAGAIN;
    private static final int EACCES = 13;
    private static final int EADDRINUSE;
    private static final int EADDRNOTAVAIL;

    // Struct sizes & offsets (64-bit Linux vs 64-bit macOS)
    private static final int SOCKADDR_IN_SIZE = 16;
    private static final int SOCKADDR_IN6_SIZE = 28;
    private static final int IOVEC_SIZE = 16;
    private static final int MSGHDR_SIZE;
    private static final int CMSGHDR_DATA_OFFSET;
    private static final int CMSGHDR_LEVEL_OFFSET;
    private static final int CMSGHDR_TYPE_OFFSET;
    private static final int CMSG_SPACE_INT;
    private static final int CMSG_LEN_INT;
    private static final int CMSG_ALIGN;
    private static final int POLLFD_SIZE = 8;
    private static final int MAX_DATAGRAM = 65536;
    private static final int RECV_CONTROL_BYTES = 128;

    // FFM reflective handles
    private static final boolean AVAILABLE;
    private static final Object LAYOUT_BYTE;
    private static final Object LAYOUT_SHORT;
    private static final Object LAYOUT_INT;
    private static final Object LAYOUT_LONG;
    private static final long CAPTURE_STATE_BYTES;
    private static final long ERRNO_OFFSET;

    private static final MethodHandle MH_ARENA_SHARED;
    private static final MethodHandle MH_ARENA_ALLOCATE;
    private static final MethodHandle MH_ARENA_CLOSE;
    private static final MethodHandle MH_SEG_ADDRESS;
    private static final MethodHandle MH_SEG_FILL;
    private static final MethodHandle MH_SEG_OF_BUFFER;
    private static final MethodHandle MH_SEG_OF_ARRAY;
    private static final MethodHandle MH_SEG_COPY;
    private static final MethodHandle MH_SEG_GET_BYTE;
    private static final MethodHandle MH_SEG_SET_BYTE;
    private static final MethodHandle MH_SEG_GET_SHORT;
    private static final MethodHandle MH_SEG_SET_SHORT;
    private static final MethodHandle MH_SEG_GET_INT;
    private static final MethodHandle MH_SEG_SET_INT;
    private static final MethodHandle MH_SEG_GET_LONG;
    private static final MethodHandle MH_SEG_SET_LONG;

    // POSIX libc downcalls (first parameter is always captureState MemorySegment)
    private static final MethodHandle SYS_SOCKET;
    private static final MethodHandle SYS_SETSOCKOPT;
    private static final MethodHandle SYS_BIND;
    private static final MethodHandle SYS_GETSOCKNAME;
    private static final MethodHandle SYS_SENDMSG;
    private static final MethodHandle SYS_RECVMSG;
    private static final MethodHandle SYS_POLL;
    private static final MethodHandle SYS_PIPE;
    private static final MethodHandle SYS_WRITE;
    private static final MethodHandle SYS_CLOSE;
    private static final MethodHandle SYS_FCNTL;

    static {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        String arch = System.getProperty("os.arch", "").toLowerCase(Locale.ROOT);
        boolean arch64 = arch.equals("amd64") || arch.equals("x86_64")
                || arch.equals("aarch64") || arch.equals("arm64");
        IS_LINUX = os.contains("linux") && arch64;
        IS_MAC = (os.contains("mac") || os.contains("darwin")) && arch64;

        if (IS_MAC) {
            AF_INET6 = 30;
            SOL_SOCKET = 0xffff;
            SO_RCVBUF = 0x1002;
            SO_SNDBUF = 0x1001;
            IP_TOS = 3;
            IP_RECVTOS = 27;
            IPV6_V6ONLY = 27;
            IPV6_TCLASS = 36;
            IPV6_RECVTCLASS = 35;
            MSG_DONTWAIT = 0x80;
            EAGAIN = 35;
            EADDRINUSE = 48;
            EADDRNOTAVAIL = 49;
            MSGHDR_SIZE = 48;
            CMSGHDR_DATA_OFFSET = 12;
            CMSGHDR_LEVEL_OFFSET = 4;
            CMSGHDR_TYPE_OFFSET = 8;
            CMSG_SPACE_INT = 16;
            CMSG_LEN_INT = 16;
            CMSG_ALIGN = 4;
        } else {
            AF_INET6 = 10;
            SOL_SOCKET = 1;
            SO_RCVBUF = 8;
            SO_SNDBUF = 7;
            IP_TOS = 1;
            IP_RECVTOS = 13;
            IPV6_V6ONLY = 26;
            IPV6_TCLASS = 67;
            IPV6_RECVTCLASS = 66;
            MSG_DONTWAIT = 0x40;
            EAGAIN = 11;
            EADDRINUSE = 98;
            EADDRNOTAVAIL = 99;
            MSGHDR_SIZE = 56;
            CMSGHDR_DATA_OFFSET = 16;
            CMSGHDR_LEVEL_OFFSET = 8;
            CMSGHDR_TYPE_OFFSET = 12;
            CMSG_SPACE_INT = 24;
            CMSG_LEN_INT = 20;
            CMSG_ALIGN = 8;
        }

        boolean ok = false;
        Object lByte = null;
        Object lShort = null;
        Object lInt = null;
        Object lLong = null;
        long capBytes = 0;
        long errnoOff = 0;
        MethodHandle arenaShared = null;
        MethodHandle arenaAlloc = null;
        MethodHandle arenaClose = null;
        MethodHandle segAddr = null;
        MethodHandle segFill = null;
        MethodHandle segOfBuf = null;
        MethodHandle segOfArr = null;
        MethodHandle segCopy = null;
        MethodHandle segGetB = null;
        MethodHandle segSetB = null;
        MethodHandle segGetS = null;
        MethodHandle segSetS = null;
        MethodHandle segGetI = null;
        MethodHandle segSetI = null;
        MethodHandle segGetL = null;
        MethodHandle segSetL = null;
        MethodHandle sysSocket = null;
        MethodHandle sysSetsockopt = null;
        MethodHandle sysBind = null;
        MethodHandle sysGetsockname = null;
        MethodHandle sysSendmsg = null;
        MethodHandle sysRecvmsg = null;
        MethodHandle sysPoll = null;
        MethodHandle sysPipe = null;
        MethodHandle sysWrite = null;
        MethodHandle sysClose = null;
        MethodHandle sysFcntl = null;

        boolean enabled = Boolean.parseBoolean(
                System.getProperty("io.github.mahmoudimus.quic.ecnSocket", "true"));
        if (enabled && (IS_LINUX || IS_MAC)) {
            try {
                MethodHandles.Lookup L = MethodHandles.lookup();
                Class<?> linkerCls = Class.forName("java.lang.foreign.Linker");
                Class<?> optionCls = Class.forName("java.lang.foreign.Linker$Option");
                Class<?> lookupCls = Class.forName("java.lang.foreign.SymbolLookup");
                Class<?> arenaCls = Class.forName("java.lang.foreign.Arena");
                Class<?> memSegCls = Class.forName("java.lang.foreign.MemorySegment");
                Class<?> memLayoutCls = Class.forName("java.lang.foreign.MemoryLayout");
                Class<?> structLayoutCls = Class.forName("java.lang.foreign.StructLayout");
                Class<?> pathElemCls = Class.forName("java.lang.foreign.MemoryLayout$PathElement");
                Class<?> valLayoutCls = Class.forName("java.lang.foreign.ValueLayout");
                Class<?> ofByteCls = Class.forName("java.lang.foreign.ValueLayout$OfByte");
                Class<?> ofShortCls = Class.forName("java.lang.foreign.ValueLayout$OfShort");
                Class<?> ofIntCls = Class.forName("java.lang.foreign.ValueLayout$OfInt");
                Class<?> ofLongCls = Class.forName("java.lang.foreign.ValueLayout$OfLong");
                Class<?> funcDescCls = Class.forName("java.lang.foreign.FunctionDescriptor");

                Object lAddr = valLayoutCls.getField("ADDRESS").get(null);
                long ptrSize = (long) L.findVirtual(memLayoutCls, "byteSize",
                        MethodType.methodType(long.class)).invoke(lAddr);
                if (ptrSize == 8L) {
                    lByte = valLayoutCls.getField("JAVA_BYTE").get(null);
                    lShort = valLayoutCls.getField("JAVA_SHORT_UNALIGNED").get(null);
                    lInt = valLayoutCls.getField("JAVA_INT_UNALIGNED").get(null);
                    lLong = valLayoutCls.getField("JAVA_LONG_UNALIGNED").get(null);
                    Object cInt = valLayoutCls.getField("JAVA_INT").get(null);
                    Object cLong = valLayoutCls.getField("JAVA_LONG").get(null);

                    Object linker = L.findStatic(linkerCls, "nativeLinker",
                            MethodType.methodType(linkerCls)).invoke();
                    Object stdlib = L.findVirtual(linkerCls, "defaultLookup",
                            MethodType.methodType(lookupCls)).invoke(linker);
                    MethodHandle findSym = L.findVirtual(lookupCls, "find",
                            MethodType.methodType(Optional.class, String.class));

                    Object capOpt = L.findStatic(optionCls, "captureCallState",
                            MethodType.methodType(optionCls, String[].class))
                            .asFixedArity()
                            .invoke((Object) new String[] {"errno"});
                    Object capLayout = L.findStatic(optionCls, "captureStateLayout",
                            MethodType.methodType(structLayoutCls)).invoke();
                    capBytes = (long) L.findVirtual(memLayoutCls, "byteSize",
                            MethodType.methodType(long.class)).invoke(capLayout);
                    Object errnoElem = L.findStatic(pathElemCls, "groupElement",
                            MethodType.methodType(pathElemCls, String.class)).invoke("errno");
                    Object pathArr = Array.newInstance(pathElemCls, 1);
                    Array.set(pathArr, 0, errnoElem);
                    errnoOff = (long) L.findVirtual(memLayoutCls, "byteOffset",
                            MethodType.methodType(long.class, pathArr.getClass()))
                            .asFixedArity()
                            .invoke(capLayout, pathArr);

                    Object optsArr = Array.newInstance(optionCls, 1);
                    Array.set(optsArr, 0, capOpt);
                    Object emptyOptsArr = Array.newInstance(optionCls, 0);
                    Object varargOpt = L.findStatic(optionCls, "firstVariadicArg",
                            MethodType.methodType(optionCls, int.class)).invoke(2);
                    Object varargOptsArr = Array.newInstance(optionCls, 2);
                    Array.set(varargOptsArr, 0, capOpt);
                    Array.set(varargOptsArr, 1, varargOpt);
                    Object layoutArrType = Array.newInstance(memLayoutCls, 0).getClass();
                    MethodHandle descOf = L.findStatic(funcDescCls, "of",
                            MethodType.methodType(funcDescCls, memLayoutCls, (Class<?>) layoutArrType))
                            .asFixedArity();
                    MethodHandle downcall = L.findVirtual(linkerCls, "downcallHandle",
                            MethodType.methodType(MethodHandle.class, memSegCls, funcDescCls, optsArr.getClass()))
                            .asFixedArity();

                    sysSocket = bindDowncall(findSym, stdlib, downcall, linker, descOf, memLayoutCls, optsArr,
                            "socket", cInt, cInt, cInt, cInt);
                    sysSetsockopt = bindDowncall(findSym, stdlib, downcall, linker, descOf, memLayoutCls, optsArr,
                            "setsockopt", cInt, cInt, cInt, cInt, lAddr, cInt);
                    sysBind = bindDowncall(findSym, stdlib, downcall, linker, descOf, memLayoutCls, optsArr,
                            "bind", cInt, cInt, lAddr, cInt);
                    sysGetsockname = bindDowncall(findSym, stdlib, downcall, linker, descOf, memLayoutCls, optsArr,
                            "getsockname", cInt, cInt, lAddr, lAddr);
                    sysSendmsg = bindDowncall(findSym, stdlib, downcall, linker, descOf, memLayoutCls, optsArr,
                            "sendmsg", cLong, cInt, lAddr, cInt);
                    sysRecvmsg = bindDowncall(findSym, stdlib, downcall, linker, descOf, memLayoutCls, optsArr,
                            "recvmsg", cLong, cInt, lAddr, cInt);
                    sysPoll = bindDowncall(findSym, stdlib, downcall, linker, descOf, memLayoutCls, optsArr,
                            "poll", cInt, lAddr, IS_MAC ? cInt : cLong, cInt);
                    sysPipe = bindDowncall(findSym, stdlib, downcall, linker, descOf, memLayoutCls, optsArr,
                            "pipe", cInt, lAddr);
                    sysWrite = bindDowncall(findSym, stdlib, downcall, linker, descOf, memLayoutCls, optsArr,
                            "write", cLong, cInt, lAddr, cLong);
                    sysClose = bindDowncall(findSym, stdlib, downcall, linker, descOf, memLayoutCls, emptyOptsArr,
                            "close", cInt, cInt);
                    sysFcntl = bindDowncall(findSym, stdlib, downcall, linker, descOf, memLayoutCls, varargOptsArr,
                            "fcntl", cInt, cInt, cInt, cInt);

                    arenaShared = L.findStatic(arenaCls, "ofShared", MethodType.methodType(arenaCls));
                    arenaAlloc = L.findVirtual(arenaCls, "allocate",
                            MethodType.methodType(memSegCls, long.class, long.class));
                    arenaClose = L.findVirtual(arenaCls, "close", MethodType.methodType(void.class));

                    segAddr = L.findVirtual(memSegCls, "address", MethodType.methodType(long.class));
                    segFill = L.findVirtual(memSegCls, "fill",
                            MethodType.methodType(memSegCls, byte.class));
                    segOfBuf = L.findStatic(memSegCls, "ofBuffer",
                            MethodType.methodType(memSegCls, Buffer.class));
                    segOfArr = L.findStatic(memSegCls, "ofArray",
                            MethodType.methodType(memSegCls, byte[].class));
                    segCopy = L.findStatic(memSegCls, "copy",
                            MethodType.methodType(void.class, memSegCls, long.class, memSegCls, long.class, long.class));

                    segGetB = L.findVirtual(memSegCls, "get",
                            MethodType.methodType(byte.class, ofByteCls, long.class));
                    segSetB = L.findVirtual(memSegCls, "set",
                            MethodType.methodType(void.class, ofByteCls, long.class, byte.class));
                    segGetS = L.findVirtual(memSegCls, "get",
                            MethodType.methodType(short.class, ofShortCls, long.class));
                    segSetS = L.findVirtual(memSegCls, "set",
                            MethodType.methodType(void.class, ofShortCls, long.class, short.class));
                    segGetI = L.findVirtual(memSegCls, "get",
                            MethodType.methodType(int.class, ofIntCls, long.class));
                    segSetI = L.findVirtual(memSegCls, "set",
                            MethodType.methodType(void.class, ofIntCls, long.class, int.class));
                    segGetL = L.findVirtual(memSegCls, "get",
                            MethodType.methodType(long.class, ofLongCls, long.class));
                    segSetL = L.findVirtual(memSegCls, "set",
                            MethodType.methodType(void.class, ofLongCls, long.class, long.class));
                    ok = true;
                }
            } catch (Throwable t) {
                ok = false;
            }
        }

        AVAILABLE = ok;
        LAYOUT_BYTE = lByte;
        LAYOUT_SHORT = lShort;
        LAYOUT_INT = lInt;
        LAYOUT_LONG = lLong;
        CAPTURE_STATE_BYTES = capBytes;
        ERRNO_OFFSET = errnoOff;
        MH_ARENA_SHARED = arenaShared;
        MH_ARENA_ALLOCATE = arenaAlloc;
        MH_ARENA_CLOSE = arenaClose;
        MH_SEG_ADDRESS = segAddr;
        MH_SEG_FILL = segFill;
        MH_SEG_OF_BUFFER = segOfBuf;
        MH_SEG_OF_ARRAY = segOfArr;
        MH_SEG_COPY = segCopy;
        MH_SEG_GET_BYTE = segGetB;
        MH_SEG_SET_BYTE = segSetB;
        MH_SEG_GET_SHORT = segGetS;
        MH_SEG_SET_SHORT = segSetS;
        MH_SEG_GET_INT = segGetI;
        MH_SEG_SET_INT = segSetI;
        MH_SEG_GET_LONG = segGetL;
        MH_SEG_SET_LONG = segSetL;
        SYS_SOCKET = sysSocket;
        SYS_SETSOCKOPT = sysSetsockopt;
        SYS_BIND = sysBind;
        SYS_GETSOCKNAME = sysGetsockname;
        SYS_SENDMSG = sysSendmsg;
        SYS_RECVMSG = sysRecvmsg;
        SYS_POLL = sysPoll;
        SYS_PIPE = sysPipe;
        SYS_WRITE = sysWrite;
        SYS_CLOSE = sysClose;
        SYS_FCNTL = sysFcntl;
    }

    private static MethodHandle bindDowncall(
            MethodHandle findSym, Object stdlib, MethodHandle downcall, Object linker,
            MethodHandle descOf, Class<?> memLayoutCls, Object optsArr,
            String symbol, Object retLayout, Object... argLayouts) throws Throwable {
        Optional<?> opt = (Optional<?>) findSym.invoke(stdlib, symbol);
        Object addr = opt.orElseThrow(() -> new NoSuchMethodException(symbol));
        Object args = Array.newInstance(memLayoutCls, argLayouts.length);
        for (int i = 0; i < argLayouts.length; i++) {
            Array.set(args, i, argLayouts[i]);
        }
        Object desc = descOf.invoke(retLayout, args);
        return (MethodHandle) downcall.invoke(linker, addr, desc, optsArr);
    }

    static boolean isAvailable() {
        return AVAILABLE;
    }

    record Received(InetSocketAddress sender, ByteBuffer payload, int ecn) {}

    private final int fd;
    private final int wakeReadFd;
    private final int wakeWriteFd;
    private final boolean ipv6;
    private final InetSocketAddress localAddress;

    // Lifecycle refcounting: fds & shared arena are closed only once closing == true && activeOps == 0.
    private final ReentrantLock stateLock = new ReentrantLock();
    private boolean closing;
    private boolean released;
    private int activeOps;

    // Pre-allocated native memory for zero-allocation receive and send hot paths.
    private final Object arena;
    private final Object recvCap;
    private final Object recvPayload;
    private final Object recvAddr;
    private final Object recvIov;
    private final Object recvMsg;
    private final Object recvCmsg;
    private final Object recvPollFds;

    private final ReentrantLock sendLock = new ReentrantLock();
    private final Object sendCap;
    private final Object sendScratch;
    private final Object sendAddr;
    private final Object sendIov;
    private final Object sendMsg;
    private final Object sendCmsg;
    private final Object sendPollFds;
    private final Object closeCap;
    private final Object wakeByte;

    private EcnDatagramSocket(int fd, int wakeReadFd, int wakeWriteFd, boolean ipv6,
            InetSocketAddress localAddress, Object arena) throws Throwable {
        this.fd = fd;
        this.wakeReadFd = wakeReadFd;
        this.wakeWriteFd = wakeWriteFd;
        this.ipv6 = ipv6;
        this.localAddress = localAddress;
        this.arena = arena;

        this.recvCap = alloc(arena, CAPTURE_STATE_BYTES, 8);
        this.recvPayload = alloc(arena, MAX_DATAGRAM, 8);
        this.recvAddr = alloc(arena, SOCKADDR_IN6_SIZE, 8);
        this.recvIov = alloc(arena, IOVEC_SIZE, 8);
        this.recvMsg = alloc(arena, MSGHDR_SIZE, 8);
        this.recvCmsg = alloc(arena, RECV_CONTROL_BYTES, 8);
        this.recvPollFds = alloc(arena, POLLFD_SIZE * 2L, 8);
        initPollFds(this.recvPollFds, fd, POLLIN, wakeReadFd);

        this.sendCap = alloc(arena, CAPTURE_STATE_BYTES, 8);
        this.sendScratch = alloc(arena, MAX_DATAGRAM, 8);
        this.sendAddr = alloc(arena, SOCKADDR_IN6_SIZE, 8);
        this.sendIov = alloc(arena, IOVEC_SIZE, 8);
        this.sendMsg = alloc(arena, MSGHDR_SIZE, 8);
        this.sendCmsg = alloc(arena, CMSG_SPACE_INT, 8);
        this.sendPollFds = alloc(arena, POLLFD_SIZE * 2L, 8);
        initPollFds(this.sendPollFds, fd, POLLOUT, wakeReadFd);

        this.closeCap = alloc(arena, CAPTURE_STATE_BYTES, 8);
        this.wakeByte = alloc(arena, 1, 1);
        setByte(this.wakeByte, 0, (byte) 1);
    }

    static EcnDatagramSocket open(InetSocketAddress bind, int bufferSize, boolean[] dontFragment)
            throws IOException {
        if (!AVAILABLE) {
            throw new UnsupportedOperationException("FFM ECN socket unavailable");
        }
        if (bind != null && bind.isUnresolved()) {
            throw new SocketException("Unresolved address: " + bind);
        }
        boolean ipv6 = bind != null && bind.getAddress() instanceof Inet6Address;
        int domain = ipv6 ? AF_INET6 : AF_INET;
        Object arena = null;
        int fd = -1;
        int wakeR = -1;
        int wakeW = -1;
        try {
            arena = MH_ARENA_SHARED.invoke();
            Object cap = alloc(arena, CAPTURE_STATE_BYTES, 8);

            if (IS_LINUX) {
                fd = (int) SYS_SOCKET.invoke(cap, domain, SOCK_DGRAM | SOCK_CLOEXEC_LINUX, 0);
            }
            if (fd < 0) {
                fd = (int) SYS_SOCKET.invoke(cap, domain, SOCK_DGRAM, 0);
            }
            if (fd < 0) {
                throw errnoException("socket", getErrno(cap), bind);
            }
            setCloexec(cap, fd);

            Object pipeFds = alloc(arena, 8, 4);
            int prc = (int) SYS_PIPE.invoke(cap, pipeFds);
            if (prc != 0) {
                throw errnoException("pipe", getErrno(cap), bind);
            }
            wakeR = getInt(pipeFds, 0);
            wakeW = getInt(pipeFds, 4);
            setCloexec(cap, wakeR);
            setCloexec(cap, wakeW);

            Object intOpt = alloc(arena, 4, 4);
            // Socket buffer hints (best-effort)
            setInt(intOpt, 0, bufferSize);
            SYS_SETSOCKOPT.invoke(cap, fd, SOL_SOCKET, SO_RCVBUF, intOpt, 4);
            setInt(intOpt, 0, bufferSize);
            SYS_SETSOCKOPT.invoke(cap, fd, SOL_SOCKET, SO_SNDBUF, intOpt, 4);

            if (ipv6) {
                // Dual-stack, matching JDK DatagramChannel.open(INET6)
                setInt(intOpt, 0, 0);
                SYS_SETSOCKOPT.invoke(cap, fd, IPPROTO_IPV6, IPV6_V6ONLY, intOpt, 4);

                // Inbound ECN ancillary data (required)
                setInt(intOpt, 0, 1);
                if ((int) SYS_SETSOCKOPT.invoke(cap, fd, IPPROTO_IPV6, IPV6_RECVTCLASS, intOpt, 4) != 0) {
                    throw errnoException("setsockopt(IPV6_RECVTCLASS)", getErrno(cap), bind);
                }
                if (IS_LINUX) {
                    // Required on Linux dual-stack sockets to receive IP_TOS on IPv4 packets
                    setInt(intOpt, 0, 1);
                    if ((int) SYS_SETSOCKOPT.invoke(cap, fd, IPPROTO_IP, IP_RECVTOS, intOpt, 4) != 0) {
                        throw errnoException("setsockopt(IP_RECVTOS)", getErrno(cap), bind);
                    }
                }

                // Don't Fragment (best-effort for DPLPMTUD; PROBE on Linux ignores spoofed ICMP PMTU cache)
                boolean df;
                if (IS_LINUX) {
                    boolean df6 = setLinuxPmtuProbe(cap, fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER_LINUX,
                            IPV6_PMTUDISC_PROBE_LINUX, IPV6_PMTUDISC_DO_LINUX, intOpt);
                    boolean df4 = setLinuxPmtuProbe(cap, fd, IPPROTO_IP, IP_MTU_DISCOVER_LINUX,
                            IP_PMTUDISC_PROBE_LINUX, IP_PMTUDISC_DO_LINUX, intOpt);
                    df = df6 && df4;
                } else {
                    setInt(intOpt, 0, 1);
                    df = (int) SYS_SETSOCKOPT.invoke(cap, fd, IPPROTO_IPV6, IPV6_DONTFRAG, intOpt, 4) == 0;
                }
                dontFragment[0] = df;
            } else {
                // Inbound ECN ancillary data (required)
                setInt(intOpt, 0, 1);
                if ((int) SYS_SETSOCKOPT.invoke(cap, fd, IPPROTO_IP, IP_RECVTOS, intOpt, 4) != 0) {
                    throw errnoException("setsockopt(IP_RECVTOS)", getErrno(cap), bind);
                }

                // Don't Fragment (best-effort for DPLPMTUD; PROBE on Linux ignores spoofed ICMP PMTU cache)
                if (IS_LINUX) {
                    dontFragment[0] = setLinuxPmtuProbe(cap, fd, IPPROTO_IP, IP_MTU_DISCOVER_LINUX,
                            IP_PMTUDISC_PROBE_LINUX, IP_PMTUDISC_DO_LINUX, intOpt);
                } else {
                    setInt(intOpt, 0, 1);
                    dontFragment[0] = (int) SYS_SETSOCKOPT.invoke(
                            cap, fd, IPPROTO_IP, IP_DONTFRAG_MAC, intOpt, 4) == 0;
                }
            }

            Object sockAddr = alloc(arena, SOCKADDR_IN6_SIZE, 8);
            int addrLen = encodeSockaddr(sockAddr, bind, ipv6);
            if ((int) SYS_BIND.invoke(cap, fd, sockAddr, addrLen) != 0) {
                throw errnoException("bind", getErrno(cap), bind);
            }

            Object lenSeg = alloc(arena, 4, 4);
            setInt(lenSeg, 0, SOCKADDR_IN6_SIZE);
            fillZero(sockAddr);
            if ((int) SYS_GETSOCKNAME.invoke(cap, fd, sockAddr, lenSeg) != 0) {
                throw errnoException("getsockname", getErrno(cap), bind);
            }
            InetSocketAddress bound = decodeSockaddr(sockAddr, getInt(lenSeg, 0));

            EcnDatagramSocket sock = new EcnDatagramSocket(fd, wakeR, wakeW, ipv6, bound, arena);
            fd = -1;
            wakeR = -1;
            wakeW = -1;
            arena = null;
            return sock;
        } catch (IOException e) {
            throw e;
        } catch (Throwable t) {
            throw new IOException("failed to open FFM ECN socket", t);
        } finally {
            if (fd >= 0) closeFdQuietly(fd);
            if (wakeR >= 0) closeFdQuietly(wakeR);
            if (wakeW >= 0) closeFdQuietly(wakeW);
            if (arena != null) closeArenaQuietly(arena);
        }
    }

    InetSocketAddress localAddress() {
        return localAddress;
    }

    boolean allFdsCloseOnExec() {
        stateLock.lock();
        try {
            if (closing || released || SYS_FCNTL == null) {
                return false;
            }
            return hasCloexec(fd) && hasCloexec(wakeReadFd) && hasCloexec(wakeWriteFd);
        } finally {
            stateLock.unlock();
        }
    }

    private boolean hasCloexec(int targetFd) {
        try {
            int flags = (int) SYS_FCNTL.invoke(closeCap, targetFd, F_GETFD, 0);
            return flags >= 0 && (flags & FD_CLOEXEC) != 0;
        } catch (Throwable t) {
            return false;
        }
    }

    private static void setCloexec(Object cap, int targetFd) throws Throwable {
        if (SYS_FCNTL != null) {
            SYS_FCNTL.invoke(cap, targetFd, F_SETFD, FD_CLOEXEC);
        }
    }

    private static boolean setLinuxPmtuProbe(Object cap, int sockFd, int level, int optName,
            int probeVal, int doVal, Object intOpt) throws Throwable {
        setInt(intOpt, 0, probeVal);
        if ((int) SYS_SETSOCKOPT.invoke(cap, sockFd, level, optName, intOpt, 4) == 0) {
            return true;
        }
        setInt(intOpt, 0, doVal);
        return (int) SYS_SETSOCKOPT.invoke(cap, sockFd, level, optName, intOpt, 4) == 0;
    }

    boolean isOpen() {
        stateLock.lock();
        try {
            return !closing;
        } finally {
            stateLock.unlock();
        }
    }

    /**
     * Blocks until a datagram arrives (returning a fresh heap {@link ByteBuffer}, sender, and ECN
     * codepoint {@code 0..3}) or the socket is closed (throwing {@link ClosedChannelException}).
     * Only called by the socket's single receiver thread.
     */
    Received receive() throws IOException {
        if (!beginOp()) {
            throw new ClosedChannelException();
        }
        try {
            while (true) {
                if (!isOpen()) {
                    throw new ClosedChannelException();
                }
                long n = tryRecvmsg();
                if (n >= 0) {
                    int len = (int) Math.min(n, MAX_DATAGRAM);
                    byte[] copy = new byte[len];
                    if (len > 0) {
                        Object dstSeg = MH_SEG_OF_ARRAY.invoke(copy);
                        MH_SEG_COPY.invoke(recvPayload, 0L, dstSeg, 0L, (long) len);
                    }
                    int nameLen = getInt(recvMsg, 8);
                    InetSocketAddress from = decodeSockaddr(recvAddr, nameLen);
                    int ecn = parseReceivedEcn();
                    return new Received(from, ByteBuffer.wrap(copy), ecn);
                }
                int err = getErrno(recvCap);
                if (err == EINTR) {
                    continue;
                }
                if (err != EAGAIN) {
                    if (!isOpen()) {
                        throw new ClosedChannelException();
                    }
                    throw errnoException("recvmsg", err, localAddress);
                }

                // Wait in poll() using ManagedBlocker so virtual-thread carriers are compensated.
                PollBlocker blocker = new PollBlocker(recvCap, recvPollFds, -1);
                ForkJoinPool.managedBlock(blocker);
                if (!isOpen()) {
                    throw new ClosedChannelException();
                }
                if (blocker.rc < 0 && blocker.errno != EINTR) {
                    throw errnoException("poll", blocker.errno, localAddress);
                }
            }
        } catch (IOException e) {
            throw e;
        } catch (Throwable t) {
            throw new IOException("FFM receive failed", t);
        } finally {
            endOp();
        }
    }

    /**
     * Sends {@code src} (between {@code position} and {@code limit}) to {@code target} with IP ECN
     * codepoint {@code ecn & 0x03}. Thread-safe across concurrent senders.
     */
    void send(ByteBuffer src, InetSocketAddress target, int ecn) throws IOException {
        if (target.isUnresolved()) {
            throw new SocketException("Unresolved destination: " + target);
        }
        if (!ipv6 && target.getAddress() instanceof Inet6Address) {
            throw new UnsupportedAddressTypeException();
        }
        if (!beginOp()) {
            throw new ClosedChannelException();
        }
        try {
            sendLock.lock();
            try {
                int len = src.remaining();
                if (len > MAX_DATAGRAM) {
                    throw new SocketException("Datagram too large: " + len);
                }
                Object payloadSeg = null;
                long payloadAddr;
                if (src.isDirect()) {
                    ByteBuffer slice = src.slice();
                    payloadSeg = MH_SEG_OF_BUFFER.invoke(slice);
                    payloadAddr = segAddress(payloadSeg);
                } else {
                    if (len > 0) {
                        if (src.hasArray()) {
                            Object arrSeg = MH_SEG_OF_ARRAY.invoke(src.array());
                            MH_SEG_COPY.invoke(arrSeg, (long) (src.arrayOffset() + src.position()),
                                    sendScratch, 0L, (long) len);
                        } else {
                            byte[] tmp = new byte[len];
                            src.duplicate().get(tmp);
                            Object arrSeg = MH_SEG_OF_ARRAY.invoke(tmp);
                            MH_SEG_COPY.invoke(arrSeg, 0L, sendScratch, 0L, (long) len);
                        }
                    }
                    payloadAddr = segAddress(sendScratch);
                }

                int addrLen = encodeSockaddr(sendAddr, target, ipv6);
                setLong(sendIov, 0, payloadAddr);
                setLong(sendIov, 8, len);

                fillZero(sendMsg);
                setLong(sendMsg, 0, segAddress(sendAddr));
                setInt(sendMsg, 8, addrLen);
                setLong(sendMsg, 16, segAddress(sendIov));
                if (IS_MAC) {
                    setInt(sendMsg, 24, 1);
                } else {
                    setLong(sendMsg, 24, 1L);
                }

                int codepoint = ecn & 0x03;
                if (codepoint != 0) {
                    fillZero(sendCmsg);
                    InetAddress targetIp = target.getAddress();
                    boolean targetV4 = targetIp instanceof Inet4Address
                            || (targetIp instanceof Inet6Address v6 && isIpv4Mapped(v6.getAddress()));
                    // Linux dual-stack AF_INET6 requires IPPROTO_IP/IP_TOS for IPv4-mapped targets;
                    // macOS AF_INET6 uses IPPROTO_IPV6/IPV6_TCLASS for both IPv6 and IPv4-mapped.
                    boolean useV4Tos = !ipv6 || (IS_LINUX && targetV4);
                    int cmsgLevel = useV4Tos ? IPPROTO_IP : IPPROTO_IPV6;
                    int cmsgType = useV4Tos ? IP_TOS : IPV6_TCLASS;
                    if (IS_MAC) {
                        setInt(sendCmsg, 0, CMSG_LEN_INT);
                    } else {
                        setLong(sendCmsg, 0, CMSG_LEN_INT);
                    }
                    setInt(sendCmsg, CMSGHDR_LEVEL_OFFSET, cmsgLevel);
                    setInt(sendCmsg, CMSGHDR_TYPE_OFFSET, cmsgType);
                    setInt(sendCmsg, CMSGHDR_DATA_OFFSET, codepoint);

                    setLong(sendMsg, 32, segAddress(sendCmsg));
                    if (IS_MAC) {
                        setInt(sendMsg, 40, CMSG_SPACE_INT);
                    } else {
                        setLong(sendMsg, 40, CMSG_SPACE_INT);
                    }
                }

                try {
                    while (true) {
                        if (!isOpen()) {
                            throw new ClosedChannelException();
                        }
                        long sent = (long) SYS_SENDMSG.invoke(sendCap, fd, sendMsg, MSG_DONTWAIT);
                        if (sent >= 0) {
                            src.position(src.limit());
                            return;
                        }
                        int err = getErrno(sendCap);
                        if (err == EINTR) {
                            continue;
                        }
                        if (err == EAGAIN) {
                            PollBlocker blocker = new PollBlocker(sendCap, sendPollFds, 50);
                            ForkJoinPool.managedBlock(blocker);
                            if (!isOpen()) {
                                throw new ClosedChannelException();
                            }
                            if (blocker.rc < 0 && blocker.errno == EINTR) {
                                continue;
                            }
                            if (blocker.rc <= 0) {
                                return; // drop on persistent kernel send-buffer saturation
                            }
                            continue;
                        }
                        throw errnoException("sendmsg", err, target);
                    }
                } finally {
                    Reference.reachabilityFence(payloadSeg);
                    Reference.reachabilityFence(src);
                }
            } finally {
                sendLock.unlock();
            }
        } catch (IOException e) {
            throw e;
        } catch (Throwable t) {
            throw new IOException("FFM send failed", t);
        } finally {
            endOp();
        }
    }

    @Override
    public void close() {
        boolean releaseNow = false;
        stateLock.lock();
        try {
            if (closing) {
                return;
            }
            closing = true;
            // Wake any blocked poll() on receive or send immediately before releasing fds.
            try {
                SYS_WRITE.invoke(closeCap, wakeWriteFd, wakeByte, 1L);
            } catch (Throwable ignored) {
                // pipe wake best-effort
            }
            if (activeOps == 0 && !released) {
                released = true;
                releaseNow = true;
            }
        } finally {
            stateLock.unlock();
        }
        if (releaseNow) {
            releaseResources();
        }
    }

    private boolean beginOp() {
        stateLock.lock();
        try {
            if (closing) {
                return false;
            }
            activeOps++;
            return true;
        } finally {
            stateLock.unlock();
        }
    }

    private void endOp() {
        boolean releaseNow = false;
        stateLock.lock();
        try {
            activeOps--;
            if (closing && activeOps == 0 && !released) {
                released = true;
                releaseNow = true;
            }
        } finally {
            stateLock.unlock();
        }
        if (releaseNow) {
            releaseResources();
        }
    }

    private void releaseResources() {
        closeFdQuietly(fd);
        closeFdQuietly(wakeReadFd);
        closeFdQuietly(wakeWriteFd);
        closeArenaQuietly(arena);
    }

    private long tryRecvmsg() throws Throwable {
        setLong(recvIov, 0, segAddress(recvPayload));
        setLong(recvIov, 8, MAX_DATAGRAM);

        fillZero(recvMsg);
        setLong(recvMsg, 0, segAddress(recvAddr));
        setInt(recvMsg, 8, SOCKADDR_IN6_SIZE);
        setLong(recvMsg, 16, segAddress(recvIov));
        if (IS_MAC) {
            setInt(recvMsg, 24, 1);
            setLong(recvMsg, 32, segAddress(recvCmsg));
            setInt(recvMsg, 40, RECV_CONTROL_BYTES);
        } else {
            setLong(recvMsg, 24, 1L);
            setLong(recvMsg, 32, segAddress(recvCmsg));
            setLong(recvMsg, 40, RECV_CONTROL_BYTES);
        }
        return (long) SYS_RECVMSG.invoke(recvCap, fd, recvMsg, MSG_DONTWAIT);
    }

    private int parseReceivedEcn() throws Throwable {
        long controlLen = IS_MAC
                ? Integer.toUnsignedLong(getInt(recvMsg, 40))
                : getLong(recvMsg, 40);
        if (controlLen < CMSGHDR_DATA_OFFSET || controlLen > RECV_CONTROL_BYTES) {
            return 0;
        }
        long off = 0;
        while (off + CMSGHDR_DATA_OFFSET <= controlLen) {
            long cmsgLen = IS_MAC
                    ? Integer.toUnsignedLong(getInt(recvCmsg, off))
                    : getLong(recvCmsg, off);
            if (cmsgLen < CMSGHDR_DATA_OFFSET || off + cmsgLen > controlLen) {
                break;
            }
            int level = getInt(recvCmsg, off + CMSGHDR_LEVEL_OFFSET);
            int type = getInt(recvCmsg, off + CMSGHDR_TYPE_OFFSET);
            long dataLen = cmsgLen - CMSGHDR_DATA_OFFSET;
            if (dataLen >= 1 && ((level == IPPROTO_IP && (type == IP_TOS || type == IP_RECVTOS))
                    || (level == IPPROTO_IPV6 && type == IPV6_TCLASS))) {
                int tos = dataLen >= 4
                        ? getInt(recvCmsg, off + CMSGHDR_DATA_OFFSET)
                        : (getByte(recvCmsg, off + CMSGHDR_DATA_OFFSET) & 0xff);
                return tos & 0x03;
            }
            long aligned = (cmsgLen + (CMSG_ALIGN - 1L)) & ~(CMSG_ALIGN - 1L);
            if (aligned <= 0) {
                break;
            }
            off += aligned;
        }
        return 0;
    }

    private static final class PollBlocker implements ForkJoinPool.ManagedBlocker {
        private final Object cap;
        private final Object pollFds;
        private final int timeoutMs;
        private boolean done;
        int rc;
        int errno;

        PollBlocker(Object cap, Object pollFds, int timeoutMs) {
            this.cap = cap;
            this.pollFds = pollFds;
            this.timeoutMs = timeoutMs;
        }

        @Override
        public boolean block() {
            if (!done) {
                try {
                    setShort(pollFds, 6, (short) 0);
                    setShort(pollFds, POLLFD_SIZE + 6, (short) 0);
                    rc = IS_MAC
                            ? (int) SYS_POLL.invoke(cap, pollFds, 2, timeoutMs)
                            : (int) SYS_POLL.invoke(cap, pollFds, 2L, timeoutMs);
                    if (rc < 0) {
                        errno = getErrno(cap);
                    }
                } catch (Throwable t) {
                    rc = -1;
                    errno = EINTR;
                }
                done = true;
            }
            return true;
        }

        @Override
        public boolean isReleasable() {
            return done;
        }
    }

    private static void initPollFds(Object pollFds, int sockFd, short sockEvents, int wakeFd) throws Throwable {
        fillZero(pollFds);
        setInt(pollFds, 0, sockFd);
        setShort(pollFds, 4, sockEvents);
        setInt(pollFds, POLLFD_SIZE, wakeFd);
        setShort(pollFds, POLLFD_SIZE + 4, POLLIN);
    }

    private static int encodeSockaddr(Object seg, InetSocketAddress addr, boolean ipv6Socket) throws Throwable {
        fillZero(seg);
        int port = addr == null ? 0 : addr.getPort();
        short netPort = Short.reverseBytes((short) port);
        InetAddress ip = addr == null ? null : addr.getAddress();

        if (!ipv6Socket) {
            writeFamily(seg, AF_INET, SOCKADDR_IN_SIZE);
            setShort(seg, 2, netPort);
            if (ip instanceof Inet4Address v4) {
                byte[] raw = v4.getAddress();
                for (int i = 0; i < 4; i++) {
                    setByte(seg, 4L + i, raw[i]);
                }
            } else if (ip != null && !ip.isAnyLocalAddress()) {
                throw new UnsupportedAddressTypeException();
            }
            return SOCKADDR_IN_SIZE;
        }

        writeFamily(seg, AF_INET6, SOCKADDR_IN6_SIZE);
        setShort(seg, 2, netPort);
        if (ip instanceof Inet6Address v6) {
            byte[] raw = v6.getAddress();
            for (int i = 0; i < 16; i++) {
                setByte(seg, 8L + i, raw[i]);
            }
            int scope = v6.getScopeId();
            if (scope > 0) {
                setInt(seg, 24, scope);
            }
        } else if (ip instanceof Inet4Address v4) {
            if (!v4.isAnyLocalAddress()) {
                // IPv4-mapped IPv6 address ::ffff:a.b.c.d on dual-stack AF_INET6 socket
                setByte(seg, 8L + 10, (byte) 0xff);
                setByte(seg, 8L + 11, (byte) 0xff);
                byte[] raw = v4.getAddress();
                for (int i = 0; i < 4; i++) {
                    setByte(seg, 8L + 12 + i, raw[i]);
                }
            }
        }
        return SOCKADDR_IN6_SIZE;
    }

    private static InetSocketAddress decodeSockaddr(Object seg, int len) throws Throwable {
        int family = IS_MAC
                ? (getByte(seg, 1) & 0xff)
                : (getShort(seg, 0) & 0xffff);
        int port = Short.toUnsignedInt(Short.reverseBytes(getShort(seg, 2)));
        if (family == AF_INET && len >= SOCKADDR_IN_SIZE) {
            byte[] raw = new byte[4];
            for (int i = 0; i < 4; i++) {
                raw[i] = getByte(seg, 4L + i);
            }
            return new InetSocketAddress(InetAddress.getByAddress(raw), port);
        }
        if (family == AF_INET6 && len >= 24) {
            byte[] raw = new byte[16];
            for (int i = 0; i < 16; i++) {
                raw[i] = getByte(seg, 8L + i);
            }
            int scope = len >= SOCKADDR_IN6_SIZE ? getInt(seg, 24) : 0;
            // InetAddress.getByAddress automatically unwraps ::ffff:a.b.c.d to Inet4Address
            InetAddress ip = scope > 0 && !isIpv4Mapped(raw)
                    ? Inet6Address.getByAddress(null, raw, scope)
                    : InetAddress.getByAddress(raw);
            return new InetSocketAddress(ip, port);
        }
        throw new SocketException("Unknown sockaddr family=" + family + " len=" + len);
    }

    private static boolean isIpv4Mapped(byte[] raw) {
        for (int i = 0; i < 10; i++) {
            if (raw[i] != 0) return false;
        }
        return (raw[10] & 0xff) == 0xff && (raw[11] & 0xff) == 0xff;
    }

    private static void writeFamily(Object seg, int family, int structSize) throws Throwable {
        if (IS_MAC) {
            setByte(seg, 0, (byte) structSize);
            setByte(seg, 1, (byte) family);
        } else {
            setShort(seg, 0, (short) family);
        }
    }

    private static IOException errnoException(String op, int errno, InetSocketAddress addr) {
        String detail = op + " failed (errno=" + errno + ")" + (addr != null ? " for " + addr : "");
        if (errno == EADDRINUSE || errno == EADDRNOTAVAIL || errno == EACCES) {
            BindException b = new BindException(detail);
            return b;
        }
        return new SocketException(detail);
    }

    private static void closeFdQuietly(int fd) {
        if (fd < 0 || SYS_CLOSE == null) return;
        try {
            SYS_CLOSE.invoke(fd);
        } catch (Throwable ignored) {
        }
    }

    private static void closeArenaQuietly(Object arena) {
        if (arena == null) return;
        try {
            MH_ARENA_CLOSE.invoke(arena);
        } catch (Throwable ignored) {
        }
    }

    private static Object alloc(Object arena, long bytes, long align) throws Throwable {
        Object seg = MH_ARENA_ALLOCATE.invoke(arena, bytes, align);
        MH_SEG_FILL.invoke(seg, (byte) 0);
        return seg;
    }

    private static void fillZero(Object seg) throws Throwable {
        MH_SEG_FILL.invoke(seg, (byte) 0);
    }

    private static long segAddress(Object seg) throws Throwable {
        return (long) MH_SEG_ADDRESS.invoke(seg);
    }

    private static int getErrno(Object capSeg) throws Throwable {
        return (int) MH_SEG_GET_INT.invoke(capSeg, LAYOUT_INT, ERRNO_OFFSET);
    }

    private static byte getByte(Object seg, long offset) throws Throwable {
        return (byte) MH_SEG_GET_BYTE.invoke(seg, LAYOUT_BYTE, offset);
    }

    private static void setByte(Object seg, long offset, byte v) throws Throwable {
        MH_SEG_SET_BYTE.invoke(seg, LAYOUT_BYTE, offset, v);
    }

    private static short getShort(Object seg, long offset) throws Throwable {
        return (short) MH_SEG_GET_SHORT.invoke(seg, LAYOUT_SHORT, offset);
    }

    private static void setShort(Object seg, long offset, short v) throws Throwable {
        MH_SEG_SET_SHORT.invoke(seg, LAYOUT_SHORT, offset, v);
    }

    private static int getInt(Object seg, long offset) throws Throwable {
        return (int) MH_SEG_GET_INT.invoke(seg, LAYOUT_INT, offset);
    }

    private static void setInt(Object seg, long offset, int v) throws Throwable {
        MH_SEG_SET_INT.invoke(seg, LAYOUT_INT, offset, v);
    }

    private static long getLong(Object seg, long offset) throws Throwable {
        return (long) MH_SEG_GET_LONG.invoke(seg, LAYOUT_LONG, offset);
    }

    private static void setLong(Object seg, long offset, long v) throws Throwable {
        MH_SEG_SET_LONG.invoke(seg, LAYOUT_LONG, offset, v);
    }
}

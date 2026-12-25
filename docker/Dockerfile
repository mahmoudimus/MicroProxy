# The proxy as a service: the -all jar on a Java 25 runtime cut to what it uses, on a base without a shell.
# From the repository's root, after `mvn -DskipTests package`:
#
#   docker build -f docker/Dockerfile --build-context jar=microproxy-starlark/target -t microproxy .
#
# docs/getting-started/docker.md is the user's page; docs/PUBLISHING.md says how the bases are updated.

# The jar comes from the build context named `jar`, which is given on the command line. No step has a network: all that
# goes into the image is that jar, this repository and the two bases, which are pinned by digest.
FROM eclipse-temurin:25-jdk@sha256:a3004be8af9de358fb952d3535a3c3475d16d32430b9dff29f91a6fb8f9c8677 AS build

# What jdeps finds in the jar, and what it cannot see: jdk.charsets (the charsets of bodies), jdk.crypto.ec (empty since
# JDK 22, for tools that look for it) and jdk.incubator.vector (optional: --add-modules turns SIMD on). Options given
# here come before JDK_JAVA_OPTIONS, so that a user's win. Half the memory for the heap: the JVM takes some 100 MB
# besides, and the rest is for the buffers of sockets (SocketMemory). HTTP/3 calls native code, which the jar's manifest
# allows with `java -jar` only, not with the class path that the class cache needs.
RUN --network=none jlink --add-modules java.base,java.logging,java.management,java.naming,java.net.http,java.xml,jdk.charsets,jdk.crypto.ec,jdk.httpserver,jdk.incubator.vector,jdk.management,jdk.net,jdk.unsupported \
        --strip-debug --no-header-files --no-man-pages --compress zip-6 \
        --add-options="-XX:MaxRAMPercentage=50 -XX:+ExitOnOutOfMemoryError -XX:-UsePerfData -Djava.io.tmpdir=/data --enable-native-access=ALL-UNNAMED" \
        --output /opt/jre

WORKDIR /build
COPY docker/Train.java ./
RUN --network=none mkdir -p /opt/microproxy /image/data /image/etc/microproxy
COPY --from=jar microproxy-starlark-*-all.jar /opt/microproxy/microproxy.jar
# A cache of the classes a start loads. A JVM it does not fit (other flags, another collector) starts without it.
RUN --network=none java Train.java /opt/jre/bin/java /opt/microproxy/microproxy.jar /opt/microproxy/microproxy.aot
COPY docker/microproxy.properties /image/etc/microproxy/

FROM gcr.io/distroless/base-nossl-debian13:nonroot@sha256:a6d287ece9070d33e24682f426e24c95f3ee30ca5a5ffc0826d6be87aba0441b
COPY --from=build /opt/jre /opt/jre
COPY LICENSE NOTICE /licenses/
COPY --from=build --chown=65532:65532 /image/data /data
COPY --from=build /image/etc/microproxy /etc/microproxy
COPY --from=build /opt/microproxy /opt/microproxy
# File names in UTF-8
ENV LANG=C.UTF-8 PATH=/opt/jre/bin JAVA_HOME=/opt/jre
# By number, so that Kubernetes can tell it is not root
USER 65532:65532
# The CA, a cache and recordings: relative paths in options are paths here
WORKDIR /data
VOLUME /data
# HTTP, HTTPS and SOCKS over TCP; HTTP/3 over UDP
EXPOSE 8080/tcp 8080/udp
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --start-interval=1s \
    CMD ["java", "-XX:AOTCache=/opt/microproxy/microproxy.aot", "-XX:TieredStopAtLevel=1", "-Xmx16m", "-cp", "/opt/microproxy/microproxy.jar", "org.microproxy.Launcher", "--check-ready"]
ENTRYPOINT ["java", "-XX:AOTCache=/opt/microproxy/microproxy.aot", "-cp", "/opt/microproxy/microproxy.jar", "org.microproxy.Launcher", "--config", "/etc/microproxy/microproxy.properties"]
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="MicroProxy" \
      org.opencontainers.image.description="HTTP/1, HTTP/2, HTTP/3, SOCKS and MITM proxy" \
      org.opencontainers.image.source="https://github.com/mahmoudimus/MicroProxy" \
      org.opencontainers.image.documentation="https://mahmoudimus.github.io/MicroProxy/getting-started/docker/" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

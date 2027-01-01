# syntax=docker/dockerfile:1.7

# ==============================================================================
# Stage 1: Frontend assets (Tailwind CSS 4 + Basecoat CSS + Chart.js bundle)
# Executes on BUILDPLATFORM to avoid cross-architecture emulation overhead.
# ==============================================================================
FROM --platform=$BUILDPLATFORM node:26-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS assets
WORKDIR /workspace

COPY package.json package-lock.json ./
RUN --mount=type=cache,target=/root/.npm \
    npm ci --no-audit --no-fund

COPY scripts ./scripts
COPY src/main/tailwind ./src/main/tailwind
COPY src/main/jte ./src/main/jte
RUN npm run build

# ==============================================================================
# Stage 2: GraalVM 25 Native Image compilation (Oracle Linux 9, glibc 2.34)
# ==============================================================================
FROM ghcr.io/graalvm/native-image-community:25-ol9@sha256:7d17320ffc98d5aaffdf8c1aae929e659dc440f7a7722eb5ad2cade1ac834af7 AS builder
WORKDIR /workspace

ARG WARDEN_VERSION=0.0.0-dev
ENV GRADLE_OPTS="-Dorg.gradle.jvmargs=-Xmx2g"

# Normalize line endings in case the build context originates from Windows.
COPY gradlew settings.gradle.kts build.gradle.kts ./
COPY gradle ./gradle
RUN sed -i 's/\r$//' gradlew && chmod +x gradlew

COPY src/main ./src/main
COPY --from=assets /workspace/src/main/resources/static/css/main.css ./src/main/resources/static/css/main.css
COPY --from=assets /workspace/src/main/resources/static/js/activity-metrics.min.js ./src/main/resources/static/js/activity-metrics.min.js

RUN --mount=type=cache,target=/root/.gradle \
    ./gradlew nativeCompile \
        -Pnative=true \
        -Pversion="${WARDEN_VERSION}" \
        --no-daemon \
        --console=plain \
    && cp build/native/nativeCompile/warden /workspace/warden \
    && chmod 0555 /workspace/warden

# ==============================================================================
# Stage 3: Multi-arch zlib extraction for Debian 13 (Trixie) Distroless
# gcr.io/distroless/base-debian13:nonroot includes glibc 2.41, CA certificates,
# and tzdata, but omits zlib1g. Copy Debian 13's canonical /usr/lib/<arch>
# libz.so.1* files without touching the usrmerge /lib -> usr/lib symlink.
# ==============================================================================
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS zlib-runtime
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN LIBZ_REAL="$(readlink -f "$(ldconfig -p | awk '/libz\.so\.1 / {print $NF; exit}')")" \
    && test -f "${LIBZ_REAL}" \
    && LIBZ_DIR="$(dirname "${LIBZ_REAL}")" \
    && mkdir -p "/out${LIBZ_DIR}" \
    && cp -a "${LIBZ_DIR}"/libz.so.1* "/out${LIBZ_DIR}/"

# ==============================================================================
# Stage 4: Ultra-minimal Distroless production image (non-root UID 65532)
# /app/warden remains owned by root:root (mode 0555) so UID 65532 can execute
# it but cannot chmod or overwrite the binary at runtime.
# ==============================================================================
FROM gcr.io/distroless/base-debian13:nonroot@sha256:90ec1ffea069bc956aefca8e868eaf22db7126950e25fc63913c07a5c518ec75 AS runtime

ARG WARDEN_VERSION=0.0.0-dev
ARG VCS_REF=unknown
ARG BUILD_DATE=unknown

LABEL org.opencontainers.image.title="Warden" \
      org.opencontainers.image.description="Self-hosted multi-realm OAuth2 and OpenID Connect IAM server (GraalVM Native Image)" \
      org.opencontainers.image.source="https://github.com/yigitucun/warden" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${WARDEN_VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.created="${BUILD_DATE}"

WORKDIR /app

COPY --from=zlib-runtime /out/usr/lib/ /usr/lib/
COPY --from=builder /workspace/warden /app/warden

EXPOSE 8080

USER 65532:65532

ENTRYPOINT ["/app/warden"]

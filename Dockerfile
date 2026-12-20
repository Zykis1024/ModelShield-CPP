ARG BASE=debian:trixie-slim@sha256:353279db7fe205451ab3aaf24621c31ce51c344b72fc8a1e9e8003dc03833747
FROM ${BASE} AS toolchain
RUN apt-get -o Acquire::Retries=3 update && \
    apt-get -o Acquire::Retries=3 install -y --no-install-recommends \
      g++ cmake ninja-build libssl-dev libsodium-dev python3 binutils && \
    rm -rf /var/lib/apt/lists/*
WORKDIR /src

FROM toolchain AS compile
COPY build/downloads/llama.tar.gz build/downloads/
COPY CMakeLists.txt .
COPY include/ include/
COPY apps/ apps/
COPY src/ src/
COPY inference/ inference/
COPY server/ server/
ARG JOBS=2
RUN --network=none cmake -S . -B out -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DMODELSHIELD_INFERENCE=ON -DBUILD_TESTING=OFF \
    -DCMAKE_C_FLAGS_RELEASE="-O3 -DNDEBUG -ffunction-sections -fdata-sections" \
    -DCMAKE_CXX_FLAGS_RELEASE="-O3 -DNDEBUG -ffunction-sections -fdata-sections" \
    -DCMAKE_EXE_LINKER_FLAGS="-Wl,-z,relro,-z,now,-z,noexecstack,--gc-sections -pie" \
    -DCMAKE_POSITION_INDEPENDENT_CODE=ON && \
    cmake --build out --parallel "${JOBS}" --target modelshield-cli modelshield-server

FROM compile AS candidate
ARG BASE
ARG REVISION
ARG VERSION
COPY LICENSE THIRD_PARTY.md ./
COPY deploy/stage.py deploy/runtime.json tools/elf_facts.py deploy/
RUN --network=none python3 -I deploy/stage.py "${REVISION}" "${VERSION}" "${BASE}"

FROM scratch AS runtime
ARG REVISION
ARG VERSION
LABEL org.opencontainers.image.title="ModelShield-CPP" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=candidate /rootfs/ /
USER 10001:10001
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=5s --start-period=30s --timeout=3s --retries=3 \
    CMD ["/bin/modelshield-server", "--probe", "ready", "8080"]
ENTRYPOINT ["/bin/modelshield-server"]

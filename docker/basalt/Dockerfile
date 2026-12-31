FROM nvidia/cuda:13.0.2-devel-ubuntu24.04 AS build

ARG DEBIAN_FRONTEND=noninteractive
ARG BASALT_REF=v0.7.1
ARG BASALT_COMMIT=7f065b4

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl git cmake ninja-build build-essential g++ pkg-config \
      python3 python3-pip python3-venv \
    && rm -rf /var/lib/apt/lists/*

RUN git clone --branch "${BASALT_REF}" --depth 1 https://github.com/jesdga95/basalt.git /opt/basalt \
    && got="$(git -C /opt/basalt rev-parse HEAD)" \
    && case "${#BASALT_COMMIT}:$got" in \
         [0-6]:*) echo "BASALT_COMMIT='${BASALT_COMMIT}' is shorter than 7 characters" >&2; exit 1 ;; \
         *:"${BASALT_COMMIT}"*) echo "basalt ${BASALT_REF} is commit $got" ;; \
         *) echo "basalt ${BASALT_REF} resolved to commit $got, expected ${BASALT_COMMIT}: the tag moved or BASALT_REF was overridden without BASALT_COMMIT; refusing to build" >&2; exit 1 ;; \
       esac


WORKDIR /opt/basalt
RUN cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DBASALT_MODELS=all \
    && cmake --build build -j"$(nproc)" \
    && python3 -m pip wheel --no-cache-dir --wheel-dir /wheels -r requirements.txt \
    && rm -rf /opt/basalt/.git /opt/basalt/build/CMakeFiles

FROM nvidia/cuda:13.0.2-runtime-ubuntu24.04

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl libgomp1 python3 python3-venv \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /opt/basalt /opt/basalt
COPY --from=build /wheels /wheels

RUN python3 -m venv /opt/basalt/.venv \
    && /opt/basalt/.venv/bin/pip install --no-cache-dir --no-index --find-links=/wheels -r /opt/basalt/requirements.txt \
    && rm -rf /wheels

WORKDIR /opt/basalt
ENV PATH="/opt/basalt/bin:${PATH}"

ENTRYPOINT ["/opt/basalt/bin/basalt"]

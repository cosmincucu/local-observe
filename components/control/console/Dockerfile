# Two-stage build. Run from the REPOSITORY ROOT so the context carries both the component
# lock and the Python package:
#   docker build -f components/control/console/Dockerfile -t local-observe-console:dev .
# The default build needs only this checkout and PyPI access; an air-gapped host can install
# from a local wheel directory instead (see OFFLINE_WHEELS below).
ARG LO_PYTHON_IMAGE=python:3.12-slim@sha256:9c47360a2a0355e2da18516d0b1c2126ec22c195d2185e97347c9d98398c5bef

FROM ${LO_PYTHON_IMAGE} AS build
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# Optional offline install: put the linux/amd64 wheels the lock names under
# components/control/console/wheels/ (gitignored) and pass --build-arg OFFLINE_WHEELS=1. That
# switches the stage to --no-index, so a missing or substituted wheel fails the build instead
# of reaching PyPI.
ARG OFFLINE_WHEELS=
COPY components/control/console /tmp/component
RUN python -m pip install \
      --require-hashes \
      --no-cache-dir \
      --prefix=/install \
      ${OFFLINE_WHEELS:+--no-index --find-links=/tmp/component/wheels} \
      -r /tmp/component/requirements.lock

FROM ${LO_PYTHON_IMAGE}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
ARG LO_SOURCE_REVISION=unknown
ARG LO_IMAGE_SOURCE=
LABEL org.opencontainers.image.title="local-observe console" \
      org.opencontainers.image.description="local-observe Console: chat, inbox, running work, push, usage and terminals" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="${LO_IMAGE_SOURCE}" \
      org.opencontainers.image.revision="${LO_SOURCE_REVISION}" \
      org.opencontainers.image.base.name="python:3.12-slim" \
      org.opencontainers.image.base.digest="sha256:9c47360a2a0355e2da18516d0b1c2126ec22c195d2185e97347c9d98398c5bef"
COPY --from=build /install /usr/local
# Only the console package is copied. Its modules import each other by plain name, so the
# package directory is the working directory. The relay, the fixture harness, the launcher and
# the terminal broker ship in the same directory and run from this image with their own
# command; none of them starts unless a service names it.
COPY local_observe/console /app/console
# Package code stays readable when the build context came from a restrictive checkout. /data
# holds the databases, the push subscriptions, the VAPID keypair and the settings file.
RUN chmod -R a+rX /app/console && install -d -m 0700 -o 65532 -g 65532 /data
WORKDIR /app/console
USER 65532:65532
EXPOSE 4178
HEALTHCHECK --interval=60s --timeout=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:4178/health',timeout=5).status==200 else 1)"]
CMD ["python", "app.py"]

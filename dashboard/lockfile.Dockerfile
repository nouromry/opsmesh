# Makes package-lock.json inside a Docker build (npm never runs on the host):
#   docker build -f dashboard/lockfile.Dockerfile --target lock --output type=local,dest=dashboard dashboard
FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS resolve
WORKDIR /lock
ENV NEXT_TELEMETRY_DISABLED=1 npm_config_fund=false npm_config_audit=false npm_config_update_notifier=false
COPY package.json ./
RUN npm install --package-lock-only --ignore-scripts

FROM scratch AS lock
COPY --from=resolve /lock/package-lock.json /

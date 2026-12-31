"""python -m gateway  (port 8300). Settings: gateway/config.py."""

from __future__ import annotations

import logging
import os

import uvicorn

from agents.common import telemetry
from gateway.app import Gateway
from gateway.config import Settings
from gateway.keys import GatewayKeys
from gateway.pins import PinStore
from gateway.policy import OpaPolicy


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # one line per upstream request is noise; decisions are logged
    telemetry.setup("opsmesh-gateway")   # only when OTEL_EXPORTER_OTLP_ENDPOINT is set
    settings = Settings.from_env()
    keys = GatewayKeys.load(settings.key_dir)
    pins = PinStore.load(settings.pins_file, settings.data_dir)
    gateway = Gateway(settings, keys, OpaPolicy(settings.opa_url), pins=pins)
    uvicorn.run(gateway.app(), host=os.getenv("HOST", "0.0.0.0"), port=int(os.getenv("PORT", "8300")),
                log_level="warning")


if __name__ == "__main__":
    main()

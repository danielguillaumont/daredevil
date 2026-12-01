"""The security-product catalog (``data/security_products.yaml``) and matchers over it."""

from __future__ import annotations

import re
from functools import cache
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field

from daredevil.config import Settings, products_file

SINKHOLE_ADDRESSES = frozenset({"0.0.0.0", "127.0.0.1", "::", "::1", "::ffff:0.0.0.0"})  # noqa: S104


class Product(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    name: str
    vendor: str
    binaries: tuple[str, ...] = ()
    services: tuple[str, ...] = ()
    drivers: tuple[str, ...] = ()
    service_display_names: tuple[str, ...] = ()
    wsc_names: tuple[str, ...] = ()
    cloud_domains: tuple[str, ...] = ()


class Catalog(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    products: tuple[Product, ...]
    wsc_known: tuple[str, ...] = ()
    telemetry_services: tuple[str, ...] = Field(default=())
    telemetry_service_display_names: tuple[str, ...] = Field(default=())

    # -- lookups ---------------------------------------------------------------------------

    def binaries(self) -> dict[str, Product]:
        """Lower-case executable name -> product."""
        return {b.lower(): p for p in self.products for b in p.binaries}

    def services(self) -> dict[str, str]:
        """Lower-case service/driver/display name -> product name (plus telemetry services)."""
        out = {
            s.lower(): p.name
            for p in self.products
            for s in (*p.services, *p.drivers, *p.service_display_names)
        }
        telemetry = (*self.telemetry_services, *self.telemetry_service_display_names)
        out.update({s.lower(): "Windows telemetry" for s in telemetry})
        return out

    def domain_patterns(self) -> tuple[str, ...]:
        return tuple(d.lower() for p in self.products for d in p.cloud_domains)

    def binary_in(self, text: str) -> str | None:
        """First security binary named in a path/condition string (by file name), else None."""
        names = self.binaries()
        for token in re.split(r"[\\/\s;,\"'=:]+", text.lower()):
            if token in names:
                return token
        return None

    def service(self, name: str) -> str | None:
        """Product owning a service/driver name (case-insensitive), else None."""
        return self.services().get(name.strip().lower())

    def is_edr_domain(self, name: str) -> bool:
        host = name.strip().rstrip(".").lower()
        for pattern in self.domain_patterns():
            if pattern.startswith("*."):
                base = pattern[2:]
                if host == base or host.endswith("." + base):
                    return True
            elif host == pattern:
                return True
        return False

    def is_wsc_known(self, name: str) -> bool:
        wanted = name.strip().lower()
        known = {n.lower() for n in self.wsc_known}
        known |= {n.lower() for p in self.products for n in p.wsc_names}
        return wanted in known

    def is_defender(self, wsc_name: str) -> bool:
        return wsc_name.strip().lower() in {
            n.lower() for p in self.products if p.id == "mdav" for n in p.wsc_names
        }


@cache
def _load(path: Path) -> Catalog:
    return Catalog.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))


def load_catalog(settings: Settings | None = None) -> Catalog:
    return _load(products_file(settings or Settings()))


def is_sinkhole(address: str) -> bool:
    return address.strip().lower() in SINKHOLE_ADDRESSES

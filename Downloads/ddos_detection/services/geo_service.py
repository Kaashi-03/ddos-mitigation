"""
Geolocation service wrapping geoip2 / MaxMind GeoLite2.
Falls back to a stub when the database file is missing (dev mode).
"""
import logging
import threading

logger = logging.getLogger(__name__)

# Country code → flag emoji mapping helper
def _flag(code: str) -> str:
    """Convert ISO-3166-1 alpha-2 to a Unicode flag emoji (works in most browsers)."""
    if not code or len(code) != 2:
        return "🏳"
    return chr(ord(code[0].upper()) + 127397) + chr(ord(code[1].upper()) + 127397)


class GeoService:
    def __init__(self, config):
        self.config = config
        self._reader = None
        self._lock = threading.Lock()
        self._cache: dict[str, dict] = {}

        if config.GEOIP_ENABLED:
            self._init_reader()
        else:
            logger.warning(
                "GeoIP database not found at %s — running in stub mode. "
                "See README for download instructions.",
                config.GEOIP_DB_PATH,
            )

    def _init_reader(self):
        try:
            import geoip2.database
            self._reader = geoip2.database.Reader(self.config.GEOIP_DB_PATH)
            logger.info("GeoIP database loaded: %s", self.config.GEOIP_DB_PATH)
        except Exception as exc:
            logger.error("Failed to open GeoIP DB: %s", exc)
            self._reader = None

    def lookup(self, ip: str) -> dict:
        """
        Returns geo dict for the IP:
        { country, country_code, city, latitude, longitude, flag }
        Results are cached in memory for the lifetime of the process.
        """
        # Skip private / loopback addresses — they won't be in the DB
        if self._is_private(ip):
            return self._private_stub(ip)

        with self._lock:
            if ip in self._cache:
                return self._cache[ip]

            result = self._lookup_uncached(ip)
            self._cache[ip] = result
            return result

    def _lookup_uncached(self, ip: str) -> dict:
        if self._reader is None:
            return self._unknown_stub(ip)

        try:
            response = self._reader.city(ip)
            code = response.country.iso_code or "XX"
            return {
                "country": response.country.name or "Unknown",
                "country_code": code,
                "city": response.city.name or "",
                "latitude": float(response.location.latitude or 0),
                "longitude": float(response.location.longitude or 0),
                "flag": _flag(code),
            }
        except Exception:
            return self._unknown_stub(ip)

    @staticmethod
    def _is_private(ip: str) -> bool:
        import ipaddress
        try:
            return ipaddress.ip_address(ip).is_private
        except ValueError:
            return False

    @staticmethod
    def _private_stub(ip: str) -> dict:
        return {
            "country": "Local Network",
            "country_code": "LO",
            "city": "localhost",
            "latitude": 0.0,
            "longitude": 0.0,
            "flag": "🏠",
        }

    @staticmethod
    def _unknown_stub(ip: str) -> dict:
        return {
            "country": "Unknown",
            "country_code": "XX",
            "city": "",
            "latitude": 0.0,
            "longitude": 0.0,
            "flag": "🏳",
        }
